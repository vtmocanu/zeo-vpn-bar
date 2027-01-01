import CredentialStore
import ProfileStore
import VPNCore
import VPNRuntime

/// The OpenVPN engine: imported settings, keys from the Keychain, and a runner
/// that the helper starts.
public struct OpenVPNAdapter: EngineAdapter {
    public let backend: VPNBackend = .openVPN
    private let profiles: ProfileStore
    private let credentials: CredentialStore
    private let lookUp: @Sendable (String) async -> [IPAddressLiteral]?

    /// `lookUp` finds the IPv4 addresses of a server's name. It ends at once when
    /// its task is cancelled, and is nil when there was no answer until then.
    public init(
        profiles: ProfileStore, credentials: CredentialStore, lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral]?
    ) {
        self.profiles = profiles
        self.credentials = credentials
        self.lookUp = lookUp
    }

    static let password = slot("login-password"), code = slot("one-time-code"), keyPassphrase = slot("key-passphrase")

    private static func slot(_ name: String) -> CredentialSlotID {
        guard let slot = CredentialSlotID(rawValue: name) else { preconditionFailure("A fixed name always makes a valid slot") }
        return slot
    }

    /// Whether the settings of the import are there and belong to the profile,
    /// with a user name if the server asks for one, and whether its keys are in
    /// the Keychain. Nobody is asked for a sign-in that cannot be used. The
    /// session reads the keys, before anything is started.
    public func readiness(for profile: VPNProfile) async -> EngineProfileReadiness {
        guard let record = await record(for: profile) else { return .incomplete }
        let binding = CredentialBinding(openVPN: record)
        for key in record.keys {
            // A Keychain that cannot tell is not a missing key: the session
            // then says what is wrong.
            guard let state = try? await credentials.currentState(
                profileID: profile.id, slotID: key.slot(record.importID), binding: binding) else { continue }
            guard state == .saved else { return .incomplete }
        }
        return .ready
    }

    private func record(for profile: VPNProfile) async -> OpenVPNRecord? {
        guard profile.backend == backend, case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id),
              record.settings.endpoints == profile.endpoints,
              !record.settings.asksForPassword || record.settings.username != nil else { return nil }
        return record
    }

    /// All that can be saved. Which of them this import asks for the profile
    /// alone does not tell; ``signIn(for:)`` does.
    public func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [Self.passphraseSlot, Self.passwordSlot].compactMap(\.self)
    }

    private static let passphraseSlot = descriptor(keyPassphrase, .passphrase, .allowed, "Key passphrase")
    private static let passwordSlot = descriptor(password, .password, .allowed, "Login password")

    private static func descriptor(
        _ id: CredentialSlotID, _ kind: CredentialSlotKind, _ policy: CredentialPersistencePolicy, _ label: String
    ) -> CredentialSlotDescriptor? {
        try? CredentialSlotDescriptor(id: id, kind: kind, persistencePolicy: policy, label: label)
    }

    /// The keys of the import are not among the slots, because nobody is asked
    /// for them: the session reads them.
    public func signIn(for profile: VPNProfile) async -> EngineSignIn? {
        guard let record = await record(for: profile) else { return nil }
        return EngineSignIn(slots: Self.slots(record), binding: CredentialBinding(openVPNSignIn: record.settings), importID: record.importID)
    }

    /// In the order of the questions. A code is never remembered.
    static func slots(_ record: OpenVPNRecord) -> [CredentialSlotDescriptor] {
        let settings = record.settings
        return [
            record.clientKeyNeedsPassphrase ? passphraseSlot : nil,
            settings.asksForPassword ? passwordSlot : nil,
            settings.challenge.flatMap { question in
                // A text that no label can hold still leaves a field.
                question.label.flatMap { descriptor(code, .password, .forbidden, $0) }
                    ?? descriptor(code, .password, .forbidden, "One-time code")
            },
        ].compactMap(\.self)
    }

    public func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        OpenVPNSession(profile: profile, attemptID: attemptID, lease: lease, profiles: profiles, credentials: credentials, lookUp: lookUp)
    }
}

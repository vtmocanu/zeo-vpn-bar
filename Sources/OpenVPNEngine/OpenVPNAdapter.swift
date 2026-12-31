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

    public init(profiles: ProfileStore, credentials: CredentialStore) {
        self.profiles = profiles
        self.credentials = credentials
    }

    static let password = slot("login-password"), code = slot("one-time-code"), keyPassphrase = slot("key-passphrase")

    private static func slot(_ name: String) -> CredentialSlotID {
        guard let slot = CredentialSlotID(rawValue: name) else { preconditionFailure("A fixed name always makes a valid slot") }
        return slot
    }

    /// Whether the settings of the import are there and belong to the profile,
    /// with a user name if the server asks for one. The session reads the keys,
    /// before anything is started.
    public func readiness(for profile: VPNProfile) async -> EngineProfileReadiness {
        await record(for: profile) == nil ? .incomplete : .ready
    }

    private func record(for profile: VPNProfile) async -> OpenVPNRecord? {
        guard profile.backend == backend, case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id),
              record.settings.endpoints == profile.endpoints,
              !record.settings.asksForPassword || record.settings.username != nil else { return nil }
        return record
    }

    /// The profile alone does not tell; ``signIn(for:)`` does.
    public func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [] }

    /// The keys of the import are not among the slots, because nobody is asked
    /// for them: the session reads them.
    public func signIn(for profile: VPNProfile) async -> EngineSignIn? {
        guard let record = await record(for: profile) else { return nil }
        return EngineSignIn(slots: Self.slots(record), binding: CredentialBinding(openVPNSignIn: record.settings))
    }

    /// In the order of the questions. A code is never remembered.
    static func slots(_ record: OpenVPNRecord) -> [CredentialSlotDescriptor] {
        func slot(
            _ id: CredentialSlotID, _ kind: CredentialSlotKind, _ policy: CredentialPersistencePolicy, _ label: String
        ) -> CredentialSlotDescriptor? {
            try? CredentialSlotDescriptor(id: id, kind: kind, persistencePolicy: policy, label: label)
        }
        let settings = record.settings
        return [
            record.clientKeyNeedsPassphrase ? slot(keyPassphrase, .passphrase, .allowed, "Key passphrase") : nil,
            settings.asksForPassword ? slot(password, .password, .allowed, "Login password") : nil,
            settings.challenge.flatMap { question in
                // A text that no label can hold still leaves a field.
                question.label.flatMap { slot(code, .password, .forbidden, $0) }
                    ?? slot(code, .password, .forbidden, "One-time code")
            },
        ].compactMap(\.self)
    }

    public func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        OpenVPNSession(profile: profile, attemptID: attemptID, lease: lease, profiles: profiles, credentials: credentials)
    }
}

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

    /// Whether the settings of the import are there and belong to the profile.
    /// The session reads the keys, before anything is started.
    public func readiness(for profile: VPNProfile) async -> EngineProfileReadiness {
        guard profile.backend == backend, case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id),
              record.settings.endpoints == profile.endpoints else { return .incomplete }
        return .ready
    }

    /// The profile alone does not tell; ``signIn(for:)`` does.
    public func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { [] }

    /// The keys of the import are not among the slots, because nobody is asked
    /// for them: the session reads them.
    public func signIn(for profile: VPNProfile) async -> EngineSignIn {
        // Without its import the profile cannot connect, and nothing is saved
        // under this binding.
        guard case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id) else {
            return EngineSignIn(slots: [], binding: CredentialBinding(profile: profile))
        }
        return EngineSignIn(slots: [], binding: CredentialBinding(openVPNSignIn: record.settings))
    }

    public func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        OpenVPNSession(profile: profile, attemptID: attemptID, lease: lease, profiles: profiles, credentials: credentials)
    }
}

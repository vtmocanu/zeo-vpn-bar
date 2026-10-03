import Foundation
import ProfileStore
import VPNCore
import VPNRuntime

/// The AnyConnect and GlobalProtect adapter. Every attempt owns its runner;
/// configuration and stores are shared, with no process or secret shared.
public struct OpenConnectAdapter: EngineAdapter {
    public let backend: VPNBackend = .openConnect
    static let loginPassword = CredentialSlotID(rawValue: "login-password")!
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!
    private let profileStore: ProfileStore
    private let paths: ProfileStorePaths
    private let launcher: AuthRunnerLauncher

    public init(profileStore: ProfileStore, paths: ProfileStorePaths) {
        self.profileStore = profileStore
        self.paths = paths
        launcher = AuthRunnerLauncher()
    }

    init(profileStore: ProfileStore, paths: ProfileStorePaths, launcher: AuthRunnerLauncher) {
        self.profileStore = profileStore
        self.paths = paths
        self.launcher = launcher
    }

    public func readiness(for profile: VPNProfile) -> EngineProfileReadiness {
        guard profile.backend == backend, case .openConnect? = profile.backendExtension else { return .incomplete }
        return .ready
    }

    public func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        guard case .openConnect(let settings)? = profile.backendExtension else { return [] }
        var slots = [try! CredentialSlotDescriptor(
            id: Self.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Login password"
        )]
        if settings.clientIdentityID != nil {
            slots.append(try! CredentialSlotDescriptor(
                id: Self.certificatePassphrase, kind: .passphrase, persistencePolicy: .allowed,
                label: "Certificate passphrase"
            ))
        }
        return slots
    }

    public func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        OpenConnectSession(profile: profile, attemptID: attemptID, lease: lease,
                           profileStore: profileStore, paths: paths, launcher: launcher)
    }
}

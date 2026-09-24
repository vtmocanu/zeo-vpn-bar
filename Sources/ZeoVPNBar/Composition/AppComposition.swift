import CredentialStore
import Foundation
import HelperClient
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// Everything the app model is built from. One instance of each store is
/// shared by the runtime and every UI read or action.
struct AppDependencies: Sendable {
    let profileStore: ProfileStore
    let credentialStore: CredentialStore
    let helperLeaseService: any HelperLeaseService
    let helperStatusSource: any HelperStatusSource
    let adapters: EngineAdapterRegistry
    let clock: any Clock<Duration>
    let timeouts: RuntimeTimeouts
}

/// Builds the production dependency graph. Construction performs no I/O; the
/// model loads the stores when it starts.
enum AppComposition {
    static func production() -> AppDependencies {
        make(profileStorePaths: .production)
    }

    /// The production graph over the given profile-store location. The helper
    /// transport defaults to the build's own; tests pass a recording one.
    static func make(
        profileStorePaths: ProfileStorePaths,
        transport: any PrivilegedIPCTransport = defaultTransport()
    ) -> AppDependencies {
        let client = try? PrivilegedHelperClient(transport: transport)
        let leaseService: any HelperLeaseService = client ?? UnavailableHelperLeaseService()
        return AppDependencies(
            profileStore: ProfileStore(paths: profileStorePaths),
            credentialStore: CredentialStore(),
            helperLeaseService: leaseService,
            helperStatusSource: statusSource(client: client),
            adapters: .none,
            clock: ContinuousClock(),
            timeouts: .default
        )
    }

    static func defaultTransport() -> any PrivilegedIPCTransport {
        #if ZEOVPN_LIVE_XPC
        if let requirement = try? ClientPeerTrust.authorizedHelperRequirement() {
            return LiveXPCTransport(helperRequirement: requirement)
        }
        #endif
        return UnavailableHelperTransport()
    }

    private static func statusSource(client: PrivilegedHelperClient?) -> any HelperStatusSource {
        #if ZEOVPN_LIVE_XPC
        return LiveHelperStatusSource(client: client)
        #else
        return HelperNotIncludedSource()
        #endif
    }
}

/// The transport for builds without a helper: every send fails as a missing
/// helper, so every lease call reports the helper unavailable and nothing is
/// ever reported removed.
struct UnavailableHelperTransport: PrivilegedIPCTransport {
    func send(_ request: Data) async throws -> Data {
        throw PrivilegedHelperClientError.helperUnavailableOrUntrusted
    }
}

/// Used only if the helper client cannot be constructed: every lease call
/// fails as unavailable.
struct UnavailableHelperLeaseService: HelperLeaseService {
    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        .failed(.unavailable)
    }

    func leaseRemove(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async -> LeaseReleaseOutcome {
        .failed(.unavailable)
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        .failed(.unavailable)
    }
}

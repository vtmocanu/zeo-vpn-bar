import AppKit
import CredentialStore
import Foundation
import HelperClient
import LocalChecks
import OpenConnectEngine
import OpenVPNEngine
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
    /// Helper removal and resume. Not included unless the live helper lane is.
    var helperRemoval: any HelperRemovalSource = HelperRemovalNotIncluded()
    /// Uses the same production client as lease operations; injected graphs
    /// default to an unavailable engine service.
    var engineService: any HelperEngineService = UnavailableHelperEngineService()
    /// Quits the app, as the menu's Quit does. Injected graphs default to
    /// doing nothing, so no test can end its own process.
    var terminate: @MainActor @Sendable () -> Void = {}
    /// Looks at a server's key for the editor. Injected graphs default to a
    /// failure, so no test opens a connection.
    var lookAtServerKey: @Sendable (VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure> = { _ in
        .failure(.runnerFailed)
    }
    /// Asked instead of the model's own question before quitting, if given: for
    /// a model whose connections are not the user's.
    var quitQuestion: (@MainActor @Sendable () -> String?)?
    /// The user's checks. Without them the window has no Checks page.
    var checks: (@MainActor @Sendable () -> ChecksModel)?
    /// Injected graphs default to one that shows nothing, so no test asks for
    /// the permission or posts a real notification.
    var notifications: @MainActor @Sendable () -> any NotificationDelivery = { NoNotificationDelivery() }
    /// Injected graphs default to none, so no test registers a login item.
    var loginItem: any LoginItemService = LoginItemNotIncluded()
    /// Imported OpenVPN profiles. Without it nothing offers an import, which
    /// is the only switch of the window's part (PRD #125).
    var openVPN: OpenVPNProfiles?
    /// Injected graphs default to none, so no test opens a dialog.
    var systemActions: any SystemActions = NoSystemActions()
    /// Keeps the user's approvals of names and DNS servers. Injected graphs
    /// default to none.
    var namesApproval: any NamesApprovalService = NamesApprovalNotIncluded()
    /// Injected graphs default to none, so no test opens the system's dialog.
    var ownerConfirmation: any OwnerConfirmation = NoOwnerConfirmation()
    /// Whether the Mac has a network. Injected graphs default to yes.
    var isOnline: @MainActor @Sendable () -> Bool = { true }
    /// Another number after every loss of the network; nil without one.
    var networkPeriod: @MainActor @Sendable () -> UInt64? = { 0 }
    /// The networks the Mac is on now, for a hint in the editor. Injected
    /// graphs, the demo's too, default to none.
    var attachedNetworks: @Sendable () -> [IPPrefix] = { [] }
}

/// Builds the production dependency graph. Construction performs no I/O; the
/// model loads the stores when it starts.
enum AppComposition {
    static func production() -> AppDependencies {
        var dependencies = make(profileStorePaths: .production)
        dependencies.notifications = { SystemNotificationDelivery() }
        dependencies.systemActions = LiveSystemActions()
        dependencies.ownerConfirmation = SystemOwnerConfirmation()
        let network = NetworkPresence()
        dependencies.isOnline = { network.isPresent }
        dependencies.networkPeriod = { network.period }
        dependencies.attachedNetworks = { AttachedNetworks.read() }
        if let presence = dependencies.profileStore.presence {
            dependencies.openVPN = OpenVPNProfiles(profiles: dependencies.profileStore, credentials: dependencies.credentialStore, presence: presence)
        }
        #if ZEOVPN_LIVE_XPC
        dependencies.loginItem = SystemLoginItem()
        #endif
        return dependencies
    }

    /// The production graph over the given profile-store location. A test gives
    /// `credentials`, so that the engines use its Keychain, too.
    static func make(profileStorePaths: ProfileStorePaths, credentials: CredentialStore = CredentialStore()) -> AppDependencies {
        let client = try? PrivilegedHelperClient(transport: transport())
        let leaseService: any HelperLeaseService = client ?? UnavailableHelperLeaseService()
        #if ZEOVPN_OPENVPN
        let presence: OpenVPNPresence? = OpenVPNPresence(paths: profileStorePaths)
        #else
        let presence: OpenVPNPresence? = nil
        #endif
        let store = ProfileStore(
            paths: profileStorePaths,
            identityCheck: .separateProcess(executable: Bundle.main.executableURL),
            presence: presence
        )
        let openConnect = OpenConnectAdapter(profileStore: store, paths: profileStorePaths)
        #if ZEOVPN_OPENVPN
        let openVPN = OpenVPNAdapter(profiles: store, credentials: credentials, lookUp: SystemAddressLookup.ipv4Addresses(of:))
        let adapters: [any EngineAdapter] = [openConnect, openVPN]
        #else
        let adapters: [any EngineAdapter] = [openConnect]
        #endif
        // One for the whole app, so only one look runs at a time.
        let looker = ServerKeyLooker()
        return AppDependencies(
            profileStore: store,
            credentialStore: credentials,
            helperLeaseService: leaseService,
            helperStatusSource: statusSource(client: client),
            adapters: EngineAdapterRegistry(adapters: adapters),
            clock: ContinuousClock(),
            timeouts: .default,
            helperRemoval: removalSource(client: client),
            engineService: client ?? UnavailableHelperEngineService(),
            terminate: {
                NSApplication.shared.letModalWindowsEnd()
                NSApplication.shared.terminate(nil)
            },
            lookAtServerKey: { await looker.look(at: $0) },
            checks: { ChecksModel(store: CheckStore(paths: profileStorePaths), runner: CheckRunner()) },
            namesApproval: client.map { HelperNamesApproval(helper: $0) } ?? NamesApprovalNotIncluded()
        )
    }

    private static func transport() -> any PrivilegedIPCTransport {
        #if ZEOVPN_LIVE_XPC
        // Without a valid helper requirement every send fails as a missing helper.
        return ReopeningTransport { invalidated in
            guard let requirement = try? ClientPeerTrust.authorizedHelperRequirement() else { return nil }
            return LiveXPCTransport(helperRequirement: requirement, invalidated: invalidated)
        }
        #else
        return UnavailableHelperTransport()
        #endif
    }

    private static func removalSource(client: PrivilegedHelperClient?) -> any HelperRemovalSource {
        #if ZEOVPN_LIVE_XPC
        guard let client else { return HelperRemovalNotIncluded() }
        return HelperRemoval.live(client: client)
        #else
        return HelperRemovalNotIncluded()
        #endif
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

extension NSApplication {
    /// macOS ignores a request to quit while a window with an open sheet has
    /// not allowed it. An accepted quit is not taken back, so no window may
    /// keep the app running after it.
    func letModalWindowsEnd() {
        for window in windows + [modalWindow].compactMap({ $0 }) {
            window.preventsApplicationTerminationWhenModal = false
        }
    }

    /// Does the same for every sheet and dialog as it opens: a logout, a
    /// restart or a shutdown asks the app to quit without coming through the
    /// app's own Quit. It does not reach a request in the turn in which a sheet
    /// opens, nor a panel that runs without a sheet. Lasts as long as the app.
    func letEverySheetEnd() {
        NotificationCenter.default.addObserver(forName: NSWindow.willBeginSheetNotification, object: nil, queue: nil) { _ in
            // The sheet is attached only after this notification.
            Task { @MainActor in NSApplication.shared.letModalWindowsEnd() }
        }
    }
}

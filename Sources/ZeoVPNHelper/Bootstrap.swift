import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// Entry seam for the privileged helper daemon.
///
/// The listener that binds the launchd Mach service, installs bilateral peer
/// trust, and serves the router lives behind the `ZEOVPN_LIVE_XPC` compilation
/// condition. Default builds omit it and compile out listener construction;
/// the explicit signed local task supplies it to the app and helper modules.
/// Local daemon registration/launch and distribution acceptance are recorded
/// separately. CI exercises the router, codec and peer trust in-process and
/// compiles the live path without registering a daemon.
public enum ZeoVPNHelperBootstrap {
    public static func run() {
        #if ZEOVPN_ROUTE_SLICE
        RouteSliceBuild.retain()
        #endif
        #if ZEOVPN_LIVE_XPC
        LiveHelperListener.shared.start()
        RunLoop.main.run()
        #else
        // No transport is available without the live condition; fail closed.
        #endif
    }
}

#if ZEOVPN_LIVE_XPC
private final class LiveHelperListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    // Stored state is an immutable listener and the one lease coordinator, which
    // serializes its own state; each accepted connection gets its own router.
    // `updateExit` is set once, before the listener resumes.
    static let shared = LiveHelperListener()

    private let listener = NSXPCListener(machServiceName: PeerCodeSigningRequirements.machServiceName)
    // Before the coordinator, whose start can take a while.
    private let update = HelperUpdateWatch.isEnabled ? HelperUpdateWatch(path: BundledRunnerLocation.currentHelperExecutable()) : nil
    private var updateExit: ReplacedHelperExit?
    // Built, and its journal reconciled, before the listener resumes.
    private let coordinator = HelperServiceFactory.makeLeaseCoordinator()

    func start() {
        // Validate the accepted-client requirement before activation. The setter
        // only accepts the validated value, so an invalid requirement can never
        // reach activation.
        let requirement = try? HelperPeerTrust.authorizedClientRequirement()
        guard let requirement else {
            // Fail closed: refuse to serve without an installable requirement.
            return
        }
        listener.setConnectionCodeSigningRequirement(requirement.value)
        listener.delegate = self
        if let update, let check = ReplacementBundleCheck(helperPath: update.path, client: requirement) {
            updateExit = update.makeExit(check: check, coordinator: coordinator)
            updateExit?.startLooking()
        }
        listener.resume()
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection connection: NSXPCConnection
    ) -> Bool {
        let router = HelperServiceFactory.makeRouter(sharing: coordinator, clientUID: connection.effectiveUserIdentifier)
        HelperConnectionBinding.bind(connection, router: router, gate: update?.gate)
        return true
    }
}
#endif

import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec

/// Entry seam for the privileged helper daemon.
///
/// The listener that binds the launchd Mach service, installs bilateral peer
/// trust, and serves the router lives behind the `ZEOVPN_LIVE_XPC` compilation
/// condition. That condition is never defined by the SwiftPM build (`swift
/// build`/`swift test`) or by unsigned builds, so live registration and listener
/// construction are compiled out and the live daemon lane stays BLOCKED: it
/// requires a signed and notarized app, administrator approval, and a dedicated
/// test account. The router, codec, and peer-trust resolution are exercised by
/// CI through the in-process paths.
public enum ZeoVPNHelperBootstrap {
    public static func run() {
        #if ZEOVPN_LIVE_XPC
        LiveHelperListener.shared.start()
        RunLoop.main.run()
        #else
        // No transport is available without the live condition; fail closed.
        #endif
    }
}

#if ZEOVPN_LIVE_XPC
/// Serves one connection by forwarding frames to a per-connection router.
///
/// Not compiled in CI. The exported object exposes only `perform(_:withReply:)`;
/// no other capability is vended.
private final class HelperConnectionExport: NSObject, PrivilegedIPCService {
    private let router: HelperRequestRouter

    init(router: HelperRequestRouter) {
        self.router = router
        super.init()
    }

    func perform(_ request: Data, withReply reply: @escaping (Data?, NSError?) -> Void) {
        let (data, error) = router.handle(request)
        reply(data, error)
    }
}

private final class LiveHelperListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    // The only stored state is an immutable listener; each accepted connection
    // gets its own router, so there is no shared mutable state to protect.
    static let shared = LiveHelperListener()

    private let listener = NSXPCListener(machServiceName: PeerCodeSigningRequirements.machServiceName)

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
        listener.resume()
    }

    func listener(
        _ listener: NSXPCListener,
        shouldAcceptNewConnection connection: NSXPCConnection
    ) -> Bool {
        let interface = NSXPCInterface(with: PrivilegedIPCService.self)
        connection.exportedInterface = interface
        connection.exportedObject = HelperConnectionExport(router: HelperRequestRouter())
        connection.resume()
        return true
    }
}
#endif

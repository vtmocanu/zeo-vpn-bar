import Foundation
import PrivilegedIPC

/// Serves one accepted connection with its own router, and stops the
/// engines that connection started when it is invalidated (the app quit,
/// crashed or logged out).
///
/// Always compiled, so the binding is exercised in CI over a real anonymous
/// listener even though the live Mach-service listener is not.
public enum HelperConnectionBinding {
    /// Sets the exported interface and object, installs the invalidation
    /// handler, and resumes the connection.
    public static func bind(_ connection: NSXPCConnection, router: HelperRequestRouter) {
        bind(connection, router: router, gate: nil)
    }

    /// With a gate, every request counts in it until its reply has left.
    static func bind(_ connection: NSXPCConnection, router: HelperRequestRouter, gate: OpenRequestGate?) {
        let requests = gate.map { ConnectionRequests(gate: $0) }
        connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        connection.exportedObject = HelperConnectionExport(router: router, requests: requests)
        connection.invalidationHandler = {
            router.connectionInvalidated()
            requests?.connectionEnded()
        }
        connection.resume()
    }
}

/// Forwards frames to the connection's router. The exported object exposes
/// only `perform(_:withReply:)`; no other capability is vended.
final class HelperConnectionExport: NSObject, PrivilegedIPCService {
    private let router: HelperRequestRouter
    private let requests: ConnectionRequests?

    init(router: HelperRequestRouter, requests: ConnectionRequests? = nil) {
        self.router = router
        self.requests = requests
        super.init()
    }

    func perform(_ request: Data, withReply reply: @escaping (Data?, NSError?) -> Void) {
        guard let requests else {
            let (data, error) = router.handle(request)
            reply(data, error)
            return
        }
        // The process is ending: the app sees its connection break, as for any
        // request that comes too late.
        guard let entry = requests.begin() else { return }
        let (data, error) = router.handle(request)
        reply(data, error)
        requests.answered(entry)
        guard let connection = NSXPCConnection.current() else { return requests.sent(entry) }
        // Runs once what was sent before it has left the helper. That is no
        // promise that the app has read it.
        connection.scheduleSendBarrierBlock { requests.sent(entry) }
    }
}

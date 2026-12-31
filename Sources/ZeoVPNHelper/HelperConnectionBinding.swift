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
    /// Runs its argument once what was sent before it has left the helper. That
    /// is no promise that the app has read it.
    private let whenSent: (@escaping @Sendable () -> Void) -> Void

    init(router: HelperRequestRouter, requests: ConnectionRequests? = nil,
         whenSent: @escaping (@escaping @Sendable () -> Void) -> Void = HelperConnectionExport.afterTheReply) {
        self.router = router
        self.requests = requests
        self.whenSent = whenSent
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
        whenSent { requests.sent(entry) }
    }

    /// Only for a call that a connection makes; without one nothing is waited for.
    static func afterTheReply(_ work: @escaping @Sendable () -> Void) {
        guard let connection = NSXPCConnection.current() else { return work() }
        connection.scheduleSendBarrierBlock(work)
    }
}

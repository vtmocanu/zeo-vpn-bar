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
        #if ZEOVPN_OPENVPN
        bind(connection, router: router, takesChannels: true, gate: gate)
        #else
        bind(connection, router: router, takesChannels: false, gate: gate)
        #endif
    }

    /// Only a build with OpenVPN has the method that carries a descriptor.
    static func bind(_ connection: NSXPCConnection, router: HelperRequestRouter, takesChannels: Bool, gate: OpenRequestGate? = nil) {
        let requests = gate.map { ConnectionRequests(gate: $0) }
        if takesChannels {
            connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
            connection.exportedObject = HelperChannelConnectionExport(router: router, requests: requests)
        } else {
            connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCService.self)
            connection.exportedObject = HelperConnectionExport(router: router, requests: requests)
        }
        connection.invalidationHandler = {
            guard let requests else { return router.connectionInvalidated() }
            requests.connectionEnded { router.connectionInvalidated() }
        }
        connection.resume()
    }
}

/// Forwards frames to the connection's router. The exported object exposes
/// only `perform(_:withReply:)`; no other capability is vended.
class HelperConnectionExport: NSObject, PrivilegedIPCService {
    /// Runs its argument once what was sent before it has left the helper. That
    /// is no promise that the app has read it.
    typealias WhenSent = @Sendable (@escaping @Sendable () -> Void) -> Void

    fileprivate let router: HelperRequestRouter
    fileprivate let requests: ConnectionRequests?
    private let whenSent: WhenSent?

    init(router: HelperRequestRouter, requests: ConnectionRequests? = nil, whenSent: WhenSent? = nil) {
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
        let whenSent = afterTheReply()
        let (data, error) = router.handle(request)
        reply(data, error)
        requests.answered(entry)
        whenSent { requests.sent(entry) }
    }

    /// For the call that is being made now: to be asked on its own thread,
    /// because the reply can go out on another one. Without a connection
    /// nothing is waited for.
    fileprivate func afterTheReply() -> WhenSent {
        if let whenSent { return whenSent }
        guard let connection = NSXPCConnection.current() else { return { $0() } }
        let caller = Caller(connection)
        return { caller.connection.scheduleSendBarrierBlock($0) }
    }

    /// A connection's messages and barriers may be sent from any thread, which
    /// its type does not say.
    private final class Caller: @unchecked Sendable {
        let connection: NSXPCConnection
        init(_ connection: NSXPCConnection) { self.connection = connection }
    }
}

/// Adds the one method that carries a descriptor.
final class HelperChannelConnectionExport: HelperConnectionExport, PrivilegedIPCChannelService {
    func perform(_ request: Data, channel: FileHandle, withReply reply: @escaping (Data?, NSError?) -> Void) {
        let answer = SendableReply(reply)
        guard let requests else {
            router.handle(request, channel: channel) { answer.send($0, $1) }
            return
        }
        // Counts until the router has replied, which it does exactly once: also
        // when the app goes away while its descriptor is checked.
        guard let entry = requests.begin() else { return }
        let whenSent = afterTheReply()
        router.handle(request, channel: channel) {
            answer.send($0, $1)
            requests.answered(entry)
            whenSent { requests.sent(entry) }
        }
    }

    /// XPC's reply block may be called from any thread, which its type does
    /// not say.
    private final class SendableReply: @unchecked Sendable {
        private let reply: (Data?, NSError?) -> Void
        init(_ reply: @escaping (Data?, NSError?) -> Void) { self.reply = reply }
        func send(_ data: Data?, _ error: NSError?) { reply(data, error) }
    }
}

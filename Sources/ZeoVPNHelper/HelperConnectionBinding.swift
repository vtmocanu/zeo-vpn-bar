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
        #if ZEOVPN_OPENVPN
        bind(connection, router: router, takesChannels: true)
        #else
        bind(connection, router: router, takesChannels: false)
        #endif
    }

    /// Only a build with OpenVPN has the method that carries a descriptor.
    static func bind(_ connection: NSXPCConnection, router: HelperRequestRouter, takesChannels: Bool) {
        if takesChannels {
            connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
            connection.exportedObject = HelperChannelConnectionExport(router: router)
        } else {
            connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCService.self)
            connection.exportedObject = HelperConnectionExport(router: router)
        }
        connection.invalidationHandler = {
            router.connectionInvalidated()
        }
        connection.resume()
    }
}

/// Forwards frames to the connection's router. The exported object exposes
/// only `perform(_:withReply:)`; no other capability is vended.
class HelperConnectionExport: NSObject, PrivilegedIPCService {
    fileprivate let router: HelperRequestRouter

    init(router: HelperRequestRouter) {
        self.router = router
        super.init()
    }

    func perform(_ request: Data, withReply reply: @escaping (Data?, NSError?) -> Void) {
        let (data, error) = router.handle(request)
        reply(data, error)
    }
}

/// Adds the one method that carries a descriptor.
final class HelperChannelConnectionExport: HelperConnectionExport, PrivilegedIPCChannelService {
    func perform(_ request: Data, channel: FileHandle, withReply reply: @escaping (Data?, NSError?) -> Void) {
        let answer = SendableReply(reply)
        router.handle(request, channel: channel) { answer.send($0, $1) }
    }

    /// XPC's reply block may be called from any thread, which its type does
    /// not say.
    private final class SendableReply: @unchecked Sendable {
        private let reply: (Data?, NSError?) -> Void
        init(_ reply: @escaping (Data?, NSError?) -> Void) { self.reply = reply }
        func send(_ data: Data?, _ error: NSError?) { reply(data, error) }
    }
}

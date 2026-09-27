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
        connection.exportedInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        connection.exportedObject = HelperConnectionExport(router: router)
        connection.invalidationHandler = {
            router.connectionInvalidated()
        }
        connection.resume()
    }
}

/// Forwards frames to the connection's router. The exported object exposes
/// only `perform(_:withReply:)`; no other capability is vended.
final class HelperConnectionExport: NSObject, PrivilegedIPCService {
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

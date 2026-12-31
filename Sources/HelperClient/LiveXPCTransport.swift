import Foundation
import PrivilegedIPC

/// Live XPC registration and transport for explicitly signed helper builds.
///
/// Default configurations omit `ZEOVPN_LIVE_XPC`; the signed local build task
/// supplies it explicitly. CI compiles this path only as a type check. Local
/// registration and runtime evidence are recorded separately from the gate
/// and from distribution signing/notarization acceptance.
#if ZEOVPN_LIVE_XPC
import ServiceManagement

/// Registers the bundled launch daemon. Registration is subject to user
/// approval; its state is observed through `SMAppService.status`.
public enum HelperRegistration {
    /// Private so no caller can reach the service, and its `unregister()`,
    /// around the gate in `unregister(after:health:)`.
    private static func service() -> SMAppService {
        SMAppService.daemon(plistName: "\(PeerCodeSigningRequirements.helperIdentifier).plist")
    }

    public static func register() throws {
        try service().register()
    }

    /// Unregisters the bundled launch daemon, but only with evidence from the
    /// helper that cleanup finished: a `.complete` begin-unregister result and
    /// a health reply, obtained after it, showing quiescing mode with zero
    /// leases. The caller supplies both values, so this is a guard against
    /// misuse by the app, not a proof. If unregistering throws, the service
    /// status is read again and a service that is no longer registered counts
    /// as success. Internal: the only way in from outside this module is
    /// `HelperRemoval.live(client:)`, which pairs it with the real client.
    static func unregister(after result: BeginUnregisterResult, health: HealthResult) throws {
        try HelperUnregistration.requirePermission(result: result, health: health)
        let service = service()
        do {
            try service.unregister()
        } catch {
            try HelperUnregistration.resolveUnregisterError(error, statusAfterwards: service.status)
        }
    }

    public static var status: SMAppService.Status {
        service().status
    }
}

/// A live transport over a Mach-service `NSXPCConnection` that requires the
/// signed helper identity before activation.
public final class LiveXPCTransport: PrivilegedIPCTransport, @unchecked Sendable {
    private let connection: NSXPCConnection

    /// `invalidated` is called once the connection can no longer be used.
    public init(
        helperRequirement: ValidatedPeerCodeSigningRequirement,
        invalidated: @escaping @Sendable () -> Void
    ) {
        connection = NSXPCConnection(
            machServiceName: PeerCodeSigningRequirements.machServiceName,
            options: .privileged
        )
        #if ZEOVPN_OPENVPN
        connection.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCChannelService.self)
        #else
        connection.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        #endif
        // Require the signed helper identity before activation. The setter only
        // accepts the pre-validated requirement value.
        connection.setCodeSigningRequirement(helperRequirement.value)
        connection.invalidationHandler = invalidated
        connection.resume()
    }

    public func send(_ request: Data) async throws -> Data {
        try await call(PrivilegedIPCService.self) { $0.perform(request, withReply: $1) }
    }

    #if ZEOVPN_OPENVPN
    public func send(_ request: Data, channel: FileHandle, over _: UInt64) async throws -> Data {
        try await call(PrivilegedIPCChannelService.self) { $0.perform(request, channel: channel, withReply: $1) }
    }
    #endif

    private func call<Service>(
        _: Service.Type, _ method: (Service, @escaping (Data?, NSError?) -> Void) -> Void
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                continuation.resume(throwing: error)
            } as? Service
            guard let proxy else {
                continuation.resume(throwing: PrivilegedHelperClientError.helperUnavailableOrUntrusted)
                return
            }
            method(proxy) { data, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data {
                    continuation.resume(returning: data)
                } else {
                    continuation.resume(throwing: PrivilegedHelperClientError.helperUnavailableOrUntrusted)
                }
            }
        }
    }

    public func invalidate() {
        connection.invalidate()
    }
}
#endif

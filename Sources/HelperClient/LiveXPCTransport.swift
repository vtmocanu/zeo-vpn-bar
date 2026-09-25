import Foundation
import PrivilegedIPC

/// Live XPC registration and transport for the signed, notarized app.
///
/// This entire lane sits behind `ZEOVPN_LIVE_XPC`, which the default SwiftPM
/// build and unsigned builds never define. CI compiles it only as a type check
/// (the live-xpc-build job), never runs it, and the live daemon lane stays
/// BLOCKED. Establishing it requires implemented M4 code (here), a
/// signed and notarized app, administrator approval, and a dedicated test
/// account. It is not exercised or claimed by the automated gate.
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

    public init(helperRequirement: ValidatedPeerCodeSigningRequirement) {
        connection = NSXPCConnection(
            machServiceName: PeerCodeSigningRequirements.machServiceName,
            options: .privileged
        )
        connection.remoteObjectInterface = NSXPCInterface(with: PrivilegedIPCService.self)
        // Require the signed helper identity before activation. The setter only
        // accepts the pre-validated requirement value.
        connection.setCodeSigningRequirement(helperRequirement.value)
        connection.resume()
    }

    public func send(_ request: Data) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let proxy = connection.remoteObjectProxyWithErrorHandler { error in
                continuation.resume(throwing: error)
            } as? PrivilegedIPCService
            guard let proxy else {
                continuation.resume(throwing: PrivilegedHelperClientError.helperUnavailableOrUntrusted)
                return
            }
            proxy.perform(request) { data, error in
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

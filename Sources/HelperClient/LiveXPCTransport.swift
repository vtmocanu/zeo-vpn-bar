import Foundation
import PrivilegedIPC

/// Live XPC registration and transport for the signed, notarized app.
///
/// This entire lane sits behind `ZEOVPN_LIVE_XPC`, which the SwiftPM build and
/// unsigned builds never define, so it is compiled out of CI and the live daemon
/// lane stays BLOCKED. Establishing it requires implemented M4 code (here), a
/// signed and notarized app, administrator approval, and a dedicated test
/// account. It is not exercised or claimed by the automated gate.
#if ZEOVPN_LIVE_XPC
import ServiceManagement

/// Registers the bundled launch daemon. Registration is subject to user
/// approval; its state is observed through `SMAppService.status`.
public enum HelperRegistration {
    public static func service() -> SMAppService {
        SMAppService.daemon(plistName: "\(PeerCodeSigningRequirements.helperIdentifier).plist")
    }

    public static func register() throws {
        try service().register()
    }

    /// Unregisters the bundled launch daemon, but only with the helper's proof
    /// that cleanup finished: a `.complete` begin-unregister result and a later
    /// health reply showing quiescing mode with zero leases. An already
    /// unregistered job counts as success.
    public static func unregister(after result: BeginUnregisterResult, health: HealthResult) throws {
        try HelperUnregistration.requirePermission(result: result, health: health)
        do {
            try service().unregister()
        } catch let error as NSError where HelperUnregistration.isAlreadyUnregistered(
            error,
            jobNotFoundDomains: jobNotFoundDomains,
            jobNotFoundCode: Int(kSMErrorJobNotFound)
        ) {
            return
        }
    }

    // The SDK exports the SMAppService error domain from macOS 15. On macOS 14
    // no domain is recognized, so an already-unregistered job surfaces as an
    // error rather than being assumed away.
    private static var jobNotFoundDomains: Set<String> {
        if #available(macOS 15.0, *) {
            return [SMAppServiceErrorDomain]
        }
        return []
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

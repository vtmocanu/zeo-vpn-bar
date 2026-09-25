import Foundation
import PrivilegedIPC
// Unsigned products stay free of ServiceManagement only because the linker
// drops this unreferenced autolinked framework; verify-app-bundle.sh checks it.
import ServiceManagement

/// Refusal to unregister the helper service.
public enum HelperUnregistrationError: Error, Equatable, Sendable {
    /// The supplied evidence does not show a quiesced helper with no remaining
    /// leases.
    case cleanupIncomplete
}

/// The gate in front of `SMAppService` unregistration.
///
/// The service may be unregistered only after `lifecycle.beginUnregister`
/// reports a complete cleanup and a `health` reply shows the helper still
/// quiescing with zero tracked leases (cleanup-pending leases count). The
/// caller must supply a health reply obtained after the begin result; an older
/// one proves nothing about the cleanup. Anything else would strand root-owned
/// lease state with no helper left to remove it.
public enum HelperUnregistration {
    public static func permitsServiceUnregistration(
        result: BeginUnregisterResult,
        health: HealthResult
    ) -> Bool {
        result.outcome == .complete
            && health.activeLeaseCount == 0
            && health.mode == .quiescing
    }

    /// Throws `cleanupIncomplete` unless `permitsServiceUnregistration` holds.
    public static func requirePermission(result: BeginUnregisterResult, health: HealthResult) throws {
        guard permitsServiceUnregistration(result: result, health: health) else {
            throw HelperUnregistrationError.cleanupIncomplete
        }
    }

    /// Decides the result of a failed unregister call from the service status
    /// read after it, never from the error's domain or code (which vary across
    /// macOS releases). A service that is no longer registered counts as
    /// success; any other status rethrows the original error.
    public static func resolveUnregisterError(_ error: any Error, statusAfterwards: SMAppService.Status) throws {
        guard statusAfterwards == .notRegistered else { throw error }
    }
}

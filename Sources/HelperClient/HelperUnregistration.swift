import Foundation
import PrivilegedIPC

/// Refusal to unregister the helper service.
public enum HelperUnregistrationError: Error, Equatable, Sendable {
    /// The helper has not proven that it is quiesced with no remaining leases.
    case cleanupIncomplete
}

/// The gate in front of `SMAppService` unregistration.
///
/// The service may be unregistered only after `lifecycle.beginUnregister`
/// reports a complete cleanup and a later `health` reply shows the helper still
/// quiescing with zero tracked leases (cleanup-pending leases count). Anything
/// else would strand root-owned lease state with no helper left to remove it.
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

    /// Whether an unregister error means the job is already gone, which counts
    /// as success. `jobNotFoundDomains` names the error domains in which
    /// `jobNotFoundCode` carries that meaning.
    public static func isAlreadyUnregistered(
        _ error: NSError,
        jobNotFoundDomains: Set<String>,
        jobNotFoundCode: Int
    ) -> Bool {
        jobNotFoundDomains.contains(error.domain) && error.code == jobNotFoundCode
    }
}

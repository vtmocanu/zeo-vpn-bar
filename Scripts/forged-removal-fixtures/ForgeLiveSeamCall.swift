// expect-error: cannot find 'LiveHelperServiceUnregistering' in scope
import HelperClient
import PrivilegedIPC

// Forged evidence handed to the live service seam directly.
func forgeSeamCall() async throws {
    let result = try BeginUnregisterResult(outcome: .complete, leases: [])
    let health = try HealthResult(mode: .quiescing, buildVersion: HelperBuildVersion(rawValue: "1")!, activeLeaseCount: 0)
    try await LiveHelperServiceUnregistering().unregisterService(after: result, health: health)
}

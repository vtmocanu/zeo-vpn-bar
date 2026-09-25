// expect-error: 'unregister' is inaccessible due to 'internal' protection level
import HelperClient
import PrivilegedIPC

// Forged evidence handed straight to the gated platform call.
func forgeRegistration() throws {
    let result = try BeginUnregisterResult(outcome: .complete, leases: [])
    let health = try HealthResult(mode: .quiescing, buildVersion: HelperBuildVersion(rawValue: "1")!, activeLeaseCount: 0)
    try HelperRegistration.unregister(after: result, health: health)
}

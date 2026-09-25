// expect-error: cannot find 'LiveHelperServiceUnregistering' in scope
import HelperClient
import PrivilegedIPC

/// A lifecycle that makes up every reply.
struct ForgedLifecycle: HelperLifecycleCalls {
    func negotiate() async throws -> NegotiateResult {
        try NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: SupportedProtocolVersions([1]))
    }
    func health() async throws -> HealthResult {
        try HealthResult(mode: .quiescing, buildVersion: HelperBuildVersion(rawValue: "1")!, activeLeaseCount: 0)
    }
    func beginUnregister(operationID: OperationID) async throws -> BeginUnregisterResult {
        try BeginUnregisterResult(outcome: .complete, leases: [])
    }
    func cancelUnregister(operationID: OperationID) async throws -> CancelUnregisterResult {
        CancelUnregisterResult(outcome: .active)
    }
}

// The forged lifecycle paired with the live service seam.
func forgeActor() -> HelperRemoval {
    HelperRemoval(lifecycle: ForgedLifecycle(), service: LiveHelperServiceUnregistering())
}

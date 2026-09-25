// expect-error: cannot convert value of type 'FakeLifecycle' to expected argument type 'PrivilegedHelperClient'
import HelperClient
import PrivilegedIPC

/// A lifecycle that makes up every reply.
struct FakeLifecycle: HelperLifecycleCalls {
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

// The public live factory handed a made-up lifecycle.
func forgeLiveFactory() -> HelperRemoval {
    HelperRemoval.live(client: FakeLifecycle())
}

// expect: compiles
@testable import HelperClient
import PrivilegedIPC

// Positive twin of ForgeLiveSeamCall: the same call, with testable access,
// must compile, so the forge's "cannot find" means hidden, not renamed.
func twin(result: BeginUnregisterResult, health: HealthResult) async throws {
    try await LiveHelperServiceUnregistering().unregisterService(after: result, health: health)
}

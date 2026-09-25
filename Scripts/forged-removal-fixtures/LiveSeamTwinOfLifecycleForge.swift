// expect: compiles
@testable import HelperClient
import PrivilegedIPC

// Positive twin of ForgeLifecycleWithLiveSeam: the same symbol, reached
// with testable access, must exist. If the seam were renamed, the forge
// would fail with "cannot find" for the wrong reason and this twin would
// catch it.
func twin(client: PrivilegedHelperClient) -> HelperRemoval {
    HelperRemoval(lifecycle: client, service: LiveHelperServiceUnregistering())
}

// expect: compiles
import HelperClient

// Positive control: the public live factory is reachable.
func control(client: PrivilegedHelperClient) -> HelperRemoval {
    HelperRemoval.live(client: client)
}

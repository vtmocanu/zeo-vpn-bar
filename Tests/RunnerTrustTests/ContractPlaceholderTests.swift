import RunnerTrust
import Testing

@Test
func runnerIdentifierIsFrozen() {
    #expect(RunnerCodeIdentity.runnerIdentifier == "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner")
    #expect(RunnerKind.openVPN.identifier == "io.github.vtmocanu.zeo-vpn-bar.openvpn-runner")
    #expect(RunnerKind.allCases.count == 2)
}

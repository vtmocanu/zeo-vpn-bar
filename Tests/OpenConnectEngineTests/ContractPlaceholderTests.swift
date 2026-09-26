import EngineRunnerProtocol
import OpenConnectEngine
import Testing

@Test
func runnerExecutableNameIsFrozen() {
    #expect(EngineRunnerProtocolContract.executableName == "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner")
}

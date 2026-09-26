import EngineRunnerProtocol
import OpenConnectRunnerCore
import Testing

@Test
func runnerModeArgumentsAreFrozen() {
    #expect(EngineRunnerProtocolContract.authModeArgument == "auth")
    #expect(EngineRunnerProtocolContract.tunnelModeArgument == "tunnel")
}

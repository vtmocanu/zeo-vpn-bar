import Darwin
import RunnerTrust

#if DEBUG
for identity in [GeneratedRunnerIdentity.identity, GeneratedRunnerIdentity.openVPN].compactMap(\.self) {
    RunnerIdentityRegistry.install(identity)
}
OpenVPNLane.run(CommandLine.arguments)
#else
exit(EX_UNAVAILABLE)
#endif

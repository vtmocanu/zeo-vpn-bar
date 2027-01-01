import Darwin
import RunnerTrust

#if DEBUG || ZEOVPN_OPENVPN_LANE
for identity in [GeneratedRunnerIdentity.identity, GeneratedRunnerIdentity.openVPN].compactMap(\.self) {
    RunnerIdentityRegistry.install(identity)
}
OpenVPNLane.run(CommandLine.arguments)
#else
exit(EX_UNAVAILABLE)
#endif

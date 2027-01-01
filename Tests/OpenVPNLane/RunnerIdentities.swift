import RunnerTrust

#if !ZEOVPN_OPENVPN_LANE
/// Scripts/build-openvpn-lane.sh compiles the program with the generated
/// identities of the signed runners beside it. Every other build has none, so
/// it can start no runner.
enum GeneratedRunnerIdentity {
    static let identity: RunnerCodeIdentity? = nil
    static let openVPN: RunnerCodeIdentity? = nil
}
#endif

import RunnerTrust
import ZeoVPNBarUI

// Before anything else: this start may be a certificate check, not the app.
CertificateCheckMode.runIfRequested()

// GeneratedRunnerIdentity is a build product of the Generate Runner Identity
// phase. A runner without an identity (every one in Release, and the OpenVPN
// one unless the build has it) fails its verification: it cannot be started.
for identity in [GeneratedRunnerIdentity.identity, GeneratedRunnerIdentity.openVPN].compactMap(\.self) {
    RunnerIdentityRegistry.install(identity)
}
#if ZEOVPN_OPENVPN_PROOF
OpenVPNProofMode.runIfRequested()
#endif
ZeoVPNBarApplication.main()

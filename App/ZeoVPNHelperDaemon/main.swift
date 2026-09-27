import RunnerTrust
import ZeoVPNHelperCore

// GeneratedRunnerIdentity is a build product of the Generate Runner Identity
// phase. With no identity (Release), nothing is installed and every runner
// verification fails closed.
if let identity = GeneratedRunnerIdentity.identity {
    RunnerIdentityRegistry.install(identity)
}
ZeoVPNHelperBootstrap.run()

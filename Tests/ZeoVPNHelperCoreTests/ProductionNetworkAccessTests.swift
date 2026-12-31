import Darwin
import PrivilegedIPC
import Testing
@testable import ZeoVPNHelperCore

/// Which builds can change this Mac's routes and DNS at all.
struct ProductionNetworkAccessTests {
    @Test("a route-slice helper has the real route table")
    func routeSliceBuild() {
        #expect(EngineEnvironment.production(runnerSource: "/nonexistent").routes is POSIXRouteTable)
    }
}

@testable import RunnerTrust
import Testing

@Suite("RunnerTrust: the ad hoc build marker")
struct AdHocBuildMarkerTests {
    /// The bundle check searches executables for these exact bytes.
    @Test
    func aDebugBuildCarriesTheFrozenMarker() throws {
        #expect(RunnerVerifier.path == .adHoc, "a debug test build compiles the ad hoc path")
        let marker = try #require(RunnerVerifier.adHocBuildMarker)
        #expect(marker.description == "ZEOVPN-ADHOC-RUNNER-VERIFIER-v1")
    }
}

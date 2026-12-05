import SessionBrokerCore
import Testing

func report(_ caseID: String, _ status: String, _ reason: String = "r") -> LaneReport {
    LaneReport(caseID: caseID, status: status, reason: reason)
}

@Suite struct AllowlistTests {
    @Test func m1AllowsRootCasesOnly() {
        #expect(LaneAllowlist.invocations.map(\.id) == ["root-cases"])
        let lane = LaneAllowlist.rootCases
        #expect(lane.executable == .lane)
        #expect(lane.arguments == ["--root-cases"])
        #expect(lane.files == [.lane, .fixture, .runner])
        #expect(LaneAllowlist.invocation(named: "root-cases") == lane)
        #expect(LaneAllowlist.invocation(named: "route-slice") == nil)
        #expect(LaneAllowlist.invocation(named: "--root-cases") == nil)
    }

    @Test func rootCasesExitTable() {
        let classify = LaneAllowlist.rootCases.classify
        #expect(classify(0, []) == .pass)
        #expect(classify(69, []) == .safetyStop("lane reported unrestored or blocked state (exit 69)"))
        #expect(classify(70, []) == .fail("a root case failed (exit 70)"))
        #expect(classify(130, []) == .partial("lane interrupted (exit 130)"))
        #expect(classify(77, []) == .fail("lane refused (exit 77)"))
        #expect(classify(64, []) == .fail("unexpected lane exit 64"))
        #expect(classify(1, []) == .fail("unexpected lane exit 1"))
        #expect(classify(-1, []) == .fail("unexpected lane exit -1"))
    }

    @Test func aCleanupFailLineIsASafetyStopWhateverTheExit() {
        let classify = LaneAllowlist.rootCases.classify
        for exit: Int32 in [0, 64, 70, 77, 130] {
            for caseID in ["root-cleanup", "installed-products"] {
                let verdict = classify(exit, [report("entry", "pass"), report(caseID, "fail")])
                #expect(verdict == .safetyStop("lane cleanup failed (exit \(exit))"))
                #expect(verdict.keepsRecoveryBundle)
            }
        }
        // Only a fail status on those two cases counts.
        #expect(classify(0, [report("root-cleanup", "pass"), report("installed-products", "blocked")]) == .pass)
        #expect(classify(0, [report("other", "fail")]) == .pass)
    }

    @Test func theMacOS14LineIsIgnored() {
        #expect(LaneAllowlist.rootCases.classify(0, [report("macos-14", "blocked", "no-host")]) == .pass)
    }

    @Test func onlyASafetyStopKeepsTheBundle() {
        #expect(!LaneVerdict.pass.keepsRecoveryBundle)
        #expect(!LaneVerdict.fail("x").keepsRecoveryBundle)
        #expect(!LaneVerdict.partial("x").keepsRecoveryBundle)
        #expect(LaneVerdict.safetyStop("x").keepsRecoveryBundle)
    }

    @Test func parsesOnlyExactReportLines() {
        let line = #"{"caseID":"root-cleanup","reason":"owned-resource-cleanup-incomplete","status":"fail"}"#
        #expect(LaneReport.parse(Array(line.utf8)) == report("root-cleanup", "fail", "owned-resource-cleanup-incomplete"))
        for bad in [
            "not json",
            #"{"caseID":"a","status":"fail"}"#,
            #"{"caseID":"a","reason":"r","status":"fail","extra":1}"#,
            #"{"caseID":"a","reason":"r","status":1}"#,
            #"{"caseID":"a","caseID":"b","reason":"r","status":"fail"}"#,
            #"["a"]"#,
        ] {
            #expect(LaneReport.parse(Array(bad.utf8)) == nil, "\(bad)")
        }
        let long = #"{"caseID":"a","reason":""# + String(repeating: "x", count: LaneReport.maximumLineBytes) + #"","status":"fail"}"#
        #expect(LaneReport.parse(Array(long.utf8)) == nil)
    }
}

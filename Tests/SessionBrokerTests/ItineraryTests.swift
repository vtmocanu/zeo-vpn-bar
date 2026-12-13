import SessionBrokerCore
import Testing

func manifest(_ phases: String) throws -> SessionManifest { try parse(manifestJSON(phases: phases)) }

@Suite struct ItineraryTests {
    static let allTokens = [
        "quiescence-root", "baseline-root", "lane-root-cases", "verify-root-cases", "snapshot-root",
        "wait-install", "quiescence-app", "baseline-app", "wait-fixture-checks",
        "quiescence-final", "snapshot-app", "cleanup",
    ]

    @Test func allPhasesOrder() throws {
        let itinerary = Itinerary(manifest: try manifest("all"))
        #expect(itinerary.steps.map(\.token) == Self.allTokens)
        #expect(Set(itinerary.steps.map(\.token)).count == itinerary.steps.count)
    }

    @Test func rootHelperOmitsOnlyTheFixtureWait() throws {
        let itinerary = Itinerary(manifest: try manifest("root,helper"))
        #expect(itinerary.steps.map(\.token) == Self.allTokens.filter { $0 != "wait-fixture-checks" })
    }

    @Test func phaseReferences() {
        let lane = LaneAllowlist.rootCases
        #expect(SessionStep.quiescence(.root).phaseReference == .untouched)
        #expect(SessionStep.takeBaseline(.root).phaseReference == .baseline(.root))
        #expect(SessionStep.lane(lane).phaseReference == .baseline(.root))
        #expect(SessionStep.verifyLane(lane).phaseReference == .baseline(.root))
        #expect(SessionStep.snapshot(.root).phaseReference == .baseline(.root))
        #expect(SessionStep.wait(.appAndHelperInstall).phaseReference == .none)
        #expect(SessionStep.quiescence(.app).phaseReference == .none)
        #expect(SessionStep.takeBaseline(.app).phaseReference == .baseline(.app))
        #expect(SessionStep.wait(.fixtureChecks).phaseReference == .baseline(.app))
        #expect(SessionStep.quiescence(.final).phaseReference == .baseline(.app))
        #expect(SessionStep.snapshot(.app).phaseReference == .baseline(.app))
        #expect(SessionStep.cleanup.phaseReference == .baseline(.app))
    }

    @Test func aBaselineCountsOnlyOnceItsCaptureSucceeds() throws {
        let itinerary = Itinerary(manifest: try manifest("all"))
        var cursor = ItineraryCursor(itinerary)
        #expect(cursor.restorationReference == .untouched)
        var seen: [String: RestorationReference] = [:]
        var running: [String: RestorationReference] = [:]
        for step in itinerary.steps {
            _ = cursor.accept(.next(step.token))
            running[step.token] = cursor.restorationReference
            cursor.finishStep()
            seen[step.token] = cursor.restorationReference
        }
        // Capture in progress is unknown; the baseline applies once captured.
        #expect(running["baseline-root"] == .unknown)
        #expect(seen["baseline-root"] == .captured(.root))
        #expect(running["lane-root-cases"] == .captured(.root))
        #expect(seen["wait-install"] == .unknown)
        #expect(seen["quiescence-app"] == .unknown)
        #expect(running["baseline-app"] == .unknown)
        #expect(seen["baseline-app"] == .captured(.app))
        // The recorded F holds through the final snapshot and cleanup.
        #expect(running["wait-fixture-checks"] == .captured(.app))
        #expect(running["snapshot-app"] == .captured(.app))
        #expect(running["cleanup"] == .captured(.app))
        #expect(seen["cleanup"] == .captured(.app))
        #expect(cursor.captured == [.root, .app])
        #expect(running["quiescence-root"] == .untouched)
    }

    @Test func aFailedCaptureLeavesRestorationUnknown() throws {
        for (prefix, token, baseline) in [(1, "baseline-root", Baseline.root), (7, "baseline-app", .app)] {
            var cursor = try cursorAfter(prefix)
            #expect(cursor.accept(.next(token)) == .run(.takeBaseline(baseline)))
            cursor.finishStep(succeeded: false)
            #expect(cursor.aborted == .stepFailed(token))
            #expect(!cursor.captured.contains(baseline))
            #expect(cursor.restorationReference == .unknown)
            #expect(cursor.accept(.next("anything")) == .abort(.stepFailed(token)))
        }
    }

    @Test func endOfInputDuringACaptureLeavesRestorationUnknown() throws {
        var cursor = try cursorAfter(7)
        #expect(cursor.captured == [.root])
        _ = cursor.accept(.next("baseline-app"))
        #expect(cursor.accept(.endOfInput) == .abort(.endOfInput))
        #expect(cursor.restorationReference == .unknown)
        // Even if the capture then completes, an aborted session never adopts it.
        cursor.finishStep()
        #expect(cursor.captured == [.root])
        #expect(cursor.restorationReference == .unknown)
    }

    @Test func aFailedLaneKeepsRAsTheReference() throws {
        var cursor = try cursorAfter(2)
        _ = cursor.accept(.next("lane-root-cases"))
        cursor.finishStep(succeeded: false)
        #expect(cursor.aborted == .stepFailed("lane-root-cases"))
        #expect(cursor.restorationReference == .captured(.root))
    }

    @Test func runsEveryStepInOrderOnce() throws {
        let itinerary = Itinerary(manifest: try manifest("all"))
        var cursor = ItineraryCursor(itinerary)
        for step in itinerary.steps {
            #expect(cursor.accept(.next(step.token)) == .run(step))
            #expect(cursor.currentStep == step)
            #expect(!cursor.isTerminal)
            cursor.finishStep()
        }
        #expect(cursor.isTerminal)
        #expect(cursor.aborted == nil)
        #expect(cursor.accept(.next("cleanup")) == .abort(.finished))
    }

    private func cursorAfter(_ count: Int) throws -> ItineraryCursor {
        let itinerary = Itinerary(manifest: try manifest("all"))
        var cursor = ItineraryCursor(itinerary)
        for step in itinerary.steps.prefix(count) {
            _ = cursor.accept(.next(step.token))
            cursor.finishStep()
        }
        return cursor
    }

    @Test func replayAborts() throws {
        var cursor = try cursorAfter(3)
        #expect(cursor.accept(.next("lane-root-cases")) == .abort(.wrongStep(expected: "verify-root-cases", got: "lane-root-cases")))
        #expect(cursor.isTerminal)
    }

    @Test func skippingAborts() throws {
        var cursor = try cursorAfter(0)
        #expect(cursor.accept(.next("lane-root-cases")) == .abort(.wrongStep(expected: "quiescence-root", got: "lane-root-cases")))
    }

    @Test func reorderingAborts() throws {
        var cursor = try cursorAfter(1)
        #expect(cursor.accept(.next("quiescence-root")) == .abort(.wrongStep(expected: "baseline-root", got: "quiescence-root")))
    }

    @Test func unknownTokenAborts() throws {
        var cursor = try cursorAfter(2)
        #expect(cursor.accept(.next("lane-route-slice")) == .abort(.wrongStep(expected: "lane-root-cases", got: "lane-route-slice")))
    }

    @Test func skippingStraightToCleanupAborts() throws {
        var cursor = try cursorAfter(2)
        #expect(cursor.accept(.next("cleanup")) == .abort(.wrongStep(expected: "lane-root-cases", got: "cleanup")))
    }

    @Test func aSecondCommandWhileAStepRunsAborts() throws {
        var cursor = try cursorAfter(2)
        #expect(cursor.accept(.next("lane-root-cases")) == .run(.lane(LaneAllowlist.rootCases)))
        #expect(cursor.accept(.next("verify-root-cases")) == .abort(.busy))
        // Even an explicit abort while busy reports busy: the running step is
        // what the broker must cancel.
        var other = try cursorAfter(2)
        _ = other.accept(.next("lane-root-cases"))
        #expect(other.accept(.abort) == .abort(.busy))
        #expect(other.currentStep == .lane(LaneAllowlist.rootCases))
        // A request to keep the evidence is never lost to the busy reason.
        var keeping = try cursorAfter(2)
        _ = keeping.accept(.next("lane-root-cases"))
        #expect(keeping.accept(.abortKeepingEvidence("c")) == .abort(.keepEvidence("c")))
    }

    @Test func abortInvalidOversizeAndEOFAllAbort() throws {
        let cases: [(BrokerCommand, AbortReason)] = [
            (.abort, .requested), (.invalid, .invalidCommand), (.oversize, .oversizeLine), (.endOfInput, .endOfInput),
            (.abortKeepingEvidence("x"), .keepEvidence("x")),
        ]
        for (command, reason) in cases {
            var cursor = try cursorAfter(4)
            #expect(cursor.accept(command) == .abort(reason))
            #expect(cursor.isTerminal)
        }
    }

    @Test func nothingRunsAfterAnAbort() throws {
        var cursor = try cursorAfter(2)
        _ = cursor.accept(.abort)
        #expect(cursor.accept(.next("lane-root-cases")) == .abort(.requested))
        #expect(cursor.nextIndex == 2)
    }
}

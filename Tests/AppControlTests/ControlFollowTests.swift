import AppControl
import Foundation
import Testing

@Suite("Control follow queue: bounded, drop-oldest, finish", .timeLimit(.minutes(1)))
struct ControlFollowQueueTests {
    @Test("the dropped count rides on the next delivered event and then resets")
    func dropCountResets() {
        let queue = ControlFollowQueue(capacity: 2)
        for index in 0..<5 { queue.push(Fixture.event("e\(index)")) }
        #expect(queue.next(timeout: 1) == .event(Fixture.event("e3").dropping(3)))
        #expect(queue.next(timeout: 1) == .event(Fixture.event("e4")))
        queue.push(Fixture.event("e5"))
        #expect(queue.next(timeout: 1) == .event(Fixture.event("e5")))
    }

    @Test("finish still delivers queued events, then reports finished and ignores later pushes")
    func finishDrainsFirst() {
        let queue = ControlFollowQueue(capacity: 4)
        queue.push(Fixture.event("a"))
        queue.push(Fixture.event("b"))
        queue.finish()
        queue.push(Fixture.event("late"))
        #expect(queue.next(timeout: 1) == .event(Fixture.event("a")))
        #expect(queue.next(timeout: 1) == .event(Fixture.event("b")))
        #expect(queue.next(timeout: 1) == .finished)
        #expect(queue.next(timeout: 1) == .finished)
    }

    @Test("next on an empty queue times out after its timeout")
    func nextTimesOut() {
        let queue = ControlFollowQueue(capacity: 4)
        let start = Date()
        #expect(queue.next(timeout: 0.2) == .timedOut)
        let elapsed = Date().timeIntervalSince(start)
        #expect(elapsed >= 0.15)
        #expect(elapsed < 2)
    }

    @Test("finish wakes a waiting reader")
    func finishWakesReader() {
        let queue = ControlFollowQueue(capacity: 4)
        let result = Locked<ControlFollowQueue.Next?>(nil)
        let run = BackgroundRun { result.set(queue.next(timeout: 30)) }
        usleep(50_000)
        queue.finish()
        #expect(run.wait(seconds: 5))
        #expect(result.get() == .finished)
    }
}

@Suite("Control diagnostics follower: exact with a count, best-effort helper alignment without one", .timeLimit(.minutes(1)))
struct ControlDiagnosticsFollowerTests {
    private func snapshot(
        _ attempt: String? = "a", appended: UInt64 = 0, local: [String] = [], helperAppended: UInt64? = nil, helper: [String] = []
    ) -> ControlDiagnosticsSnapshot {
        ControlDiagnosticsSnapshot(attempt: attempt, localAppended: appended, localWindow: local,
                                   helperAppended: helperAppended, helperWindow: helper)
    }

    private func advance(from shown: ControlDiagnosticsSnapshot, to next: ControlDiagnosticsSnapshot) -> ControlLogEvent? {
        var follower = ControlDiagnosticsFollower(shown: shown)
        return follower.advance(to: next, id: "p-1", name: "Profile 1")
    }

    private func lines(_ prefix: String, _ range: ClosedRange<Int>) -> [String] { range.map { "\(prefix)\($0)" } }

    @Test("app lines: appended 3 then 5 yields exactly the last two lines")
    func exactAppDelta() throws {
        let event = try #require(advance(
            from: snapshot(appended: 3, local: lines("l", 1...3)),
            to: snapshot(appended: 5, local: lines("l", 1...5))
        ))
        #expect(event.lines == ["l4", "l5"])
        #expect(event.skippedLines == 0)
        #expect(!event.helperLinesMayBeMissing)
        #expect(!event.attemptEnded && !event.attemptStarted)
        #expect(event.droppedFrames == 0)
    }

    @Test("app lines: a counter jump past the window yields the full window and the exact skipped count")
    func counterJumpBeyondWindow() throws {
        let event = try #require(advance(
            from: snapshot(appended: 3, local: lines("l", 1...3)),
            to: snapshot(appended: 13, local: lines("l", 10...13))
        ))
        #expect(event.lines == lines("l", 10...13))
        #expect(event.skippedLines == 6)
    }

    @Test("app lines: an identical window with a higher count still yields the repeated line")
    func repeatedIdenticalLine() throws {
        let window = ["same", "same", "same"]
        let event = try #require(advance(
            from: snapshot(appended: 3, local: window),
            to: snapshot(appended: 4, local: window)
        ))
        #expect(event.lines == ["same"])
        #expect(event.skippedLines == 0)
    }

    @Test("helper lines: new lines after the overlap are sent, with no missing flag")
    func helperAfterOverlap() throws {
        let event = try #require(advance(
            from: snapshot(helper: lines("h", 1...3)),
            to: snapshot(helper: lines("h", 2...5))
        ))
        #expect(event.lines == ["h4", "h5"])
        #expect(!event.helperLinesMayBeMissing)
    }

    @Test("counted helper lines: repeated text that leaves the window unchanged is sent, and what left the window is counted")
    func countedHelperLines() throws {
        let full = Array(repeating: "tick", count: 16)
        let repeated = try #require(advance(from: snapshot(helperAppended: 20, helper: full), to: snapshot(helperAppended: 22, helper: full)))
        #expect(repeated.lines == ["tick", "tick"])
        #expect(repeated.skippedLines == 0 && !repeated.helperLinesMayBeMissing)

        let jump = try #require(advance(
            from: snapshot(appended: 1, local: ["l1"], helperAppended: 3, helper: lines("h", 1...3)),
            to: snapshot(appended: 4, local: lines("l", 3...4), helperAppended: 30, helper: lines("h", 15...30))
        ))
        #expect(jump.lines == lines("l", 3...4) + lines("h", 15...30))
        #expect(jump.skippedLines == 1 + 11)
        #expect(!jump.helperLinesMayBeMissing)

        #expect(advance(from: snapshot(helperAppended: 20, helper: full), to: snapshot(helperAppended: 20, helper: full)) == nil)
    }

    @Test("counted helper lines: the first poll after none is exact; a window shown without a count, or a count that falls, is aligned")
    func countedHelperTransitions() throws {
        let first = try #require(advance(from: snapshot(), to: snapshot(helperAppended: 18, helper: lines("h", 3...18))))
        #expect(first.lines == lines("h", 3...18))
        #expect(first.skippedLines == 2)

        let known = try #require(advance(from: snapshot(helper: lines("h", 1...3)), to: snapshot(helperAppended: 5, helper: lines("h", 1...5))))
        #expect(known.lines == ["h4", "h5"])
        let fallen = try #require(advance(from: snapshot(helperAppended: 9, helper: ["h9"]), to: snapshot(helperAppended: 1, helper: ["z1"])))
        #expect(fallen.lines == ["z1"])
        #expect(fallen.helperLinesMayBeMissing)
    }

    @Test("documented limitation without a count: an unchanged full 16-line helper window reports nothing, even if identical lines arrived")
    func documentedLimitationUnchangedHelperWindow() {
        let full = Array(repeating: "tick", count: 16)
        #expect(advance(from: snapshot(helper: full), to: snapshot(helper: full)) == nil)
    }

    @Test("documented limitation without a count: repeated text makes the overlap look longer, so a changed full window undercounts")
    func documentedLimitationMisleadingOverlap() throws {
        // Previous window: a then fifteen x. Truly arrived: x, x, x, x, b.
        // The real new window is the last 16 of all 21 lines: fifteen x then b.
        let previous = ["a"] + Array(repeating: "x", count: 15)
        let arrived = ["x", "x", "x", "x", "b"]
        let next = Array((previous + arrived).suffix(16))
        #expect(next == Array(repeating: "x", count: 15) + ["b"])

        let event = try #require(advance(from: snapshot(helper: previous), to: snapshot(helper: next)))
        #expect(event.lines == ["b"])
        #expect(event.lines.count < arrived.count)
        #expect(!event.helperLinesMayBeMissing)
    }

    @Test("helper lines: a changed window with no overlap flags possibly missing lines")
    func helperNoOverlap() throws {
        let event = try #require(advance(
            from: snapshot(helper: ["h1", "h2"]),
            to: snapshot(helper: ["z1", "z2"])
        ))
        #expect(event.lines == ["z1", "z2"])
        #expect(event.helperLinesMayBeMissing)
    }

    @Test("helper lines: a first window after an empty one is not flagged missing")
    func helperFromEmpty() throws {
        let event = try #require(advance(from: snapshot(), to: snapshot(helper: ["h1"])))
        #expect(event.lines == ["h1"])
        #expect(!event.helperLinesMayBeMissing)
    }

    @Test("a new attempt is flagged and its lines are counted from zero")
    func attemptChange() throws {
        let event = try #require(advance(
            from: snapshot("a", appended: 9, local: lines("old", 6...9), helper: ["h1"]),
            to: snapshot("b", appended: 2, local: ["n1", "n2"], helper: ["h1"])
        ))
        #expect(event.attemptEnded && event.attemptStarted)
        #expect(event.lines == ["n1", "n2", "h1"])
        #expect(event.skippedLines == 0)
        #expect(!event.helperLinesMayBeMissing)
    }

    @Test("an attempt ending (to none) is flagged as ended, not started, even with no lines")
    func attemptEnds() throws {
        let event = try #require(advance(from: snapshot("a", appended: 2, local: ["x", "y"]), to: .idle))
        #expect(event.attemptEnded)
        #expect(!event.attemptStarted)
        #expect(event.lines.isEmpty)
    }

    @Test("an attempt starting from none is flagged as started, not ended")
    func attemptStartsFromIdle() throws {
        let event = try #require(advance(from: .idle, to: snapshot("a", appended: 1, local: ["x"])))
        #expect(event.attemptStarted)
        #expect(!event.attemptEnded)
        #expect(event.lines == ["x"])
    }

    @Test("no change yields no event, and a follower only reports each line once")
    func noChange() {
        let shown = snapshot(appended: 2, local: ["a", "b"], helper: ["h"])
        #expect(advance(from: shown, to: shown) == nil)

        var follower = ControlDiagnosticsFollower(shown: shown)
        let next = snapshot(appended: 3, local: ["a", "b", "c"], helper: ["h"])
        #expect(follower.advance(to: next, id: "p-1", name: "Profile 1")?.lines == ["c"])
        #expect(follower.advance(to: next, id: "p-1", name: "Profile 1") == nil)
    }
}

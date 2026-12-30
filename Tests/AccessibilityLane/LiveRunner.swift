#if DEBUG
import Darwin
import Foundation

/// How a live step ends when it does not pass. The reasons are literals, so
/// text read from the app can never reach the output.
enum LiveStop: Error {
    /// The app did something wrong.
    case failed(StaticString)
    /// Something outside the app got in the way, such as a click by the user.
    case blocked(StaticString)
    /// The app did not answer; a wait asks again.
    case unreadable
    case interrupted
    case outOfTime
}

/// One named check. A blocked step is tried once more.
struct LiveStep {
    let id: StaticString
    let seconds: Double
    /// False for evidence a run can do without, such as screenshots.
    var required = true
    /// Without this one the later steps can show nothing, so none is tried.
    var needed = false
    let run: () throws -> Void
}

nonisolated(unsafe) private(set) var liveSignal: sig_atomic_t = 0

func watchLiveSignals() {
    for number in [SIGINT, SIGTERM, SIGHUP] { signal(number) { liveSignal = $0 } }
}

/// The time limits every wait in a run obeys.
final class LiveClock {
    private let now: () -> ContinuousClock.Instant
    private let pause: (Double) -> Void
    private let signalled: () -> Bool
    private let runEnd: ContinuousClock.Instant
    /// Clean-up has the time from `runEnd` to here for itself.
    private let cleanUpEnd: ContinuousClock.Instant
    private var stepEnd: ContinuousClock.Instant
    /// Clean-up goes on after an interrupt and after the run's own limit.
    private var cleaningUp = false
    /// Seconds since the last input of any kind, also the check's own.
    private let idle: () -> Double
    private var lastOwnInput: ContinuousClock.Instant
    /// Somebody typed, clicked or moved the pointer. It stays so.
    private(set) var isUsedByOthers = false
    private var personIsAsked = false

    init(runSeconds: Double, cleanUpSeconds: Double, now: @escaping () -> ContinuousClock.Instant = { .now },
         pause: @escaping (Double) -> Void = { Thread.sleep(forTimeInterval: $0) },
         signalled: @escaping () -> Bool = { liveSignal != 0 }, idle: @escaping () -> Double = { .infinity }) {
        self.now = now
        self.pause = pause
        self.signalled = signalled
        self.idle = idle
        lastOwnInput = now()
        runEnd = now().advanced(by: .seconds(runSeconds))
        cleanUpEnd = runEnd.advanced(by: .seconds(cleanUpSeconds))
        stepEnd = runEnd
    }

    var time: ContinuousClock.Instant { now() }

    /// To be called right after every event the check sends itself.
    func sentInput() { lastOwnInput = now() }

    /// A signal, or input that is not ours, ends the run; clean-up goes on.
    /// Input within 0.3 seconds of our own is not noticed, and an idle time
    /// that cannot be right counts as input.
    private func isInterrupted() -> Bool { noticeOthers() || signalled() }

    /// Looks now, and remembers it.
    @discardableResult
    func noticeOthers() -> Bool {
        if !isUsedByOthers, !personIsAsked {
            let seconds = idle(), own = lastOwnInput.duration(to: now()) / .seconds(1)
            isUsedByOthers = seconds.isNaN || seconds < 0 || seconds + 0.3 < own
        }
        return isUsedByOthers
    }

    /// While `body` runs, input does not end the run: a person was asked for it.
    /// `body` must find out that it was what they were asked for.
    func withPerson<T>(_ body: () throws -> T) throws -> T {
        try check()
        personIsAsked = true
        defer {
            personIsAsked = false
            lastOwnInput = now()
        }
        return try body()
    }

    /// The earlier of this many seconds from now and the current limit.
    func limit(_ seconds: Double) -> ContinuousClock.Instant { min(stepEnd, now().advanced(by: .seconds(seconds))) }
    /// Whether the current step has this much left, for work it can do without.
    func stepHasSpare(_ seconds: Double) -> Bool { now().advanced(by: .seconds(seconds)) < stepEnd }
    /// Whether this much is left before the time that belongs to clean-up.
    func hasSpare(_ seconds: Double) -> Bool { !isInterrupted() && now().advanced(by: .seconds(seconds)) < runEnd }

    func begin(step seconds: Double) {
        cleaningUp = false
        stepEnd = min(runEnd, now().advanced(by: .seconds(seconds)))
    }

    func begin(cleanUp seconds: Double) {
        cleaningUp = true
        stepEnd = min(cleanUpEnd, now().advanced(by: .seconds(seconds)))
    }

    /// The last look at the state has this much after the end of clean-up's
    /// own time, and no more: the hard stop comes soon after.
    func begin(last seconds: Double) {
        cleaningUp = true
        stepEnd = min(cleanUpEnd, now()).advanced(by: .seconds(seconds))
    }

    func check() throws {
        // Clean-up goes on, but the run no longer counts.
        noticeOthers()
        if cleaningUp {
            if now() >= stepEnd { throw LiveStop.outOfTime }
            return
        }
        if isInterrupted() { throw LiveStop.interrupted }
        if now() >= runEnd { throw LiveStop.outOfTime }
        if now() >= stepEnd { throw LiveStop.failed("step-time-limit") }
    }

    /// Polls until `attempt` gives a value; otherwise `reason` says what never came.
    func wait<T>(_ seconds: Double, _ reason: StaticString, for attempt: () throws -> T?) throws -> T {
        let end = now().advanced(by: .seconds(seconds))
        while true {
            try check()
            do { if let value = try attempt() { return value } } catch LiveStop.unreadable {}
            if now() >= end { throw LiveStop.failed(reason) }
            pause(0.1)
        }
    }
}

/// What must be put back, last registered first. Each action runs once.
final class LiveCleanUp {
    final class Action {
        let id: StaticString
        fileprivate let body: () throws -> Void
        fileprivate var done = false
        private var needed: [Action] = []
        fileprivate init(_ id: StaticString, _ body: @escaping () throws -> Void) { self.id = id; self.body = body }

        /// This one is only right once the other succeeded; until then it stays owed.
        func waits(for other: Action) { needed.append(other) }

        /// Runs it now; after success it is not run again at the end.
        func run() throws {
            guard !done else { return }
            guard needed.allSatisfy(\.done) else { throw LiveStop.failed("earlier-clean-up-owed") }
            try body()
            done = true
        }
    }

    private var actions: [Action] = []
    /// How many are still owed, the one that is running included.
    var owed: Int { actions.count { !$0.done } }
    /// Marks a point; `run(since:)` puts back what was registered after it.
    var mark: Int { actions.count }

    /// Puts back what an unfinished step left, so the next one starts fresh.
    /// What fails here stays owed for the end of the run; false if any did.
    func run(since mark: Int, clock: LiveClock, secondsEach: Double) -> Bool {
        for action in actions[mark...].reversed() where !action.done {
            clock.begin(cleanUp: secondsEach)
            try? action.run()
        }
        return actions[mark...].allSatisfy(\.done)
    }

    @discardableResult
    func add(_ id: StaticString, _ body: @escaping () throws -> Void) -> Action {
        let action = Action(id, body)
        actions.append(action)
        return action
    }

    /// Runs everything still owed, even after one fails; false if any failed.
    func runAll(clock: LiveClock, secondsEach: Double, report: (StaticString, String, String) -> Void) -> Bool {
        var clean = true
        for action in actions.reversed() where !action.done {
            clock.begin(cleanUp: secondsEach)
            do { try action.run() } catch {
                clean = false
                report(action.id, "fail", "clean-up-failed")
            }
        }
        return clean
    }
}

enum LiveExit: Int32 {
    case passed = 0
    /// A required check failed or stayed blocked; the state is clean.
    case checksFailed = 1
    /// Something may be left over. Do not go on.
    case notClean = 2
    case usage = 64
    /// Nothing was clicked: the app, the helper or the fixture profiles are not ready.
    case notReady = 69
    /// The time limit or an interrupt ended the run; the state is clean.
    case stopped = 75
    case accessibilityMissing = 77
    /// Only from the permission test.
    case screenRecordingMissing = 78

    /// A run somebody disturbed says nothing about the app, whatever its steps
    /// said. A state that is not clean comes before everything else.
    func ending(clean: Bool, disturbed: Bool) -> LiveExit { !clean ? .notClean : disturbed ? .stopped : self }
}

enum LiveRunner {
    typealias Report = (StaticString, String, String) -> Void

    /// Runs the steps in order. A failed step does not stop the later ones,
    /// unless what it changed could not be put back.
    static func run(_ steps: [LiveStep], clock: LiveClock, cleanUp: LiveCleanUp, secondsEach: Double,
                    notPassed: (StaticString) -> Void = { _ in }, report: Report) -> LiveExit {
        var result = LiveExit.passed
        for (index, step) in steps.enumerated() {
            var attempt = 1
            while true {
                let mark = cleanUp.mark
                clock.begin(step: step.seconds)
                let state: String, reason: String
                do {
                    try clock.check()
                    try step.run()
                    report(step.id, "pass", attempt == 1 ? "ok" : "ok-second-try")
                    break
                } catch LiveStop.interrupted, LiveStop.outOfTime {
                    for left in steps[index...] { report(left.id, "blocked", "run-stopped") }
                    return .stopped
                } catch LiveStop.blocked(let why) {
                    (state, reason) = ("blocked", "\(why)")
                } catch LiveStop.failed(let why) {
                    (state, reason) = ("fail", "\(why)")
                } catch LiveStop.unreadable {
                    (state, reason) = ("blocked", "app-did-not-answer")
                } catch {
                    (state, reason) = ("fail", "unexpected-error")
                }
                notPassed(step.id)
                let putBack = cleanUp.run(since: mark, clock: clock, secondsEach: secondsEach)
                if putBack, state == "blocked", attempt == 1, step.required { attempt = 2; continue }
                report(step.id, state, reason)
                if step.required { result = .checksFailed }
                guard putBack else {
                    for left in steps[(index + 1)...] { report(left.id, "blocked", "earlier-clean-up-failed") }
                    return .checksFailed
                }
                guard !step.needed else {
                    for left in steps[(index + 1)...] { report(left.id, "blocked", "needed-step-not-passed") }
                    return .checksFailed
                }
                break
            }
        }
        return result
    }
}
#endif

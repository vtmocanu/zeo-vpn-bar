import Darwin
import FixtureDNSActivationStore
import FixtureDNSRecord
import Foundation
import SessionBrokerCore

/// Elapsed time since the session started. Injected so tests can move time.
public protocol SessionClock: Sendable {
    func now() -> Duration
}

public struct MonotonicSessionClock: SessionClock {
    private let origin = ContinuousClock.now
    public init() {}
    public func now() -> Duration { ContinuousClock.now - origin }
}

/// The approved step deadlines and the session lifetime.
public struct SessionDeadlines: Sendable {
    public var quiescence: Duration
    public var baseline: Duration
    public var snapshot: Duration
    public var lane: Duration
    public var verify: Duration
    /// From the end of the install wait step to the next command.
    public var installWait: Duration
    /// From the end of the fixture-checks wait step to the next command.
    public var fixtureWait: Duration
    public var cleanup: Duration
    /// From the end of any other step to the next command: the runner sends
    /// it automatically, so a long gap means the runner is stuck.
    public var idle: Duration
    public var lifetime: Duration

    public init(quiescence: Duration, baseline: Duration, snapshot: Duration, lane: Duration, verify: Duration,
                installWait: Duration, fixtureWait: Duration, cleanup: Duration, idle: Duration, lifetime: Duration) {
        self.quiescence = quiescence
        self.baseline = baseline
        self.snapshot = snapshot
        self.lane = lane
        self.verify = verify
        self.installWait = installWait
        self.fixtureWait = fixtureWait
        self.cleanup = cleanup
        self.idle = idle
        self.lifetime = lifetime
    }

    public static let production = SessionDeadlines(
        quiescence: .seconds(120), baseline: .seconds(120), snapshot: .seconds(120), lane: .seconds(2 * 3600),
        verify: .seconds(300), installWait: .seconds(3600), fixtureWait: .seconds(2 * 3600), cleanup: .seconds(300),
        idle: .seconds(300), lifetime: .seconds(8 * 3600)
    )

    /// How long the step itself may run. A wait step returns at once; its
    /// deadline applies to the gap after it (`idle(after:)`).
    func running(_ step: SessionStep) -> Duration {
        switch step {
        case .quiescence: return quiescence
        case .takeBaseline: return baseline
        case .snapshot: return snapshot
        case .lane: return lane
        case .verifyLane: return verify
        case .wait, .fixture, .cleanup: return cleanup
        }
    }

    /// How long the session waits for the next command after `step`.
    func idle(after step: SessionStep) -> Duration {
        switch step {
        case .wait(.appAndHelperInstall): return installWait
        case .wait(.fixtureChecks): return fixtureWait
        default: return idle
        }
    }
}

/// The independent check for third-party traffic interception.
public enum QuiescenceResult: Equatable, Sendable {
    case quiet
    /// Quiet apart from allowlisted content filters, each matched against its
    /// installed, signed system extension. Their identities and fingerprints
    /// are published with the step so the runner can compare them.
    case filtered([QuiescenceFilter])
    /// What blocks the session, or what could not be read.
    case blocked([String])
}

/// An allowlisted content filter seen active at a quiescence step.
public struct QuiescenceFilter: Equatable, Sendable {
    public let configuration: String
    public let providers: [FilterIdentity]
    /// SHA-256 of the filter configuration's canonical encoding.
    public let fingerprint: String

    public init(configuration: String, providers: [FilterIdentity], fingerprint: String) {
        self.configuration = configuration
        self.providers = providers
        self.fingerprint = fingerprint
    }
}

public protocol QuiescenceChecking: Sendable {
    /// Synchronous and blocking: called on a step thread.
    func check(_ point: QuiescencePoint) -> QuiescenceResult
}

/// A checker that blocks every quiescence step (fails closed); tests use it.
public struct UnavailableQuiescence: QuiescenceChecking {
    public init() {}
    public func check(_ point: QuiescencePoint) -> QuiescenceResult {
        .blocked(["the quiescence check is not available in this build"])
    }
}

/// How a session ended.
public enum SessionOutcome: Equatable, Sendable {
    /// Every step ran, every restoration check passed and staging was
    /// removed and shown gone. Says nothing about the lanes' grades: each is
    /// reported, after its verify step passed, in that step's `step-finished`
    /// event, and the runner applies its own exit table to them.
    case completed
    /// Ended early (abort, EOF, a deadline, a failed step); restoration was
    /// verified or nothing needed restoring, and staging was removed and shown
    /// gone.
    case ended(String)
    /// Restoration unknown or failed, or cleanup failed: the recovery bundle
    /// is kept and the runner takes the safety stop (exit 9).
    case safetyStop(String, bundle: String)

    public var exitCode: Int32 {
        switch self {
        case .completed: return 0
        case .ended: return 1
        case .safetyStop: return 9
        }
    }
}

/// Everything a session needs, injected so tests can run it unprivileged.
public struct SessionConfiguration {
    public var staging: SessionStaging
    public var snapshotter: HostSnapshotting
    public var quiescence: QuiescenceChecking
    public var processes: ProcessScanning
    /// Passed to each lane exactly.
    public var laneEnvironment: [String: String]
    public var laneLimits: LaneLimits
    public var clock: SessionClock
    public var deadlines: SessionDeadlines
    /// How often the loop rechecks deadlines with nothing else to do.
    public var pollInterval: Duration
    /// The longest the session waits (real time) for a running step to stop
    /// after it is cancelled, and for an end-of-session restoration check.
    public var stopWait: Duration
    /// The scoped-DNS fixture case; nil fails its steps closed.
    public var fixtureDNS: FixtureDNSRuntime?

    public init(staging: SessionStaging, snapshotter: HostSnapshotting, quiescence: QuiescenceChecking,
                processes: ProcessScanning, laneEnvironment: [String: String], laneLimits: LaneLimits = .production,
                clock: SessionClock = MonotonicSessionClock(), deadlines: SessionDeadlines = .production,
                pollInterval: Duration = .seconds(1), stopWait: Duration? = nil, fixtureDNS: FixtureDNSRuntime? = nil) {
        self.staging = staging
        self.snapshotter = snapshotter
        self.quiescence = quiescence
        self.processes = processes
        self.laneEnvironment = laneEnvironment
        self.laneLimits = laneLimits
        self.clock = clock
        self.deadlines = deadlines
        self.pollInterval = pollInterval
        self.stopWait = stopWait
            ?? laneLimits.interruptGrace + laneLimits.terminateGrace + laneLimits.settle * 2 + .seconds(60)
        self.fixtureDNS = fixtureDNS
    }
}

/// The fixed file in the staging parent where every kept recovery bundle is
/// recorded, whether or not the runner is still there to read the pipe.
public enum RecoveryNotes {
    public static let name = "recovery-notes.txt"
    /// One note appended per kept bundle; the file never grows past this.
    static let maximumBytes = 1 << 20

    /// Appends one note to the fixed root-owned file in `parent`: the
    /// session driver and the early stops before it share this. `lanesRan`
    /// adds the host comparison a lane's changes need. Nil on success, else
    /// why it could not be written.
    static func append(in parent: StagingParent, reason: String, safety: String, bundle: String,
                       retained: [String], lanesRan: Bool) -> String? {
        let fd = openat(parent.descriptor, name, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return "open errno \(errno)" }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1,
              info.st_size < maximumBytes else { return "not a regular file, linked, or full" }
        guard fchown(fd, parent.policy.owner, parent.policy.group) == 0, fchmod(fd, 0o644) == 0 else {
            return "owner errno \(errno)"
        }
        let time = ISO8601DateFormatter().string(from: Date())
        var lines = [
            "== Zeo VPN Bar session broker: recovery bundle kept (\(time))",
            "reason: \(reason)",
            "safety stop: \(safety)",
            "bundle: \(bundle) (staged binaries, manifest.json, logs/ with each lane's output)",
        ]
        lines += retained.map { "lane copy left in place: \($0)" }
        if lanesRan {
            lines += [
                "Before removing anything, compare the host with the session's baseline and restore what changed:",
                "  /usr/sbin/netstat -rn; /sbin/ifconfig -l; /usr/sbin/scutil --dns; ls -l /etc/resolver",
                "  /bin/launchctl print system/\(SessionHelper.label)",
            ]
        } else {
            lines.append("No lane ran from this bundle, so the host needs no restoring.")
        }
        lines.append("Then, as root, remove the bundle:")
        lines += ([bundle] + retained).map { "  /bin/rm -rf '\($0)'" }
        let bytes = Array((lines.joined(separator: "\n") + "\n\n").utf8)
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard let wrote = IOCount.checked(wrote, offered: bytes.count - offset), wrote > 0 else { return "write errno \(errno)" }
            offset += wrote
        }
        return nil
    }
}

/// Drives one session: reads commands, enforces the itinerary, runs each step
/// on its own thread, enforces deadlines, and ends with verified restoration
/// and unstaging, or with the recovery bundle kept.
///
/// `run` blocks its calling thread until the session ends: call it from a
/// dedicated thread (the broker's main thread), never from async code.
public final class BrokerSession: @unchecked Sendable {
    private enum Event {
        case command(BrokerCommand)
        /// A command arrived while another was still pending: the mailbox
        /// holds at most one, and this ends the session like a second command
        /// while a step runs.
        case secondCommand
        case stepDone(StepResult)
        /// The fixture went away while the session did not stop it: the
        /// session ends at once as a safety stop.
        case fixtureLost(FixtureLoss)
    }

    /// The lane step's launch state, so a cancel that lands before or during
    /// the spawn is never lost.
    private enum LaneSlot {
        case idle
        case launching
        case running(LaneRun)
    }

    /// Test seams. Production leaves them nil.
    struct Hooks {
        /// On the step thread, before the cancel check that precedes a launch.
        var beforeLaunchCheck: (@Sendable () -> Void)?
        /// On the step thread, after the lane is registered as launching and
        /// before it is spawned.
        var beforeSpawn: (@Sendable () -> Void)?
        /// Tests: after the last cancel check, right before the spawn.
        var afterCancelRecheck: (@Sendable () -> Void)?
        /// On a lane log's writer thread, before each write.
        var laneLogBeforeWrite: (@Sendable () -> Void)?
    }

    private struct StepResult: @unchecked Sendable {
        var ok: Bool
        var detail: String?
        /// Set when restoration is unknown or failed: no later step runs and
        /// the bundle is kept.
        var safety: String?
        var extra: [String: Any] = [:]
    }

    private enum Restoration: Sendable {
        case restored
        case failed([String])
        case unknown(String)
    }

    private struct LaneRecord {
        let lane: LaneInvocation
        let copy: LaneCopy
        var verdict: LaneVerdict?
    }

    private let configuration: SessionConfiguration
    private let output: BrokerOutput
    private var staging: SessionStaging { configuration.staging }
    private let mailbox = NSCondition()
    // Guarded by `mailbox`.
    private var events: [Event] = []
    private var laneSlot = LaneSlot.idle
    /// Latched by the first cancel; a lane launched later is cancelled at once.
    private var cancelRequest: CancelReason?
    private var baselines: [Baseline: HostSnapshot] = [:]
    private var laneRecords: [LaneRecord] = []
    /// Published from the spawn on, so the end of the session always finds it.
    private var fixture: FixtureController?
    private var fixtureReady: [String: FixtureSlotReady] = [:]
    /// Set when the session starts to end: a fixture spawned later is
    /// stopped by its own step instead of published.
    private var fixtureClosed = false
    /// Binds this session's fixture DNS record to it.
    private let fixtureRunID = UUID()
    /// Session thread: a fixture loss was reported and recorded.
    private var fixtureLossHandled = false

    // Session thread only.
    private var cursor: ItineraryCursor
    private var safety: String?
    private var stepDeadline: Duration?
    private var idleDeadline: Duration?

    var hooks = Hooks()

    /// Whether a cancel has been latched (tests).
    var cancelLatched: Bool { mailbox.withLock { cancelRequest != nil } }

    public init(configuration: SessionConfiguration, output: BrokerOutput) {
        self.configuration = configuration
        self.output = output
        cursor = ItineraryCursor(Itinerary(manifest: configuration.staging.manifest))
    }

    /// Runs the session to its end. Commands are read from `commandFD` with
    /// `framer`, which must already be past the manifest: a manifest arriving
    /// here is an invalid command.
    public func run(commandFD: Int32, framer: BrokerInputFramer) -> SessionOutcome {
        // The first command, too, must arrive within the idle deadline. It is
        // set before ready is announced, so the deadline never starts later
        // than the moment a client can act on ready.
        idleDeadline = configuration.clock.now() + configuration.deadlines.idle
        output.send([
            "event": "ready", "staging": staging.path, "manifestDigest": staging.manifestDigest,
            "itinerary": cursor.itinerary.steps.map(\.token),
        ])
        startReader(commandFD, framer)
        let lifetime = configuration.deadlines.lifetime
        while true {
            let event = nextEvent(timeout: configuration.pollInterval)
            let now = configuration.clock.now()
            // An event taken as a deadline passes goes back first: `end` still
            // needs a step result or a fixture loss among them.
            let stepExpired = cursor.running != nil && stepDeadline.map { now >= $0 } == true
            if let event, now >= lifetime || stepExpired || idleDeadline.map({ now >= $0 }) == true {
                mailbox.withLock { events.insert(event, at: 0) }
            }
            if now >= lifetime { return end("session lifetime reached", cancel: .lifetime) }
            if let deadline = stepDeadline, now >= deadline, let step = cursor.running {
                return end("step deadline: \(step.token)", cancel: .deadline)
            }
            if let deadline = idleDeadline, now >= deadline {
                guard let step = cursor.currentStep else {
                    return end("no command within the idle deadline after ready", cancel: .deadline)
                }
                if case .wait = step { return end("wait deadline: \(step.token)", cancel: .deadline) }
                return end("no command within the idle deadline after \(step.token)", cancel: .deadline)
            }
            switch event {
            case nil:
                continue
            case .secondCommand:
                return end(Self.describe(.busy), cancel: .abort)
            case .fixtureLost(let loss):
                handleFixtureLoss(loss)
                return end("fixture lost: \(loss.detail)", cancel: .abort)
            case .command(let command):
                switch cursor.accept(command) {
                case .run(let step):
                    idleDeadline = nil
                    stepDeadline = now + configuration.deadlines.running(step)
                    output.send(["event": "step-started", "step": step.token,
                                 "deadlineSeconds": Int(configuration.deadlines.running(step).seconds)])
                    startStep(step, deadline: now + configuration.deadlines.running(step))
                case .abort(let reason):
                    var kept: String?
                    if case .keepEvidence(let code) = reason { kept = code }
                    return end(Self.describe(reason), cancel: command == .endOfInput ? .endOfInput : .abort,
                               keepEvidence: kept)
                }
            case .stepDone(let result):
                guard let step = cursor.running else { continue }
                record(step, result)
                stepDeadline = nil
                guard result.ok, result.safety == nil else {
                    return end("step failed: \(step.token)" + (result.detail.map { " (\($0))" } ?? ""), cancel: nil)
                }
                if cursor.isTerminal { return end("completed", cancel: nil, completed: true) }
                idleDeadline = now + configuration.deadlines.idle(after: step)
            }
        }
    }

    // MARK: Loop plumbing

    private func post(_ event: Event) {
        mailbox.lock()
        events.append(event)
        mailbox.broadcast()
        mailbox.unlock()
    }

    /// Queues a command unless one is already pending; then it queues
    /// `secondCommand` instead and returns false, and the reader stops. End
    /// of input is always queued as itself: it is the runner going away, not
    /// a second command, and nothing is read after it.
    func postCommand(_ command: BrokerCommand) -> Bool {
        mailbox.lock()
        defer { mailbox.unlock() }
        let pending = command != .endOfInput && events.contains { if case .command = $0 { return true }; return false }
        events.append(pending ? .secondCommand : .command(command))
        mailbox.broadcast()
        return !pending
    }

    /// Events not yet taken by the session loop (tests).
    var pendingEvents: Int { mailbox.withLock { events.count } }

    private func nextEvent(timeout: Duration) -> Event? {
        mailbox.lock()
        defer { mailbox.unlock() }
        let deadline = Date().addingTimeInterval(timeout.seconds)
        while events.isEmpty && mailbox.wait(until: deadline) {}
        return events.isEmpty ? nil : events.removeFirst()
    }

    private func startReader(_ fd: Int32, _ initial: BrokerInputFramer) {
        let thread = Thread { [self] in
            var framer = initial
            var buffer = [UInt8](repeating: 0, count: 4096)
            while true {
                let got = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                if got < 0 && errno == EINTR { continue }
                // A read error (or an impossible count) ends input as EOF does.
                let count = IOCount.checked(got, offered: buffer.count) ?? 0
                let inputs = count > 0 ? framer.feed(buffer[..<count]) : framer.finish()
                var ended = count == 0
                for input in inputs {
                    switch input {
                    case .manifest:
                        _ = postCommand(.invalid)
                        ended = true
                    case .command(let command):
                        if !postCommand(command) || !Self.isNext(command) { ended = true }
                    }
                    if ended { break }
                }
                // Anything but `next` ends the session; nothing more is read.
                if ended { return }
            }
        }
        thread.name = "broker-commands"
        thread.start()
    }

    private static func isNext(_ command: BrokerCommand) -> Bool {
        if case .next = command { return true }
        return false
    }

    /// `deadline`: the loop's own, on the session clock, so the worker's
    /// scheduling delay counts against it.
    private func startStep(_ step: SessionStep, deadline: Duration) {
        let thread = Thread { [self] in post(.stepDone(perform(step, deadline: deadline))) }
        thread.name = "broker-step"
        thread.start()
    }

    private func record(_ step: SessionStep, _ result: StepResult) {
        var fields: [String: Any] = ["event": "step-finished", "step": step.token, "ok": result.ok && result.safety == nil]
        if let detail = result.detail { fields["detail"] = detail }
        if let reason = result.safety { fields["safety"] = reason }
        fields.merge(result.extra) { $1 }
        output.send(fields)
        if let reason = result.safety, safety == nil { safety = reason }
        cursor.finishStep(succeeded: result.ok && result.safety == nil)
    }

    private static func describe(_ reason: AbortReason) -> String {
        switch reason {
        case .requested: return "abort requested"
        case .keepEvidence(let code): return "abort requested, keeping the evidence: \(code)"
        case .invalidCommand: return "invalid command"
        case .oversizeLine: return "oversize command line"
        case .wrongStep(let expected, let got): return "wrong step: expected \(expected), got \(got)"
        case .busy: return "command while a step was running"
        case .endOfInput: return "end of input"
        case .finished: return "command after the last step"
        case .stepFailed(let token): return "step failed: \(token)"
        }
    }

    // MARK: Steps (on a step thread)

    private func perform(_ step: SessionStep, deadline: Duration) -> StepResult {
        do { try staging.verify() } catch {
            return StepResult(ok: false, detail: "staging verification failed: \(error)")
        }
        switch step {
        case .quiescence(let point):
            switch configuration.quiescence.check(point) {
            case .quiet: return StepResult(ok: true)
            case .filtered(let filters):
                let listed: [[String: Any]] = filters.map {
                    ["configuration": $0.configuration, "fingerprint": $0.fingerprint,
                     "providers": $0.providers.map { ["bundle": $0.bundle, "team": $0.team] }]
                }
                return StepResult(ok: true, extra: ["filters": listed])
            case .blocked(let reasons): return StepResult(ok: false, detail: "quiescence", extra: ["blocked": Self.capped(reasons)])
            }
        case .takeBaseline(let baseline):
            do {
                let snapshot = try configuration.snapshotter.capture()
                mailbox.withLock { baselines[baseline] = snapshot }
                return StepResult(ok: true)
            } catch {
                return StepResult(ok: false, detail: "baseline capture failed: \(error)")
            }
        case .lane(let lane):
            return runLane(lane)
        case .verifyLane(let lane):
            return verifyLane(lane)
        case .snapshot(let baseline):
            return compare(with: baseline)
        case .wait:
            return StepResult(ok: true)
        case .fixture(let action):
            return performFixture(action, deadline: deadline)
        case .cleanup:
            return compare(with: .app)
        }
    }

    private func compare(with baseline: Baseline) -> StepResult {
        switch checkRestoration(against: baseline) {
        case .restored: return StepResult(ok: true)
        case .failed(let differences):
            return StepResult(ok: false, safety: "differs from baseline \(baseline.rawValue)",
                              extra: ["differences": Self.capped(differences)])
        case .unknown(let reason):
            return StepResult(ok: false, safety: "restoration unknown: \(reason)")
        }
    }

    private func runLane(_ lane: LaneInvocation) -> StepResult {
        hooks.beforeLaunchCheck?()
        let proceed: Bool = mailbox.withLock {
            guard cancelRequest == nil else { return false }
            laneSlot = .launching
            return true
        }
        guard proceed else { return StepResult(ok: false, detail: "cancelled before launch") }
        defer { mailbox.withLock { laneSlot = .idle } }
        let copy: LaneCopy
        do { copy = try staging.makeLaneCopy(for: lane) } catch let failure as StagingFailure {
            if case .rollbackFailed(let retained, let cause) = failure {
                return StepResult(ok: false, safety: "lane copy not removed: \(retained) (\(cause))")
            }
            return StepResult(ok: false, detail: "lane copy failed: \(failure)")
        } catch {
            return StepResult(ok: false, detail: "lane copy failed: \(error)")
        }
        mailbox.withLock { laneRecords.append(LaneRecord(lane: lane, copy: copy)) }
        let log = LaneLog(staging: staging, name: lane.id, beforeWrite: hooks.laneLogBeforeWrite)
        let output = self.output
        let run: LaneRun
        hooks.beforeSpawn?()
        // The copy took time: a cancel latched since the launch check means
        // the lane is never spawned, and its unused copy is removed.
        if mailbox.withLock({ cancelRequest != nil }) {
            log.close()
            do { try staging.parent.remove(copy.directory) } catch {
                return StepResult(ok: false, safety: "unused lane copy not removed after a cancel: \(copy.path) (\(error))")
            }
            _ = mailbox.withLock { laneRecords.removeLast() }
            return StepResult(ok: false, detail: "cancelled before launch")
        }
        hooks.afterCancelRecheck?()
        do {
            run = try LaneRun.start(
                executable: copy.executable, arguments: lane.arguments, environment: configuration.laneEnvironment,
                workingDirectory: staging.workPath, limits: configuration.laneLimits
            ) { event in
                log.append(event)
                switch event {
                case .line(let stream, let bytes, let truncated):
                    output.sendDroppable(["event": "lane-output", "stream": stream.rawValue,
                                          "text": String(decoding: bytes, as: UTF8.self), "truncated": truncated])
                case .overflow:
                    output.send(["event": "lane-overflow"])
                }
            }
        } catch {
            log.close()
            // The lane never ran, so the copy is still ours to remove.
            do { try staging.parent.remove(copy.directory) } catch {
                return StepResult(ok: false, safety: "lane copy not removed after a failed start: \(copy.path)")
            }
            _ = mailbox.withLock { laneRecords.removeLast() }
            return StepResult(ok: false, detail: "lane start failed: \(error)")
        }
        // A cancel latched while launching applies to the new lane at once.
        let pending: CancelReason? = mailbox.withLock {
            laneSlot = .running(run)
            return cancelRequest
        }
        if let pending { run.cancel(pending) }
        // The session cancels the lane at its deadline; this bound only keeps
        // the thread from waiting forever on a lane that never finishes.
        let bound = configuration.deadlines.lane + configuration.stopWait
        let result = run.waitForResult(timeout: bound)
        log.close()
        // Bounded, so a stalled disk delays the step but never hangs it; the
        // log then says how many lines it dropped.
        let logFinished = log.waitFinished(configuration.laneLimits.settle)
        let logFailure = log.incompleteness(finished: logFinished)
        guard let result else {
            return StepResult(ok: false, safety: "lane did not finish within \(Int(bound.seconds)) s")
        }
        var extra: [String: Any] = [
            "termination": "\(result.termination)", "strays": result.strayProcesses,
            "groupCleared": result.groupCleared, "overflowed": result.overflowed,
            "reports": result.reports.count, "logComplete": logFailure == nil, "logDropped": log.droppedCount,
        ]
        if let logFailure { extra["logError"] = logFailure }
        if let reason = result.cancelReason { extra["cancelled"] = reason.rawValue }
        guard let status = result.termination.gradedStatus else {
            return StepResult(ok: false, safety: "lane exit unknown: \(result.termination)", extra: extra)
        }
        guard result.groupCleared else {
            return StepResult(ok: false, safety: "lane process group not confirmed cleared", extra: extra)
        }
        guard result.strayProcesses == 0 else {
            return StepResult(ok: false, safety: "lane left \(result.strayProcesses) processes", extra: extra)
        }
        // The grade is published only by the verify step, after restoration
        // passed; a safety stop is not a grade and ends the session here.
        let verdict = lane.classify(status, result.reports)
        extra["status"] = Int(status)
        if case .safetyStop(let reason) = verdict { return StepResult(ok: false, safety: reason, extra: extra) }
        if result.overflowed { return StepResult(ok: false, detail: "lane output past the cap", extra: extra) }
        if let reason = result.cancelReason { return StepResult(ok: false, detail: "lane cancelled: \(reason.rawValue)", extra: extra) }
        mailbox.withLock {
            if let index = laneRecords.lastIndex(where: { $0.lane == lane }) { laneRecords[index].verdict = verdict }
        }
        return StepResult(ok: true, extra: extra)
    }

    private func verifyLane(_ lane: LaneInvocation) -> StepResult {
        guard let record = mailbox.withLock({ laneRecords.last(where: { $0.lane == lane }) }), let verdict = record.verdict else {
            return StepResult(ok: false, safety: "no graded run of \(lane.id) to verify")
        }
        var result = compare(with: .root)
        if result.ok {
            // Only a passing restoration check lets the exit table's grade stand.
            result.extra = ["lane": lane.id, "verdict": Self.name(verdict)]
            if let detail = Self.detail(verdict) { result.extra["verdictDetail"] = detail }
        }
        return result
    }

    /// A snapshot compared with the baseline, every lane copy gone and no
    /// process running from under the staging parent.
    private func checkRestoration(against baseline: Baseline) -> Restoration {
        guard let reference = mailbox.withLock({ baselines[baseline] }) else {
            return .unknown("baseline \(baseline.rawValue) was not captured")
        }
        let current: HostSnapshot
        do { current = try configuration.snapshotter.capture() } catch {
            return .unknown("snapshot failed: \(error)")
        }
        var failures = reference.differences(to: current).map { "\($0)" }
        for record in mailbox.withLock({ laneRecords }) {
            do {
                if try staging.parent.state(of: record.copy.name) != .absent { failures.append("lane copy left: \(record.copy.path)") }
            } catch {
                return .unknown("lane copy \(record.copy.path): \(error)")
            }
        }
        let spared = SparedProcess(pid: getpid(), path: staging.brokerPath)
        guard let scan = configuration.processes.scan(under: staging.parent.policy.parent, sparing: spared) else {
            return .unknown("process list unavailable")
        }
        failures += scan.matches.map { "process left: \($0)" }
        if scan.unreadable > 0 && failures.isEmpty { return .unknown("\(scan.unreadable) processes could not be inspected") }
        return failures.isEmpty ? .restored : .failed(failures)
    }

    // MARK: Fixture DNS case (on a step thread)

    /// The loopback host the fixture profiles connect to, as the fixture
    /// setup writes it: `INADDR_LOOPBACK` in dotted form.
    static let fixtureHost: String = {
        var address = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else { return "" }
        return String(cString: buffer)
    }()
    static let fixtureLogName = "fixture.log"

    private func performFixture(_ action: FixtureAction, deadline: Duration) -> StepResult {
        guard let runtime = configuration.fixtureDNS, let bound = staging.manifest.fixtureDNS else {
            return StepResult(ok: false, detail: "fixture DNS case not supported")
        }
        switch action {
        case .start: return startFixture(runtime, bound)
        case .activateDNS: return activateFixtureDNS(runtime, bound, deadline: deadline)
        case .withdrawDNS:
            guard let controller = mailbox.withLock({ fixture }) else { return StepResult(ok: false, detail: "no fixture running") }
            if let failure = controller.withdraw() {
                return StepResult(ok: false, safety: "fixture DNS record not withdrawn: \(failure)")
            }
            if let failure = controller.verifyAbsence() { return StepResult(ok: false, safety: failure) }
            return StepResult(ok: true)
        case .stop:
            guard let controller = mailbox.withLock({ fixture }) else { return StepResult(ok: false, detail: "no fixture running") }
            if let failure = controller.withdraw() {
                return StepResult(ok: false, safety: "fixture DNS record not withdrawn: \(failure)")
            }
            let result = controller.stop()
            var extra: [String: Any] = ["fixtureEvents": result.events]
            if let status = result.waitStatus { extra["waitStatus"] = Int(status) }
            if !result.anomalies.isEmpty { extra["anomalies"] = Self.capped(result.anomalies) }
            if let why = result.unconfirmed {
                return StepResult(ok: false, safety: "fixture stop not confirmed: \(why)", extra: extra)
            }
            controller.release()
            mailbox.withLock { if fixture === controller { fixture = nil } }
            guard result.anomalies.isEmpty else {
                return StepResult(ok: false, detail: "fixture stop: " + result.anomalies.prefix(5).joined(separator: "; "), extra: extra)
            }
            return StepResult(ok: true, extra: extra)
        }
    }

    private func startFixture(_ runtime: FixtureDNSRuntime, _ bound: ManifestFixtureDNS) -> StepResult {
        guard mailbox.withLock({ fixture == nil }) else { return StepResult(ok: false, detail: "a fixture is already running") }
        do { try FixtureSetupReader.verify(directory: bound.stateDirectory, user: runtime.user, bound: bound) } catch {
            return StepResult(ok: false, detail: "fixture setup state: \(error)")
        }
        guard mailbox.withLock({ cancelRequest == nil }) else { return StepResult(ok: false, detail: "cancelled before launch") }
        let errorLog: Int32
        switch openFixtureLog() {
        case .success(let fd): errorLog = fd
        case .failure(let reason): return StepResult(ok: false, detail: "fixture log: \(reason.text)")
        }
        let child: FixtureChild
        do {
            defer { close(errorLog) }
            child = try runtime.launcher.start(executable: staging.path + "/" + SessionFile.fixture.rawValue,
                                               stateDirectory: bound.stateDirectory, user: runtime.user, errorLog: errorLog)
        } catch {
            return StepResult(ok: false, detail: "fixture start failed: \(error)")
        }
        let controller = FixtureController(child: child, runtime: runtime)
        let published: Bool = mailbox.withLock {
            guard !fixtureClosed else { return false }
            fixture = controller
            return true
        }
        guard published else { return abandonFixture(controller, "the session ended while the fixture started") }
        let readiness: (ready: [String: FixtureSlotReady], rest: [UInt8])
        do { readiness = try runtime.launcher.readReadiness(from: child.output, within: runtime.readinessLimit) } catch {
            return abandonFixture(controller, "fixture readiness: \(error)")
        }
        mailbox.withLock { fixtureReady = readiness.ready }
        if let failure = controller.startMonitor(rest: readiness.rest, output: output, onLoss: { [weak self] loss in
            self?.post(.fixtureLost(loss))
        }) {
            return abandonFixture(controller, "fixture monitor: \(failure)")
        }
        let pins = readiness.ready.mapValues(\.pin)
        return StepResult(ok: true, extra: ["pins": pins, "fixturePid": Int(child.pid)])
    }

    /// Stops a fixture whose start failed, closes the output no monitor
    /// took, and unpublishes it once its end is confirmed.
    private func abandonFixture(_ controller: FixtureController, _ detail: String) -> StepResult {
        let stopped = controller.stop()
        controller.closeUnmonitoredOutput()
        var extra: [String: Any] = [:]
        if let status = stopped.waitStatus { extra["waitStatus"] = Int(status) }
        if let why = stopped.unconfirmed {
            return StepResult(ok: false, safety: "\(detail); fixture stop not confirmed: \(why)", extra: extra)
        }
        controller.release()
        mailbox.withLock { if fixture === controller { fixture = nil } }
        return StepResult(ok: false, detail: detail, extra: extra)
    }

    private func activateFixtureDNS(_ runtime: FixtureDNSRuntime, _ bound: ManifestFixtureDNS,
                                    deadline: Duration) -> StepResult {
        let (controller, ready) = mailbox.withLock { (fixture, fixtureReady) }
        guard let controller else { return StepResult(ok: false, detail: "no fixture running") }
        let profiles = [FixtureDNSSlot.a.name: bound.profileA, FixtureDNSSlot.b.name: bound.profileB]
        var entries: [FixtureDNSEntryInput] = []
        for slot in FixtureDNSSlot.all {
            guard let pin = ready[slot.name]?.pin, let profile = profiles[slot.name] else {
                return StepResult(ok: false, detail: "no readiness for slot \(slot.name)")
            }
            entries.append(FixtureDNSEntryInput(profileID: profile, host: Self.fixtureHost, port: slot.port, serverPin: pin,
                                                servers: [slot.server], domains: [slot.domain],
                                                unusedPartners: [slot.unusedPartner]))
        }
        guard let owner = FixtureDNSActivation.Owner.currentProcess(runID: fixtureRunID) else {
            return StepResult(ok: false, detail: "the broker's own start time could not be read")
        }
        let left = configuration.deadlines.lifetime - configuration.clock.now()
        let window = min(configuration.deadlines.fixtureWait + configuration.deadlines.cleanup, left)
        let now = runtime.wallClock()
        let clock = configuration.clock
        let lastInstant = min(deadline, configuration.deadlines.lifetime)
        switch controller.activate(entries: entries, owner: owner, window: window, now: now,
                                   deadlinePassed: { clock.now() >= lastInstant }) {
        case .activated:
            let expiresAt = now + min(window.components.seconds, FixtureDNSActivation.maximumLifetimeSeconds)
            return StepResult(ok: true, extra: ["runID": fixtureRunID.uuidString.lowercased(), "expiresAt": expiresAt])
        case .failed(let detail):
            return StepResult(ok: false, detail: detail)
        case .safety(let detail):
            return StepResult(ok: false, safety: detail)
        }
    }

    private struct LogFailure: Error { let text: String }

    /// `logs/fixture.log` in staging, for the fixture's standard error.
    private func openFixtureLog() -> Result<Int32, LogFailure> {
        let logs = openat(staging.descriptor, SessionStaging.logsName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard logs >= 0 else { return .failure(LogFailure(text: "logs directory open errno \(errno)")) }
        defer { close(logs) }
        let fd = openat(logs, Self.fixtureLogName, O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return .failure(LogFailure(text: "open errno \(errno)")) }
        return .success(fd)
    }

    /// Session thread, at the end, whatever steps ran: withdraw the record,
    /// show it gone, stop and reap the fixture, release the fixture
    /// directory, all within the runtime's cleanup limit; then record any
    /// fixture loss the loop did not take. Nil when all of it held.
    private func finishFixture() -> String? {
        var problems: [String] = []
        let controller = mailbox.withLock { fixture }
        if let controller {
            let limit = configuration.fixtureDNS?.cleanupLimit ?? .seconds(60)
            switch onThread(within: limit, { Self.cleanUp(controller) }) {
            case nil:
                problems.append("fixture cleanup did not finish within \(Int(limit.seconds)) s")
            case let (failure, confirmed)?:
                if let failure { problems.append(failure) }
                if confirmed { mailbox.withLock { if fixture === controller { fixture = nil } } }
            }
        }
        // A loss can reach the mailbox after a step result or a command that
        // ended the session; the stop above waited for the monitor.
        let pending: [FixtureLoss] = mailbox.withLock {
            var losses: [FixtureLoss] = []
            events.removeAll { event in
                guard case .fixtureLost(let loss) = event else { return false }
                losses.append(loss)
                return true
            }
            return losses
        }
        for loss in pending where !fixtureLossHandled { handleFixtureLoss(loss) }
        if !fixtureLossHandled, let loss = controller?.reportedLoss { handleFixtureLoss(loss) }
        return problems.isEmpty ? nil : problems.joined(separator: "; ")
    }

    private static func cleanUp(_ controller: FixtureController) -> (String?, Bool) {
        var problems: [String] = []
        if let failure = controller.withdraw() {
            problems.append("fixture DNS record not withdrawn: \(failure)")
        } else if controller.needsAbsenceCheck, let failure = controller.verifyAbsence() {
            problems.append(failure)
        }
        let stopped = controller.stop()
        if let why = stopped.unconfirmed {
            problems.append("fixture stop not confirmed: \(why)")
        } else {
            controller.release()
        }
        return (problems.isEmpty ? nil : problems.joined(separator: "; "), stopped.confirmed)
    }

    /// Reports a fixture loss once and makes the session a safety stop.
    private func handleFixtureLoss(_ loss: FixtureLoss) {
        guard !fixtureLossHandled else { return }
        fixtureLossHandled = true
        var fields: [String: Any] = ["event": "fixture-lost", "detail": loss.detail,
                                     "revoked": loss.revokeFailure == nil, "fixtureEvents": loss.events]
        if let status = loss.waitStatus { fields["waitStatus"] = Int(status) }
        if let failure = loss.revokeFailure { fields["revokeError"] = failure }
        output.send(fields)
        if safety == nil {
            safety = "fixture lost: \(loss.detail)" + (loss.revokeFailure.map { "; record not withdrawn: \($0)" } ?? "")
        }
    }

    // MARK: Ending (session thread)

    /// `keepEvidence`: the runner's code for a difference or an unconfirmed
    /// change the broker cannot see; the session then ends as a safety stop
    /// that keeps the bundle, after recording its own comparison as usual.
    private func end(_ reason: String, cancel: CancelReason?, completed: Bool = false,
                     keepEvidence: String? = nil) -> SessionOutcome {
        stepDeadline = nil
        idleDeadline = nil
        // No fixture is published from here on, and none publishes a record.
        mailbox.withLock {
            fixtureClosed = true
            return fixture
        }?.retire()
        if let step = cursor.running {
            if let cancel {
                let run: LaneRun? = mailbox.withLock {
                    if cancelRequest == nil { cancelRequest = cancel }
                    if case .running(let run) = laneSlot { return run }
                    return nil
                }
                run?.cancel(cancel)
            }
            guard let result = awaitStepResult(within: configuration.stopWait) else {
                // The step may still hold the fixture: retired, it publishes
                // nothing more, and the cleanup waits for it within its limit.
                var problems = ["step \(step.token) did not stop"]
                if let failure = finishFixture() { problems.append(failure) }
                if let safety { problems.append(safety) }
                return keepBundle(reason, safety: problems.joined(separator: "; "))
            }
            record(step, StepResult(ok: false, detail: result.detail ?? "cancelled", safety: result.safety, extra: result.extra))
        }
        // Before restoration: the record withdrawn and shown gone, the
        // fixture stopped and reaped, the fixture directory released.
        if let failure = finishFixture(), safety == nil { safety = failure }
        if safety == nil, !completed {
            switch cursor.restorationReference {
            case .untouched:
                break
            case .unknown:
                safety = "restoration unknown: no captured baseline applies at \(cursor.currentStep?.token ?? "start")"
            case .captured(let baseline):
                let check = onThread(within: configuration.stopWait) { self.checkRestoration(against: baseline) }
                switch check {
                case .restored?: break
                case .failed(let differences)?:
                    output.send(["event": "restoration-check", "baseline": baseline.rawValue, "ok": false,
                                 "differences": Self.capped(differences)])
                    safety = "differs from baseline \(baseline.rawValue)"
                case .unknown(let why)?: safety = "restoration unknown: \(why)"
                case nil: safety = "restoration check did not finish"
                }
            }
        }
        if safety == nil, let keepEvidence { safety = "runner safety stop: \(keepEvidence)" }
        if let safety { return keepBundle(reason, safety: safety) }
        do { try staging.remove() } catch {
            return keepBundle(reason, safety: "unstage failed: \(error)")
        }
        output.send(["event": "session-ended", "outcome": completed ? "completed" : "ended", "reason": reason])
        return completed ? .completed : .ended(reason)
    }

    private func awaitStepResult(within limit: Duration) -> StepResult? {
        let deadline = Date().addingTimeInterval(limit.seconds)
        mailbox.lock()
        defer { mailbox.unlock() }
        while true {
            if let index = events.firstIndex(where: { if case .stepDone = $0 { return true }; return false }),
               case .stepDone(let result) = events.remove(at: index) {
                return result
            }
            guard mailbox.wait(until: deadline) else { return nil }
        }
    }

    private func onThread<T: Sendable>(within limit: Duration, _ body: @escaping @Sendable () -> T) -> T? {
        let box = ResultBox<T>()
        let thread = Thread { box.set(body()) }
        thread.name = "broker-check"
        thread.start()
        return box.wait(limit)
    }

    private func keepBundle(_ reason: String, safety: String) -> SessionOutcome {
        let retained = mailbox.withLock { laneRecords.map(\.copy) }.filter {
            (try? staging.parent.state(of: $0.name)) != .absent
        }
        var fields: [String: Any] = ["event": "session-ended", "outcome": "safety-stop", "reason": reason,
                                     "safety": safety, "bundle": staging.path,
                                     "notes": staging.parent.path(RecoveryNotes.name)]
        if let failure = writeNote(reason: reason, safety: safety, retained: retained) { fields["notesError"] = failure }
        output.send(fields)
        return .safetyStop(safety, bundle: staging.path)
    }

    /// Appends one note to the fixed root-owned file in the staging parent.
    /// Nil on success, else why it could not be written.
    private func writeNote(reason: String, safety: String, retained: [LaneCopy]) -> String? {
        RecoveryNotes.append(in: staging.parent, reason: reason, safety: safety, bundle: staging.path,
                             retained: retained.map(\.path), lanesRan: true)
    }

    // MARK: Formatting

    static let maximumListed = 200

    private static func capped(_ items: [String]) -> [String] {
        items.count <= maximumListed ? items : Array(items.prefix(maximumListed)) + ["… \(items.count - maximumListed) more"]
    }

    private static func name(_ verdict: LaneVerdict) -> String {
        switch verdict {
        case .pass: return "pass"
        case .fail: return "fail"
        case .partial: return "partial"
        case .safetyStop: return "safety-stop"
        }
    }

    private static func detail(_ verdict: LaneVerdict) -> String? {
        switch verdict {
        case .pass: return nil
        case .fail(let why), .partial(let why), .safetyStop(let why): return why
        }
    }
}

/// One lane's output, written to `logs/<lane id>.log` in staging for the
/// recovery bundle. The relay only queues lines: a dedicated writer thread
/// does the disk writes, so a slow disk never stalls the relay or the
/// overflow cancel. When the queue is full a line is dropped and counted, and
/// the count is written at the end of the log. Only the writer thread ever
/// touches the descriptor, and it closes it after `close`.
final class LaneLog: @unchecked Sendable {
    struct Limits: Sendable {
        var lines: Int
        var bytes: Int
        static let production = Limits(lines: 4_096, bytes: 4 << 20)
    }

    private let condition = NSCondition()
    private let limits: Limits
    // Guarded by `condition`.
    private var queue: [[UInt8]] = []
    private var queuedBytes = 0
    private var dropped = 0
    private var closed = false
    private var finished = false
    /// Why the log is not complete: it could not be opened, or a write
    /// failed (later lines are then not written).
    private var failed: String?

    convenience init(staging: SessionStaging, name: String, limits: Limits = .production,
                     beforeWrite: (@Sendable () -> Void)? = nil) {
        var fd: Int32 = -1
        var failure: String?
        let logs = openat(staging.descriptor, SessionStaging.logsName, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if logs >= 0 {
            fd = openat(logs, name + ".log", O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0o600)
            if fd < 0 { failure = "open errno \(errno)" }
            Darwin.close(logs)
        } else {
            failure = "logs directory open errno \(errno)"
        }
        self.init(descriptor: fd, openFailure: failure, limits: limits, beforeWrite: beforeWrite)
    }

    /// Takes ownership of `descriptor` (closed by the writer); a negative one
    /// needs `openFailure`.
    init(descriptor: Int32, openFailure: String?, limits: Limits = .production, beforeWrite: (@Sendable () -> Void)? = nil) {
        self.limits = limits
        failed = descriptor < 0 ? (openFailure ?? "no log file") : nil
        let thread = Thread { [self] in drain(descriptor, beforeWrite) }
        thread.name = "broker-lane-log"
        thread.start()
    }

    /// Nil when every line reached the log file; read after `waitFinished`.
    var failure: String? { condition.withLock { failed } }

    /// Why the log is not complete, or nil when the writer finished, no
    /// open or write failed and no line was dropped.
    func incompleteness(finished: Bool) -> String? {
        guard finished else { return "the log writer did not finish" }
        return condition.withLock {
            if let failed { return failed }
            return dropped > 0 ? "\(dropped) lines dropped" : nil
        }
    }

    /// Never blocks on the disk.
    func append(_ event: LaneOutputEvent) {
        let bytes: [UInt8]
        switch event {
        case .line(let stream, let line, let truncated):
            bytes = Array((stream == .stdout ? "" : "[stderr] ").utf8) + line + (truncated ? [] : [UInt8(ascii: "\n")])
        case .overflow:
            bytes = Array("[broker] output cap reached; later output discarded\n".utf8)
        }
        condition.lock()
        defer { condition.unlock() }
        guard !closed else { return }
        guard queue.count < limits.lines, queuedBytes + bytes.count <= limits.bytes else {
            dropped += 1
            return
        }
        queue.append(bytes)
        queuedBytes += bytes.count
        condition.broadcast()
    }

    /// No more lines. Returns at once; the writer drains what is queued, notes
    /// any drops and closes the file.
    func close() {
        condition.withLock {
            closed = true
            condition.broadcast()
        }
    }

    var droppedCount: Int { condition.withLock { dropped } }

    /// Tests: whether the writer finished within `timeout`.
    func waitFinished(_ timeout: Duration) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout.seconds)
        while !finished && condition.wait(until: deadline) {}
        return finished
    }

    private func drain(_ fd: Int32, _ beforeWrite: (@Sendable () -> Void)?) {
        while true {
            condition.lock()
            while queue.isEmpty && !closed { condition.wait() }
            guard !queue.isEmpty else {
                let lost = dropped
                condition.unlock()
                if lost > 0 { record(Self.write(fd, Array("[broker] \(lost) lines dropped: the log writer fell behind\n".utf8))) }
                if fd >= 0 { Darwin.close(fd) }
                condition.withLock {
                    finished = true
                    condition.broadcast()
                }
                return
            }
            let bytes = queue.removeFirst()
            queuedBytes -= bytes.count
            condition.unlock()
            beforeWrite?()
            // After a failed write nothing more is written: a gap would make
            // the log look whole.
            if condition.withLock({ failed == nil }) { record(Self.write(fd, bytes)) }
        }
    }

    private func record(_ failure: String?) {
        guard let failure else { return }
        condition.withLock { if failed == nil { failed = failure } }
    }

    /// Nil when every byte was written, else why not.
    private static func write(_ fd: Int32, _ bytes: [UInt8]) -> String? {
        guard fd >= 0 else { return "no log file" }
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            guard let wrote = IOCount.checked(wrote, offered: bytes.count - offset), wrote > 0 else {
                return "write errno \(errno)"
            }
            offset += wrote
        }
        return nil
    }
}

final class ResultBox<T>: @unchecked Sendable {
    private let condition = NSCondition()
    private var value: T?

    func set(_ new: T) {
        condition.withLock {
            value = new
            condition.broadcast()
        }
    }

    func wait(_ limit: Duration) -> T? {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(limit.seconds)
        while value == nil && condition.wait(until: deadline) {}
        return value
    }
}

import CryptoKit
import Darwin
import Foundation
import SessionBrokerCore
@testable import SessionBrokerRuntime
import Testing

// MARK: Fakes

final class ManualClock: SessionClock, @unchecked Sendable {
    private let lock = NSLock()
    private var elapsed = Duration.zero
    func now() -> Duration { lock.withLock { elapsed } }
    func advance(_ by: Duration) { lock.withLock { elapsed += by } }
}

/// Answers each capture from `respond`, given the 1-based call number.
final class FakeSnapshotter: HostSnapshotting, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    var respond: @Sendable (Int) throws -> HostSnapshot = { _ in FakeSnapshotter.base }
    var count: Int { lock.withLock { calls } }

    static let base = HostSnapshot(
        routes: [RouteRow(family: "inet", destination: "default", gateway: "192.0.2.1", flags: "UGScg", interface: "en0")],
        tunnels: ["utun0"], resolvers: ["resolver #1 nameserver[0] : 192.0.2.53"], helper: .absent
    )
    static let withTunnel = HostSnapshot(routes: base.routes, tunnels: ["utun0", "utun9"], resolvers: base.resolvers, helper: .absent)

    func capture() throws -> HostSnapshot {
        let call = lock.withLock { calls += 1; return calls }
        return try respond(call)
    }
}

struct FakeScanner: ProcessScanning {
    var result: ProcessScan? = ProcessScan(matches: [], unreadable: 0)
    func scan(under directory: String, sparing spared: SparedProcess?) -> ProcessScan? { result }
}

struct QuietQuiescence: QuiescenceChecking {
    func check(_ point: QuiescencePoint) -> QuiescenceResult { .quiet }
}

struct FailingQuiescence: QuiescenceChecking {
    let at: QuiescencePoint
    func check(_ point: QuiescencePoint) -> QuiescenceResult { point == at ? .blocked(["test block"]) : .quiet }
}

struct SnapshotError: Error {}

/// One parsed output line, passed out of `offPool`.
struct Line: @unchecked Sendable {
    let fields: [String: Any]
    subscript(key: String) -> Any? { fields[key] }
}

/// Reads the broker's output lines on a dedicated thread.
final class OutputCollector: @unchecked Sendable {
    private let condition = NSCondition()
    private var lines: [[String: Any]] = []
    private var finished = false

    init(fd: Int32) {
        Thread { [self] in
            var pending: [UInt8] = []
            var buffer = [UInt8](repeating: 0, count: 65_536)
            while true {
                let got = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
                if got < 0 && errno == EINTR { continue }
                guard got > 0 else { break }
                pending += buffer[..<got]
                while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
                    let line = Array(pending[..<newline])
                    pending.removeSubrange(...newline)
                    let object = (try? JSONSerialization.jsonObject(with: Data(line))) as? [String: Any] ?? ["unparsed": true]
                    condition.withLock { lines.append(object); condition.broadcast() }
                }
            }
            close(fd)
            condition.withLock { finished = true; condition.broadcast() }
        }.start()
    }

    var all: [[String: Any]] { condition.withLock { lines } }

    /// Waits until the broker's end of the pipe closed and every line was
    /// parsed. Blocks: call through `offPool`.
    func waitFinished(timeout: Double = 30) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while !finished && condition.wait(until: deadline) {}
        return finished
    }

    /// Blocks: call through `offPool`. Returns as soon as the line is there; the
    /// limit only ends a broken session's wait, and matches `outcome`'s.
    func wait(timeout: Double = 90, _ predicate: ([String: Any]) -> Bool) -> Line? {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if let found = lines.first(where: predicate) { return Line(fields: found) }
            if finished || !condition.wait(until: deadline) { return lines.first(where: predicate).map(Line.init) }
        }
    }

    func events(_ name: String) -> [[String: Any]] { all.filter { $0["event"] as? String == name } }
}

// MARK: Harness

/// A staged session over a test-owned tree, with the stub lane script as the
/// lane product. The session runs on its own thread; commands go in through a
/// pipe exactly as the runner sends them.
final class SessionHarness: @unchecked Sendable {
    let fixture: StagingFixture
    let parent: StagingParent
    let staging: SessionStaging
    let snapshotter = FakeSnapshotter()
    let clock = ManualClock()
    let output: OutputCollector
    private let commandWrite: Int32
    private let commandRead: Int32
    private let outputWrite: Int32
    private let brokerOutput: BrokerOutput
    private let box = ResultBox<SessionOutcome>()
    var configuration: SessionConfiguration

    static let laneLimits = LaneLimits(
        outputBytes: 1 << 20, lineBytes: 4096, maximumReports: 100,
        interruptGrace: .seconds(10), terminateGrace: .seconds(10), settle: .seconds(5)
    )

    /// `lane` is the body of the stub lane script. `$dir` is its copy's
    /// directory; `cleanup` removes it as the real lane does when it finishes.
    /// `fixtureDNS` is the manifest's `fixtureDNS` value (JSON), staged as
    /// tests may before the case is supported.
    init(lane: String, phases: String = "root,helper", quiescence: QuiescenceChecking = QuietQuiescence(),
         scanner: FakeScanner = FakeScanner(), laneLimits: LaneLimits = SessionHarness.laneLimits,
         fixtureDNS: String? = nil) throws {
        fixture = try StagingFixture()
        let script = """
        #!/bin/sh
        dir=$(cd "$(dirname "$0")" && pwd)
        cleanup() { /bin/rm -rf "$dir"; }
        \(lane)
        """
        try fixture.product(.lane, Data(script.utf8))
        var manifest = String(decoding: fixture.manifestBytes(), as: UTF8.self)
        manifest = manifest.replacingOccurrences(of: #""phases":"root,helper""#, with: #""phases":"\#(phases)""#)
        if let fixtureDNS {
            manifest = manifest.replacingOccurrences(of: #""lanes":"#, with: #""fixtureDNS":\#(fixtureDNS),"lanes":"#)
        }
        parent = try StagingParent(policy: fixture.policy)
        staging = try SessionStaging.create(parent: parent, manifestBytes: Array(manifest.utf8),
                                            allowFixtureDNS: fixtureDNS != nil)
        var commands: [Int32] = [-1, -1]
        var out: [Int32] = [-1, -1]
        #expect(pipe(&commands) == 0)
        #expect(pipe(&out) == 0)
        for fd in commands + out { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
        commandRead = commands[0]
        commandWrite = commands[1]
        outputWrite = out[1]
        output = OutputCollector(fd: out[0])
        brokerOutput = BrokerOutput(fd: out[1])
        var deadlines = SessionDeadlines.production
        deadlines.lifetime = .seconds(8 * 3600)
        configuration = SessionConfiguration(
            staging: staging, snapshotter: snapshotter, quiescence: quiescence, processes: scanner,
            laneEnvironment: ["PATH": "/usr/bin:/bin"], laneLimits: laneLimits, clock: clock,
            deadlines: deadlines, pollInterval: .milliseconds(10), stopWait: .seconds(40)
        )
    }

    private let inputLock = NSLock()
    private var inputOpen = true

    deinit {
        closeInput()
        close(commandRead)
    }

    /// Runs on the session before it starts: tests set its hooks here.
    var setup: ((BrokerSession) -> Void)?

    func makeSession() -> BrokerSession { BrokerSession(configuration: configuration, output: brokerOutput) }

    func start() {
        let session = makeSession()
        setup?(session)
        // The session reads commands only: prime the framer past a manifest.
        var primed = BrokerInputFramer()
        _ = primed.feed(Array("manifest 1\n{".utf8))
        let framer = primed
        let fd = commandRead
        let output = brokerOutput
        let outputFD = outputWrite
        let box = self.box
        Thread {
            let outcome = session.run(commandFD: fd, framer: framer)
            output.finish(timeout: .seconds(10))
            close(outputFD)
            box.set(outcome)
        }.start()
    }

    func send(_ line: String) {
        let bytes = Array((line + "\n").utf8)
        inputLock.withLock {
            guard inputOpen else { return }
            _ = bytes.withUnsafeBytes { write(commandWrite, $0.baseAddress, $0.count) }
        }
    }

    /// Closes the runner's end once, so a descriptor number is never closed twice.
    func closeInput() {
        inputLock.withLock {
            if inputOpen { close(commandWrite) }
            inputOpen = false
        }
    }

    /// Sends `next <token>` and waits for that step's result. Blocks.
    func step(_ token: String) -> Line? {
        send("next " + token)
        return output.wait { $0["event"] as? String == "step-finished" && $0["step"] as? String == token }
    }

    /// Runs steps in order until (and including) `last`. Blocks. False if one
    /// did not finish ok.
    func steps(through last: String) -> Bool {
        for token in staging.itineraryTokens {
            guard let result = step(token), result["ok"] as? Bool == true else { return false }
            if token == last { return true }
        }
        return false
    }

    /// The session's outcome, once every output line has been read too.
    func outcome(timeout: Duration = .seconds(90)) -> SessionOutcome? {
        let outcome = box.wait(timeout)
        #expect(output.waitFinished())
        return outcome
    }

    var stagingPresent: Bool { (try? parent.state(of: staging.name)) == .present }
    var notes: String {
        (try? String(contentsOfFile: parent.path(RecoveryNotes.name), encoding: .utf8)) ?? ""
    }
    func laneCopies() throws -> [String] { try fixture.parentEntries().filter { $0.hasPrefix("bin.") } }
}

extension SessionStaging {
    var itineraryTokens: [String] { Itinerary(manifest: manifest).steps.map(\.token) }
}

func isSafetyStop(_ outcome: SessionOutcome?) -> Bool {
    if case .safetyStop? = outcome { return true }
    return false
}

func isEnded(_ outcome: SessionOutcome?) -> Bool {
    if case .ended? = outcome { return true }
    return false
}

/// Lanes that pass and clean up after themselves.
let passingLane = """
echo '{"caseID":"route","reason":"ok","status":"pass"}'
cleanup
exit 0
"""

/// Prints ready, then waits for SIGINT; cleans up and exits 130 on it.
let interruptibleLane = """
trap 'cleanup; exit 130' INT
echo ready
while :; do sleep 0.05; done
"""

// MARK: Tests

@Suite(.timeLimit(.minutes(2))) struct SessionTests {
    @Test func aFullRootHelperSessionCompletesAndUnstages() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.snapshotter.respond = { call in call >= 4 ? HostSnapshot(
            routes: FakeSnapshotter.base.routes, tunnels: FakeSnapshotter.base.tunnels,
            resolvers: FakeSnapshotter.base.resolvers, helper: .registered) : FakeSnapshotter.base }
        harness.start()
        let ok = await offPool { harness.steps(through: "cleanup") }
        #expect(ok)
        #expect(await offPool { harness.outcome() } == .completed)
        #expect(!harness.stagingPresent)
        #expect(try harness.laneCopies().isEmpty)
        let ready = try #require(harness.output.events("ready").first)
        // The runner compares this with the digest of the bytes it sent.
        let sent = SHA256.hash(data: Data(harness.staging.manifestBytes)).map { String(format: "%02x", $0) }.joined()
        #expect(ready["manifestDigest"] as? String == sent)
        #expect(ready["itinerary"] as? [String] == [
            "quiescence-root", "baseline-root", "lane-root-cases", "verify-root-cases", "snapshot-root",
            "wait-install", "quiescence-app", "baseline-app", "quiescence-final", "snapshot-app", "cleanup",
        ])
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        // The grade appears only after verification.
        #expect(lane["verdict"] == nil)
        let verify = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "verify-root-cases" })
        #expect(verify["verdict"] as? String == "pass")
        #expect(harness.output.events("lane-output").contains { ($0["text"] as? String)?.contains("route") == true })
        #expect(harness.output.events("session-ended").first?["outcome"] as? String == "completed")
        #expect(harness.snapshotter.count == 6)
    }

    @Test(arguments: [(70, "fail"), (130, "partial")])
    func aCleanSessionCompletesWhateverTheGradeWhichIsReportedAfterVerification(exit: Int, grade: String) async throws {
        let harness = try SessionHarness(lane: "cleanup\nexit \(exit)")
        harness.start()
        #expect(await offPool { harness.steps(through: "cleanup") })
        let outcome = await offPool { harness.outcome() }
        #expect(outcome == .completed)
        #expect(outcome?.exitCode == 0)
        let finished = harness.output.events("step-finished")
        let lane = try #require(finished.first { $0["step"] as? String == "lane-root-cases" })
        #expect(lane["verdict"] == nil)
        #expect(lane["status"] as? Int == exit)
        let verify = try #require(finished.first { $0["step"] as? String == "verify-root-cases" })
        #expect(verify["verdict"] as? String == grade)
        #expect(verify["lane"] as? String == "root-cases")
    }

    @Test func noFirstCommandWithinTheIdleDeadlineEnds() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.output.wait { $0["event"] as? String == "ready" } } != nil)
        harness.clock.advance(.seconds(300))
        #expect(await offPool { harness.outcome() } == .ended("no command within the idle deadline after ready"))
        #expect(!harness.stagingPresent)
    }

    @Test func aCancelThatWinsBeforeTheLaunchCheckMeansNoSpawn() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        harness.setup = { session in
            session.hooks.beforeLaunchCheck = { [unowned session] in
                let deadline = Date().addingTimeInterval(20)
                while !session.cancelLatched && Date() < deadline { usleep(1_000) }
            }
        }
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        harness.closeInput()
        #expect(await offPool { harness.outcome() } == .ended("end of input"))
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        #expect(lane["detail"] as? String == "cancelled before launch")
        #expect(harness.output.events("lane-output").isEmpty)
        #expect(try harness.laneCopies().isEmpty)
    }

    @Test func aCancelDuringTheSpawnCancelsTheNewLaneAtOnce() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        let reached = ResultBox<Bool>()
        harness.setup = { session in
            session.hooks.afterCancelRecheck = { [unowned session] in
                // Past the last cancel check: only now may the test close input.
                reached.set(true)
                let deadline = Date().addingTimeInterval(20)
                while !session.cancelLatched && Date() < deadline { usleep(1_000) }
            }
        }
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { reached.wait(.seconds(20)) } == true)
        harness.closeInput()
        let start = ContinuousClock.now
        let outcome = await offPool { harness.outcome() }
        // Without the latch the lane would run until the 40 s stop wait.
        #expect(ContinuousClock.now - start < .seconds(30))
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        #expect(lane["cancelled"] as? String == "endOfInput", "\(lane)")
        // SIGINT can reach the stub before its trap is set; then its copy
        // stays and the session takes the safety stop. Either way it stopped.
        #expect(isEnded(outcome) || isSafetyStop(outcome))
    }

    @Test func aCancelDuringTheCopyMeansNoSpawnAndTheCopyIsRemoved() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        let reached = ResultBox<Bool>()
        harness.setup = { session in
            session.hooks.beforeSpawn = { [unowned session] in
                // The copy exists and the launch check passed.
                reached.set(true)
                let deadline = Date().addingTimeInterval(20)
                while !session.cancelLatched && Date() < deadline { usleep(1_000) }
            }
        }
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { reached.wait(.seconds(20)) } == true)
        #expect(try harness.laneCopies().count == 1)
        harness.closeInput()
        #expect(await offPool { harness.outcome() } == .ended("end of input"))
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        #expect(lane["detail"] as? String == "cancelled before launch")
        #expect(harness.output.events("lane-output").isEmpty)
        #expect(try harness.laneCopies().isEmpty)
        #expect(!harness.stagingPresent)
    }

    @Test func anUnusedCopyThatCannotBeRemovedIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        let reached = ResultBox<Bool>()
        harness.setup = { [harness] session in
            session.hooks.beforeSpawn = { [unowned session] in
                harness.parent.faults.removal = EIO
                reached.set(true)
                let deadline = Date().addingTimeInterval(20)
                while !session.cancelLatched && Date() < deadline { usleep(1_000) }
            }
        }
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { reached.wait(.seconds(20)) } == true)
        harness.closeInput()
        let outcome = await offPool { harness.outcome() }
        // The fault stays set: the step thread that read it is not joined,
        // so resetting it here would race that read (the harness is per test).
        #expect(isSafetyStop(outcome), "\(String(describing: outcome))")
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        #expect((lane["safety"] as? String)?.hasPrefix("unused lane copy not removed after a cancel") == true, "\(lane)")
        #expect(harness.output.events("lane-output").isEmpty)
    }

    @Test func aLogThatCannotBeOpenedIsNotComplete() async throws {
        let harness = try SessionHarness(lane: passingLane)
        // The lane's log name is taken, so its exclusive create fails.
        FileManager.default.createFile(atPath: harness.staging.logsPath + "/root-cases.log", contents: Data())
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        let lane = await offPool { harness.step("lane-root-cases") }
        #expect(lane?["logComplete"] as? Bool == false)
        #expect((lane?["logError"] as? String)?.hasPrefix("open errno") == true, "\(String(describing: lane?.fields))")
        harness.send("abort")
        _ = await offPool { harness.outcome() }
    }

    @Test func theMailboxHoldsOneCommand() throws {
        let harness = try SessionHarness(lane: passingLane)
        let session = harness.makeSession()
        #expect(session.postCommand(.next("quiescence-root")))
        #expect(!session.postCommand(.next("baseline-root")))
        #expect(session.pendingEvents == 2)
        // End of input is never turned into a second command.
        #expect(session.postCommand(.endOfInput))
        #expect(session.pendingEvents == 3)
    }

    @Test func aStalledLogWriterNeitherStallsTheRelayNorTheOverflowCancel() async throws {
        var limits = SessionHarness.laneLimits
        limits.outputBytes = 256 * 1024
        limits.settle = .seconds(1)
        let harness = try SessionHarness(lane: """
        trap 'cleanup; exit 130' INT
        while :; do echo 0123456789012345678901234567890123456789; done
        """, laneLimits: limits)
        let stall = ResultBox<Bool>()
        harness.setup = { session in session.hooks.laneLogBeforeWrite = { _ = stall.wait(.seconds(60)) } }
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        let lane = await offPool { harness.step("lane-root-cases") }
        #expect(lane?["overflowed"] as? Bool == true)
        #expect(lane?["cancelled"] as? String == "overflow")
        #expect(lane?["logComplete"] as? Bool == false)
        #expect((lane?["logDropped"] as? Int ?? 0) > 0)
        #expect(isEnded(await offPool { harness.outcome() }))
        stall.set(true)
    }

    @Test func aFailedGradeStandsOnlyAfterVerificationAndTheSessionGoesOn() async throws {
        let harness = try SessionHarness(lane: "cleanup\nexit 70")
        harness.start()
        #expect(await offPool { harness.steps(through: "verify-root-cases") })
        let verify = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "verify-root-cases" })
        #expect(verify["verdict"] as? String == "fail")
        harness.send("abort")
        // Aborted at the post-lane phase: R applies, and it still matches.
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(!harness.stagingPresent)
    }

    @Test func anAbortKeepingEvidenceIsASafetyStopEvenWhenRestored() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "verify-root-cases") })
        harness.send("abort keep-evidence helper-state-changed")
        // R applies and still matches, which alone would unstage; the runner's request keeps everything.
        let outcome = await offPool { harness.outcome() }
        #expect(isSafetyStop(outcome))
        #expect(harness.stagingPresent)
        let ended = try #require(harness.output.events("session-ended").first)
        #expect(ended["outcome"] as? String == "safety-stop")
        #expect(ended["safety"] as? String == "runner safety stop: helper-state-changed")
        #expect(ended["reason"] as? String == "abort requested, keeping the evidence: helper-state-changed")
        #expect(ended["bundle"] as? String == harness.staging.path)
        #expect(harness.notes.contains("runner safety stop: helper-state-changed"))
        // Its own comparison still ran and found nothing.
        #expect(harness.output.events("restoration-check").isEmpty)
    }

    @Test func anAbortKeepingEvidenceKeepsTheBrokersOwnDifference() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "wait-install") })
        harness.send("abort keep-evidence app-side-unconfirmed")
        // Between R and F restoration is unknown: the broker's own reason wins.
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        let ended = try #require(harness.output.events("session-ended").first)
        #expect((ended["safety"] as? String)?.hasPrefix("restoration unknown") == true)
        #expect(harness.stagingPresent)
    }

    @Test func theWrongFirstTokenEndsWithNothingToRestore() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        harness.send("next baseline-root")
        #expect(await offPool { harness.outcome() } == .ended("wrong step: expected quiescence-root, got baseline-root"))
        #expect(!harness.stagingPresent)
        #expect(harness.snapshotter.count == 0)
    }

    @Test func aBlockedQuiescenceFailsClosedBeforeAnythingRuns() async throws {
        let harness = try SessionHarness(lane: passingLane, quiescence: UnavailableQuiescence())
        harness.start()
        let result = await offPool { harness.step("quiescence-root") }
        #expect(result?["ok"] as? Bool == false)
        #expect(result?["blocked"] as? [String] == ["the quiescence check is not available in this build"])
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(!harness.stagingPresent)
    }

    @Test func endOfInputDuringALaneCancelsVerifiesAndUnstages() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { harness.output.wait { $0["text"] as? String == "ready" } } != nil)
        harness.closeInput()
        #expect(await offPool { harness.outcome() } == .ended("end of input"))
        let lane = try #require(harness.output.events("step-finished").first { $0["step"] as? String == "lane-root-cases" })
        #expect(lane["cancelled"] as? String == "endOfInput")
        #expect(lane["status"] as? Int == 130)
        #expect(!harness.stagingPresent)
        #expect(try harness.laneCopies().isEmpty)
    }

    @Test func aStepDeadlineCancelsALaneThatIgnoresSigintAndKeepsItsCopy() async throws {
        var limits = SessionHarness.laneLimits
        limits.interruptGrace = .milliseconds(300)
        limits.terminateGrace = .milliseconds(300)
        // Ignores SIGINT, so SIGTERM kills it before its own cleanup runs.
        let harness = try SessionHarness(lane: "trap '' INT\necho ready\nwhile :; do sleep 0.05; done", laneLimits: limits)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { harness.output.wait { $0["text"] as? String == "ready" } } != nil)
        harness.clock.advance(.seconds(2 * 3600 + 1))
        let outcome = await offPool { harness.outcome() }
        #expect(isSafetyStop(outcome))
        let copies = try harness.laneCopies()
        #expect(copies.count == 1)
        #expect(harness.stagingPresent)
        let ended = try #require(harness.output.events("session-ended").first)
        #expect(ended["reason"] as? String == "step deadline: lane-root-cases")
        // The kept copy differs from R; the shell's own `sleep` child may also
        // outlive the SIGTERM and count as a stray. Either is a safety stop.
        let safety = try #require(ended["safety"] as? String)
        #expect(safety.hasPrefix("differs from baseline R") || safety.hasPrefix("lane left"))
        #expect(harness.notes.contains(copies[0]))
        #expect(harness.notes.contains("/bin/rm -rf '\(harness.staging.path)'"))
    }

    @Test func theSessionLifetimeDuringTheInstallWaitIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "wait-install") })
        harness.clock.advance(.seconds(8 * 3600))
        let outcome = await offPool { harness.outcome() }
        #expect(isSafetyStop(outcome))
        #expect(harness.output.events("session-ended").first?["reason"] as? String == "session lifetime reached")
        #expect(harness.stagingPresent)
    }

    @Test func noCommandWithinTheIdleDeadlineEndsTheSessionNormally() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "verify-root-cases") })
        harness.clock.advance(.seconds(299))
        // Not yet: the session still takes the next step.
        #expect(await offPool { harness.step("snapshot-root") }?["ok"] as? Bool == true)
        harness.clock.advance(.seconds(300))
        // R applies after the post-lane snapshot and still matches.
        #expect(await offPool { harness.outcome() } == .ended("no command within the idle deadline after snapshot-root"))
        #expect(!harness.stagingPresent)
    }

    @Test func theInstallWaitDeadlineIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "wait-install") })
        harness.clock.advance(.seconds(3600))
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(harness.output.events("session-ended").first?["reason"] as? String == "wait deadline: wait-install")
    }

    @Test func aFailedQuiescenceCheckBeforeFIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: passingLane, quiescence: FailingQuiescence(at: .app))
        harness.start()
        #expect(await offPool { harness.steps(through: "wait-install") })
        #expect(await offPool { harness.step("quiescence-app") }?["ok"] as? Bool == false)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(harness.stagingPresent)
    }

    @Test func aCapturedFStaysTheReferenceThroughTheEnd() async throws {
        let harness = try SessionHarness(lane: passingLane, phases: "all")
        harness.start()
        #expect(await offPool { harness.steps(through: "wait-fixture-checks") })
        harness.send("abort")
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(!harness.stagingPresent)
    }

    @Test func aFailedBaselineCaptureIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.snapshotter.respond = { _ in throw SnapshotError() }
        harness.start()
        #expect(await offPool { harness.steps(through: "quiescence-root") })
        #expect(await offPool { harness.step("baseline-root") }?["ok"] as? Bool == false)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(harness.stagingPresent)
    }

    @Test(arguments: [0, 70, 77, 130])
    func aLaneThatLeavesADifferenceIsASafetyStopWhateverItsExit(exit: Int) async throws {
        let harness = try SessionHarness(lane: "cleanup\nexit \(exit)")
        harness.snapshotter.respond = { call in call == 1 ? FakeSnapshotter.base : FakeSnapshotter.withTunnel }
        harness.start()
        #expect(await offPool { harness.steps(through: "lane-root-cases") })
        let verify = await offPool { harness.step("verify-root-cases") }
        #expect(verify?["ok"] as? Bool == false)
        #expect((verify?["differences"] as? [String])?.contains { $0.contains("utun9") } == true)
        #expect(verify?["verdict"] == nil)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(harness.stagingPresent)
        #expect(harness.notes.contains("safety stop: differs from baseline R"))
    }

    @Test func aLaneThatLeavesItsCopyIsASafetyStopAndTheCopyIsKept() async throws {
        let harness = try SessionHarness(lane: "exit 0")
        harness.start()
        #expect(await offPool { harness.steps(through: "lane-root-cases") })
        let verify = await offPool { harness.step("verify-root-cases") }
        #expect((verify?["differences"] as? [String])?.first?.hasPrefix("lane copy left:") == true)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(try harness.laneCopies().count == 1)
    }

    @Test func aLaneProcessLeftUnderTheStagingParentIsASafetyStop() async throws {
        let harness = try SessionHarness(
            lane: passingLane,
            scanner: FakeScanner(result: ProcessScan(matches: ["4242 /x/bin.AAAAAAAAAAAA/ZeoVPNPrivilegedGatewayFixture"], unreadable: 0)))
        harness.start()
        #expect(await offPool { harness.steps(through: "lane-root-cases") })
        let verify = await offPool { harness.step("verify-root-cases") }
        #expect((verify?["differences"] as? [String])?.first?.hasPrefix("process left: 4242") == true)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
    }

    @Test func anUnreadableProcessListMakesRestorationUnknown() async throws {
        let harness = try SessionHarness(lane: passingLane, scanner: FakeScanner(result: ProcessScan(matches: [], unreadable: 1)))
        harness.start()
        #expect(await offPool { harness.steps(through: "lane-root-cases") })
        let verify = await offPool { harness.step("verify-root-cases") }
        #expect((verify?["safety"] as? String)?.hasPrefix("restoration unknown") == true)
        #expect(isSafetyStop(await offPool { harness.outcome() }))
    }

    @Test(arguments: ["exit 69", #"echo '{"caseID":"root-cleanup","reason":"x","status":"fail"}'; cleanup; exit 0"#])
    func aLaneSafetyStopKeepsTheBundleAndTheNote(body: String) async throws {
        let harness = try SessionHarness(lane: body)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        let lane = await offPool { harness.step("lane-root-cases") }
        #expect(lane?["verdict"] == nil)
        let safety = lane?["safety"] as? String
        #expect(safety == "lane reported unrestored or blocked state (exit 69)" || safety == "lane cleanup failed (exit 0)")
        #expect(isSafetyStop(await offPool { harness.outcome() }))
        #expect(harness.stagingPresent)
        #expect(harness.notes.contains("bundle: \(harness.staging.path)"))
        let log = try String(contentsOfFile: harness.staging.logsPath + "/root-cases.log", encoding: .utf8)
        #expect(body.hasPrefix("exit") || log.contains("root-cleanup"))
    }

    @Test func outputPastTheCapCancelsTheLaneAndEnds() async throws {
        var limits = SessionHarness.laneLimits
        limits.outputBytes = 64 * 1024
        let harness = try SessionHarness(lane: """
        trap 'cleanup; exit 130' INT
        while :; do echo 0123456789012345678901234567890123456789; done
        """, laneLimits: limits)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        let lane = await offPool { harness.step("lane-root-cases") }
        #expect(lane?["overflowed"] as? Bool == true)
        #expect(lane?["cancelled"] as? String == "overflow")
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(harness.output.events("lane-overflow").count == 1)
        #expect(!harness.stagingPresent)
    }

    @Test func aSecondCommandWhileAStepRunsAborts() async throws {
        let harness = try SessionHarness(lane: interruptibleLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        harness.send("next lane-root-cases")
        #expect(await offPool { harness.output.wait { $0["text"] as? String == "ready" } } != nil)
        harness.send("next verify-root-cases")
        #expect(await offPool { harness.outcome() } == .ended("command while a step was running"))
        #expect(!harness.stagingPresent)
    }

    @Test func aStagedFileSwappedAfterStagingFailsTheNextStep() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        #expect(await offPool { harness.steps(through: "baseline-root") })
        let target = harness.staging.path + "/" + SessionFile.fixture.rawValue
        #expect(chmod(target, 0o755) == 0)
        try Data("swapped".utf8).write(to: URL(fileURLWithPath: target))
        #expect(chmod(target, 0o555) == 0)
        let lane = await offPool { harness.step("lane-root-cases") }
        #expect((lane?["detail"] as? String)?.hasPrefix("staging verification failed") == true)
        // Nothing ran, R still matches, so the session ends and unstages.
        #expect(isEnded(await offPool { harness.outcome() }))
        #expect(try harness.laneCopies().isEmpty)
    }

    @Test func aFailedUnstageIsASafetyStop() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.parent.faults.removal = EBUSY
        harness.start()
        harness.send("abort")
        let outcome = await offPool { harness.outcome() }
        #expect(isSafetyStop(outcome))
        #expect((harness.output.events("session-ended").first?["safety"] as? String)?.hasPrefix("unstage failed") == true)
    }

    @Test func anInvalidCommandEndsTheSession() async throws {
        let harness = try SessionHarness(lane: passingLane)
        harness.start()
        harness.send("bogus")
        #expect(await offPool { harness.outcome() } == .ended("invalid command"))
    }
}

@Suite(.timeLimit(.minutes(1))) struct BrokerOutputTests {
    @Test func laneOutputIsDroppedAndCountedWhenTheQueueIsFullButSessionMessagesAreNot() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(pipe(&fds) == 0)
        let output = BrokerOutput(fd: fds[1], limits: .init(lines: 8, bytes: 1 << 20))
        // Nobody reads yet: the writer blocks on the full pipe and the queue fills.
        let filler = String(repeating: "x", count: 8_192)
        for _ in 0..<200 { output.sendDroppable(["event": "lane-output", "text": filler]) }
        output.send(["event": "step-finished", "step": "a"])
        #expect(output.droppedCount > 0)
        let collector = OutputCollector(fd: fds[0])
        #expect(output.finish(timeout: .seconds(20)))
        close(fds[1])
        let lines = await offPool { () -> [Line] in
            _ = collector.wait { $0["event"] as? String == "step-finished" }
            return collector.all.map(Line.init)
        }
        // Each notice carries the running total, so the last one is the total.
        let dropNotice = try #require(lines.last { $0["event"] as? String == "output-dropped" })
        #expect(dropNotice["count"] as? Int == output.droppedCount)
        #expect(lines.contains { $0["event"] as? String == "step-finished" })
        #expect(lines.filter { $0["event"] as? String == "lane-output" }.count == 200 - output.droppedCount)
    }

    @Test func aGoneReaderDoesNotBlockFinish() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(pipe(&fds) == 0)
        close(fds[0])
        // The broker ignores SIGPIPE; leave it ignored, since restoring the
        // default could kill the test process on another test's write.
        signal(SIGPIPE, SIG_IGN)
        let output = BrokerOutput(fd: fds[1])
        output.send(["event": "ready"])
        #expect(!output.finish(timeout: .seconds(5)))
        close(fds[1])
    }
}

@Suite struct ProcessScanTests {
    @Test func theSystemScannerFindsAProcessByItsExecutableDirectory() throws {
        let executable = try #require(Bundle.main.executablePath ?? CommandLine.arguments.first)
        let directory = URL(fileURLWithPath: executable).resolvingSymlinksInPath().deletingLastPathComponent().path
        let scan = try #require(SystemProcessScanner().scan(under: directory, sparing: nil))
        let mine = try #require(scan.matches.first { $0.hasPrefix("\(getpid()) ") })
        let none = try #require(SystemProcessScanner().scan(under: "/nonexistent-\(UUID().uuidString)", sparing: nil))
        #expect(none.matches.isEmpty)
        // Only this exact pid with this exact path is spared.
        let path = String(mine.dropFirst("\(getpid()) ".count))
        let spared = try #require(SystemProcessScanner().scan(under: directory, sparing: SparedProcess(pid: getpid(), path: path)))
        #expect(!spared.matches.contains(mine))
        let wrongPath = try #require(SystemProcessScanner().scan(under: directory, sparing: SparedProcess(pid: getpid(), path: path + "x")))
        #expect(wrongPath.matches.contains(mine))
        let wrongPID = try #require(SystemProcessScanner().scan(under: directory, sparing: SparedProcess(pid: getppid(), path: path)))
        #expect(wrongPID.matches.contains(mine))
    }
}

@Suite(.timeLimit(.minutes(1))) struct LaneLogTests {
    @Test func appendsNeverWaitOnTheWriterAndDropsAreCountedInTheLog() async throws {
        let fixture = try StagingFixture()
        let (_, staging) = try fixture.stage()
        let stall = ResultBox<Bool>()
        let log = LaneLog(staging: staging, name: "root-cases", limits: .init(lines: 8, bytes: 1 << 20),
                          beforeWrite: { _ = stall.wait(.seconds(30)) })
        let start = ContinuousClock.now
        for index in 0..<1_000 { log.append(.line(.stdout, Array("line \(index)".utf8), truncated: false)) }
        #expect(ContinuousClock.now - start < .seconds(2))
        let dropped = log.droppedCount
        #expect(dropped > 0)
        log.close()
        stall.set(true)
        #expect(await offPool { log.waitFinished(.seconds(10)) })
        let text = try String(contentsOfFile: staging.logsPath + "/root-cases.log", encoding: .utf8)
        #expect(text.hasSuffix("[broker] \(dropped) lines dropped: the log writer fell behind\n"))
        #expect(text.split(separator: "\n").count == 1_000 - dropped + 1)
        #expect(log.failure == nil)
        // Every write succeeded, but lines were dropped: not complete.
        #expect(log.incompleteness(finished: true) == "\(dropped) lines dropped")
    }

    @Test func aFailedWriteMakesTheLogIncompleteAndStopsWriting() async throws {
        let fixture = try StagingFixture()
        let path = fixture.root.appendingPathComponent("readonly.log").path
        FileManager.default.createFile(atPath: path, contents: Data())
        // Read-only: every write fails with EBADF.
        let fd = open(path, O_RDONLY | O_CLOEXEC)
        #expect(fd >= 0)
        let log = LaneLog(descriptor: fd, openFailure: nil)
        log.append(.line(.stdout, Array("one".utf8), truncated: false))
        log.append(.line(.stdout, Array("two".utf8), truncated: false))
        log.close()
        #expect(await offPool { log.waitFinished(.seconds(10)) })
        #expect(log.failure == "write errno \(EBADF)")
        #expect(log.incompleteness(finished: true) == "write errno \(EBADF)")
        #expect(log.incompleteness(finished: false) == "the log writer did not finish")
    }

    @Test func aCleanLogIsComplete() async throws {
        let fixture = try StagingFixture()
        let (_, staging) = try fixture.stage()
        let log = LaneLog(staging: staging, name: "root-cases")
        log.append(.line(.stdout, Array("one".utf8), truncated: false))
        log.close()
        #expect(await offPool { log.waitFinished(.seconds(10)) })
        #expect(log.incompleteness(finished: true) == nil)
    }

    @Test func aLogWithoutAFileIsIncomplete() async {
        let log = LaneLog(descriptor: -1, openFailure: "open errno 17")
        log.close()
        #expect(await offPool { log.waitFinished(.seconds(10)) })
        #expect(log.failure == "open errno 17")
    }
}

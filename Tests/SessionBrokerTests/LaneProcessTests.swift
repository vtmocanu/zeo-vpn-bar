import Darwin
import Foundation
import os
import SessionBrokerCore
@testable import SessionBrokerRuntime
import TestFolders
import Testing

/// Runs a blocking call on a dedicated thread, so no Swift concurrency pool
/// thread ever waits on a process.
func offPool<T: Sendable>(_ body: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { continuation in
        Thread { continuation.resume(returning: body()) }.start()
    }
}

/// Collects relay events from the relay thread.
final class EventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [LaneOutputEvent] = []

    func append(_ event: LaneOutputEvent) { lock.withLock { events.append(event) } }
    var all: [LaneOutputEvent] { lock.withLock { events } }

    func lines(_ stream: LaneStream) -> [String] {
        all.compactMap {
            if case .line(stream, let bytes, false) = $0 { return String(decoding: bytes, as: UTF8.self) }
            return nil
        }
    }
}

final class StubDirectory {
    let root: URL
    let work: URL

    init() throws {
        root = TestFolders.run.appendingPathComponent("broker-lane-\(UUID().uuidString)")
        work = root.appendingPathComponent("work")
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
    }

    deinit { try? FileManager.default.removeItem(at: root) }

    func script(_ name: String, _ body: String) throws -> String {
        let url = root.appendingPathComponent(name)
        try ("#!/bin/sh\n" + body + "\n").write(to: url, atomically: true, encoding: .utf8)
        #expect(chmod(url.path, 0o755) == 0)
        return url.path
    }
}

let fastLimits = LaneLimits(
    outputBytes: 1024 * 1024, lineBytes: 4096, maximumReports: 100,
    interruptGrace: .seconds(10), terminateGrace: .seconds(10), settle: .seconds(10)
)

func run(_ executable: String, _ arguments: [String] = [], environment: [String: String] = ["PATH": "/usr/bin:/bin"],
         work: URL, limits: LaneLimits = fastLimits, cancelAfter: (CancelReason, Double)? = nil,
         events: EventLog = EventLog()) async throws -> LaneRunResult {
    let lane = try LaneRun.start(executable: executable, arguments: arguments, environment: environment,
                                 workingDirectory: work.path, limits: limits, onEvent: events.append)
    if let (reason, delay) = cancelAfter {
        // Cancel only once the stub reports its traps are installed.
        let ready = await offPool {
            let deadline = Date().addingTimeInterval(10)
            while Date() < deadline && !events.lines(.stdout).contains("ready") { Thread.sleep(forTimeInterval: 0.01) }
            return events.lines(.stdout).contains("ready")
        }
        #expect(ready)
        await offPool { Thread.sleep(forTimeInterval: delay) }
        lane.cancel(reason)
    }
    let result = await offPool { lane.waitForResult(timeout: .seconds(60)) }
    return try #require(result)
}

@Suite(.timeLimit(.minutes(2))) struct LaneProcessTests {
    @Test func relaysBothStreamsAndParsesReports() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", #"""
        echo '{"caseID":"root-cleanup","reason":"owned-resource-cleanup-incomplete","status":"fail"}'
        echo 'plain line'
        echo 'to stderr' >&2
        printf 'no newline'
        exit 70
        """#)
        let events = EventLog()
        let result = try await run(script, work: stubs.work, events: events)
        #expect(result.termination == .exited(70))
        #expect(result.termination.gradedStatus == 70)
        #expect(result.reports == [LaneReport(caseID: "root-cleanup", status: "fail", reason: "owned-resource-cleanup-incomplete")])
        #expect(events.lines(.stdout).count == 3)
        #expect(events.lines(.stdout).last == "no newline")
        #expect(events.lines(.stderr) == ["to stderr"])
        #expect(result.cancelReason == nil)
        #expect(result.signalsSent == [])
        #expect(result.groupCleared)
        #expect(LaneAllowlist.rootCases.classify(try #require(result.termination.gradedStatus), result.reports)
            == .safetyStop("lane cleanup failed (exit 70)"))
    }

    @Test func passesExactlyTheGivenEnvironment() async throws {
        let stubs = try StubDirectory()
        let events = EventLog()
        let environment = ["PATH": "/usr/bin:/bin", "SUDO_UID": "501", "SUDO_GID": "20"]
        let result = try await run("/usr/bin/env", environment: environment, work: stubs.work, events: events)
        #expect(result.termination == .exited(0))
        #expect(events.lines(.stdout).sorted() == ["PATH=/usr/bin:/bin", "SUDO_GID=20", "SUDO_UID=501"])
    }

    @Test func stdinIsDevNullAndTheWorkingDirectoryIsFixed() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", """
        # Open and empty (/dev/null), not closed: wc fails on a closed descriptor.
        if count=$(wc -c 2>/dev/null); then echo "eof:$(echo $count)"; else echo closed; fi
        pwd -P
        ps -o pgid= -p $$ | tr -d ' '
        echo $$
        """)
        let events = EventLog()
        let result = try await run(script, work: stubs.work, events: events)
        #expect(result.termination == .exited(0))
        let lines = events.lines(.stdout)
        try #require(lines.count == 4)
        #expect(lines[0] == "eof:0")
        let real = try #require(realpath(stubs.work.path, nil))
        defer { free(real) }
        #expect(lines[1] == String(cString: real))
        // Its own process group: the group id is its process id.
        #expect(lines[2] == lines[3])
    }

    @Test func noOtherDescriptorIsInherited() async throws {
        let stubs = try StubDirectory()
        // A descriptor open in the broker without close-on-exec, like a
        // command pipe would be, must not reach the lane.
        // Moved to numbers no shell uses for itself (some shells keep the
        // script open on a low descriptor such as 10), so a hit is a leak.
        var pair: [Int32] = [-1, -1]
        #expect(pipe(&pair) == 0)
        let leaked = [fcntl(pair[0], F_DUPFD, 300), fcntl(pair[1], F_DUPFD, 300)]
        close(pair[0]); close(pair[1])
        #expect(leaked.allSatisfy { $0 >= 300 })
        defer { close(leaked[0]); close(leaked[1]) }
        let script = try stubs.script("lane", """
        for fd in \(leaked[0]) \(leaked[1]) 3 4 5 6 7 8 9; do
          if ( : <&$fd ) 2>/dev/null || ( : >&$fd ) 2>/dev/null; then echo "open:$fd"; fi
        done
        echo done
        """)
        let events = EventLog()
        let result = try await run(script, work: stubs.work, events: events)
        #expect(result.termination == .exited(0))
        #expect(events.lines(.stdout) == ["done"])
    }

    @Test func cancelSendsSIGINTFirstAndTheLaneCleansUp() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", """
        trap 'echo cleaned; exit 130' INT
        echo ready
        while :; do sleep 0.05; done
        """)
        let events = EventLog()
        let result = try await run(script, work: stubs.work, cancelAfter: (.deadline, 0.5), events: events)
        #expect(result.termination == .exited(130))
        #expect(result.signalsSent == [SIGINT])
        #expect(result.cancelReason == .deadline)
        #expect(events.lines(.stdout).contains("cleaned"))
        #expect(result.groupCleared)
    }

    @Test func aLaneIgnoringSIGINTGetsSIGTERMThenSIGKILL() async throws {
        let stubs = try StubDirectory()
        var limits = fastLimits
        limits.interruptGrace = .milliseconds(300)
        limits.terminateGrace = .milliseconds(300)
        let ignoresInt = try stubs.script("int", "trap '' INT\necho ready\nwhile :; do sleep 0.05; done")
        let first = try await run(ignoresInt, work: stubs.work, limits: limits, cancelAfter: (.endOfInput, 0.3))
        #expect(first.signalsSent.prefix(2) == [SIGINT, SIGTERM])
        #expect(first.termination == .signaled(SIGTERM))
        #expect(first.groupCleared)

        let ignoresBoth = try stubs.script("both", "trap '' INT TERM\necho ready\nwhile :; do sleep 0.05; done")
        let second = try await run(ignoresBoth, work: stubs.work, limits: limits, cancelAfter: (.lifetime, 0.3))
        #expect(second.signalsSent.prefix(3) == [SIGINT, SIGTERM, SIGKILL])
        #expect(second.termination == .signaled(SIGKILL))
        #expect(second.termination.gradedStatus == 137)
        #expect(second.cancelReason == .lifetime)
        #expect(second.groupCleared)
    }

    @Test func straysInTheGroupAreKilledBeforeTheLaneIsReaped() async throws {
        let stubs = try StubDirectory()
        // The stray keeps the output pipe open, so the relay also proves it is gone.
        let script = try stubs.script("lane", "sleep 1000 &\necho $! \nexit 0")
        let events = EventLog()
        let result = try await run(script, work: stubs.work, events: events)
        #expect(result.termination == .exited(0))
        #expect(result.strayProcesses == 1)
        #expect(result.signalsSent == [SIGKILL])
        #expect(result.groupCleared)
        let first = try #require(events.lines(.stdout).first)
        let stray = try #require(pid_t(first))
        #expect(kill(stray, 0) == -1 || LaneRunTestAccess.isZombie(stray))
    }

    @Test func outputPastTheCapIsReportedOnceAndCancelsTheLane() async throws {
        let stubs = try StubDirectory()
        var limits = fastLimits
        limits.outputBytes = 64 * 1024
        let script = try stubs.script("lane", "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done")
        let events = EventLog()
        let result = try await run(script, work: stubs.work, limits: limits, events: events)
        #expect(result.overflowed)
        #expect(result.cancelReason == .overflow)
        #expect(result.signalsSent.first == SIGINT)
        #expect(events.all.filter { $0 == .overflow }.count == 1)
        let relayed = events.all.reduce(0) { total, event in
            if case .line(_, let bytes, _) = event { return total + bytes.count + 1 }
            return total
        }
        #expect(relayed <= limits.outputBytes + 64 * 1024)
    }

    @Test func longLinesAreSplitAndTheirTailsAreNeverReports() async throws {
        let stubs = try StubDirectory()
        // 64-byte line cap: 64 x's, then a valid report as the tail of the same line.
        let report = #"{"caseID":"root-cleanup","reason":"r","status":"fail"}"#
        let script = try stubs.script("lane", "printf '%s' \(String(repeating: "x", count: 64)); echo '\(report)'\necho '\(report)' | cut -c1-10")
        let events = EventLog()
        var limits = fastLimits
        limits.lineBytes = 64
        let result = try await run(script, work: stubs.work, limits: limits, events: events)
        #expect(result.reports == [])
        let chunks = events.all.compactMap { event -> Bool? in
            if case .line(.stdout, _, let truncated) = event { return truncated }
            return nil
        }
        #expect(chunks == [true, false, false])
    }

    @Test func aMissingExecutableFailsToSpawn() throws {
        let stubs = try StubDirectory()
        #expect(throws: LaneSpawnFailure.spawn(ENOENT)) {
            _ = try LaneRun.start(executable: stubs.root.appendingPathComponent("none").path, arguments: [],
                                  environment: [:], workingDirectory: stubs.work.path, limits: fastLimits) { _ in }
        }
    }
}

/// A one-shot gate a dedicated thread can block on.
final class Gate: @unchecked Sendable {
    private let semaphore = DispatchSemaphore(value: 0)
    func wait() { semaphore.wait() }
    func open() { semaphore.signal() }
}

/// Polls a condition on a dedicated thread, up to a bound.
func eventually(_ seconds: Double = 5, _ condition: @escaping @Sendable () -> Bool) async -> Bool {
    await offPool {
        let deadline = Date().addingTimeInterval(seconds)
        while Date() < deadline {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return condition()
    }
}

@Suite(.timeLimit(.minutes(2))) struct LaneProcessRevisionTests {
    private func start(_ script: String, _ stubs: StubDirectory, limits: LaneLimits = fastLimits,
                       system: LaneSystem = .real, events: EventLog = EventLog(),
                       onEvent: (@Sendable (LaneOutputEvent) -> Void)? = nil) throws -> LaneRun {
        try LaneRun.start(executable: script, arguments: [], environment: ["PATH": "/usr/bin:/bin"],
                          workingDirectory: stubs.work.path, limits: limits, system: system,
                          onEvent: onEvent ?? events.append)
    }

    private func result(_ lane: LaneRun) async throws -> LaneRunResult {
        try #require(await offPool { lane.waitForResult(timeout: .seconds(60)) })
    }

    @Test func theLeaderStaysUnreapedWhileASignalIsInFlight() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "/bin/sleep 0.3\nexit 0")
        let gate = Gate()
        var system = LaneSystem.real
        system.beforeSignal = { signal in if signal == SIGINT { gate.wait() } }
        let lane = try start(script, stubs, system: system)
        lane.cancel(.deadline)
        // The lane exits on its own while the cancel is paused between
        // deciding and signalling. It must stay an unreaped zombie...
        let pid = lane.pid
        #expect(await eventually { LaneRun.processState(pid) == .zombie })
        // ...and no result is published while the signal is in flight.
        #expect(await offPool { lane.waitForResult(timeout: .milliseconds(500)) } == nil)
        #expect(LaneRun.processState(pid) == .zombie)
        gate.open()
        let finished = try await result(lane)
        #expect(finished.termination == .exited(0))
        #expect(finished.signalsSent == [SIGINT])
        #expect(finished.groupCleared)
    }

    @Test func anUnobservedExitIsUnknownAndNeverReaped() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "exit 0")
        var system = LaneSystem.real
        system.observeExit = { _ in EIO }
        let lane = try start(script, stubs, system: system)
        let finished = try await result(lane)
        #expect(finished.termination == .unknown("exit not observed (errno \(EIO))"))
        #expect(finished.termination.gradedStatus == nil)
        #expect(!finished.groupCleared)
        // The test reaps what the run refused to.
        let pid = lane.pid
        #expect(await offPool { var status: Int32 = 0; return waitpid(pid, &status, 0) } == pid)
    }

    @Test func aFailedReapIsUnknown() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "exit 0")
        var system = LaneSystem.real
        system.reap = { _ in nil }
        let lane = try start(script, stubs, system: system)
        let finished = try await result(lane)
        #expect(finished.termination == .unknown("reap failed"))
        #expect(!finished.groupCleared)
        let pid = lane.pid
        #expect(await offPool { var status: Int32 = 0; return waitpid(pid, &status, 0) } == pid)
    }

    @Test func aRelayReadErrorIsNotACleanEndOfFile() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "echo hello\nexit 0")
        var system = LaneSystem.real
        system.read = { _, _, _ in (-1, EIO) }
        let lane = try start(script, stubs, system: system)
        let finished = try await result(lane)
        #expect(!finished.groupCleared)
    }

    /// A count that is negative without an errno, or larger than the buffer,
    /// must fail the relay, never reach a slice (which would trap).
    @Test(arguments: [(-5, Int32(0)), (Int.min, Int32(0)), (64 * 1024 + 1, Int32(0))])
    func anImpossibleReadCountFailsTheRelayWithoutTrapping(count: Int, code: Int32) async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "echo hello\nexit 0")
        var system = LaneSystem.real
        system.read = { _, _, _ in (count, code) }
        let finished = try await result(try start(script, stubs, system: system))
        #expect(finished.termination == .exited(0))
        #expect(!finished.groupCleared)
        #expect(finished.outputBytes == 0)
    }

    @Test func groupListingSeparatesFailureFromAnEmptyGroup() {
        let size = Int32(MemoryLayout<pid_t>.size)
        let buffer: [pid_t] = [11, 12, 0, 0]
        typealias L = LaneRun.GroupListing
        #expect(LaneRun.interpretGroupListing(returned: 0, errno: 0, buffer: buffer) == L.members([]))
        #expect(LaneRun.interpretGroupListing(returned: 0, errno: ESRCH, buffer: buffer) == L.failed("errno \(ESRCH)"))
        #expect(LaneRun.interpretGroupListing(returned: 2 * size, errno: 0, buffer: buffer) == L.members([11, 12]))
        // A stale errno does not turn a non-zero count into a failure.
        #expect(LaneRun.interpretGroupListing(returned: size, errno: EINTR, buffer: buffer) == L.members([11]))
        #expect(LaneRun.interpretGroupListing(returned: 4 * size, errno: 0, buffer: buffer) == L.bufferFull)
        for bad: Int32 in [-1, size + 1, 3, 5 * size] {
            guard case .failed = LaneRun.interpretGroupListing(returned: bad, errno: 0, buffer: buffer) else {
                Issue.record("accepted \(bad)")
                continue
            }
        }
        // The kernel answers a lookup of a group that does not exist with an
        // empty success, so an empty listing never proves anything: callers
        // require the group's own unreaped leader to be listed.
        #expect(LaneRun.groupMembers(pid_t(Int32.max - 7)) == [])
        #expect(LaneRun.groupMembers(getpgrp())?.contains(getpid()) == true)
    }

    @Test func ioCountAcceptsOnlyCountsWithinTheOfferedSpace() {
        #expect(IOCount.checked(0, offered: 4) == 0)
        #expect(IOCount.checked(4, offered: 4) == 4)
        #expect(IOCount.checked(5, offered: 4) == nil)
        #expect(IOCount.checked(-1, offered: 4) == nil)
        #expect(IOCount.checked(Int.min, offered: 4) == nil)
    }

    @Test func uninspectableStraysAreNotCleared() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "/bin/sleep 1000 &\nexit 0")
        var unknownState = LaneSystem.real
        unknownState.state = { _ in .unknown }
        // launchd can reap the killed stray before the next listing, and then
        // nothing is left to ask about: the first listing stays.
        let listed = OSAllocatedUnfairLock<[pid_t]?>(initialState: nil)
        unknownState.members = { group in
            listed.withLock { first in
                if first == nil { first = LaneRun.groupMembers(group) }
                return first
            }
        }
        let first = try await result(try start(script, stubs, system: unknownState))
        #expect(first.strayProcesses == 1)
        #expect(!first.groupCleared)
        var noListing = LaneSystem.real
        noListing.members = { _ in nil }
        var limits = fastLimits
        limits.settle = .seconds(1)
        let lane = try start(script, stubs, limits: limits, system: noListing)
        let second = try await result(lane)
        #expect(!second.groupCleared)
        // The run could not list the group, so its stray is still alive and
        // still holds the group id: the test clears it.
        #expect(kill(-lane.pid, SIGKILL) == 0)
    }

    @Test func aListingWithoutTheLeaderIsNotEvidence() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("lane", "exit 0")
        var empty = LaneSystem.real
        empty.members = { _ in [] }
        let finished = try await result(try start(script, stubs, system: empty))
        #expect(finished.termination == .exited(0))
        #expect(!finished.groupCleared)
    }

    @Test func overflowCancelsEvenWhenTheCallbackStalls() async throws {
        let stubs = try StubDirectory()
        var limits = fastLimits
        limits.outputBytes = 64 * 1024
        limits.settle = .seconds(1)
        let script = try stubs.script("lane", "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done")
        let gate = Gate()
        let lane = try start(script, stubs, limits: limits) { event in
            if event == .overflow { gate.wait() }
        }
        let pid = lane.pid
        // The callback is stalled on the overflow event, yet the lane is
        // interrupted and exits.
        #expect(await eventually { [.zombie, .gone].contains(LaneRun.processState(pid)) })
        gate.open()
        let finished = try await result(lane)
        #expect(finished.cancelReason == .overflow)
        #expect(finished.signalsSent.first == SIGINT)
    }

    @Test func cleanupFailuresAreKeptPastTheReportCap() async throws {
        let stubs = try StubDirectory()
        var limits = fastLimits
        limits.maximumReports = 3
        let ordinary = #"{"caseID":"case","reason":"r","status":"pass"}"#
        let cleanup = #"{"caseID":"installed-products","reason":"root-owned-bin-cleanup-failed","status":"fail"}"#
        let script = try stubs.script("lane", String(repeating: "echo '\(ordinary)'\n", count: 5) + "echo '\(cleanup)'\nexit 70")
        let finished = try await result(try start(script, stubs, limits: limits))
        #expect(finished.reports.count == 4)
        #expect(finished.reports.last == LaneReport(caseID: "installed-products", status: "fail", reason: "root-owned-bin-cleanup-failed"))
        #expect(LaneAllowlist.rootCases.classify(70, finished.reports) == .safetyStop("lane cleanup failed (exit 70)"))
    }
}

enum LaneRunTestAccess {
    static func isZombie(_ pid: pid_t) -> Bool {
        let state = LaneRun.processState(pid)
        return state == .zombie || state == .gone
    }
}

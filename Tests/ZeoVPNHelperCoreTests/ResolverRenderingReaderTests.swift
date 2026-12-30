#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import Testing
@testable import ZeoVPNHelperCore

/// The bounded `scutil --dns` reader (M3 D2c-2), pointed at scripts.
@Suite("Resolver rendering reader")
struct ResolverRenderingReaderTests {
    private static let dump = """
        DNS configuration

        resolver #1
          search domain[0] : home.test
          nameserver[0] : 192.0.2.1
          flags    : Request A records, Request AAAA records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        DNS configuration (for scoped queries)

        resolver #1
          search domain[0] : home.test
          nameserver[0] : 192.0.2.1
          if_index : 4 (en0)
          flags    : Scoped, Request A records, Request AAAA records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        """

    /// A directory holding one executable script; removed on deinit.
    private final class Script {
        let directory: URL
        var path: String { directory.appendingPathComponent("tool").path }
        func file(_ name: String) -> String { directory.appendingPathComponent(name).path }

        init(_ body: (Script) -> String) throws {
            directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-render-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            try ("#!/bin/sh\n" + body(self) + "\n").write(toFile: path, atomically: false, encoding: .utf8)
            guard chmod(path, 0o755) == 0 else { throw POSIXError(.EPERM) }
        }

        func contents(_ name: String) -> String? { try? String(contentsOfFile: file(name), encoding: .utf8) }

        deinit { try? FileManager.default.removeItem(at: directory) }
    }

    private func read(_ script: Script, within milliseconds: Int = 5_000) -> Result<ResolverDump, ResolverRenderingReader.Failure> {
        ResolverRenderingReader(executable: script.path).read(until: .now + .milliseconds(milliseconds))
    }

    /// The child's PID from the file the script wrote, and whether it is gone.
    private func childGone(_ script: Script) throws -> Bool {
        let text = try #require(script.contents("pid")).trimmingCharacters(in: .whitespacesAndNewlines)
        let pid = try #require(pid_t(text))
        return kill(pid, 0) == -1 && errno == ESRCH
    }

    @Test("a complete dump on standard output parses; the only argument is --dns")
    func readsDump() throws {
        let dumpFile = try Script { _ in "" }
        try Self.dump.write(toFile: dumpFile.file("dump"), atomically: false, encoding: .utf8)
        let script = try Script { s in "echo \"$#:$*\" > '\(s.file("args"))'\nexec /bin/cat '\(dumpFile.file("dump"))'" }
        let dump = try read(script).get()
        #expect(dump.resolvers.map(\.section) == [.ordinary, .scoped])
        #expect(script.contents("args") == "1:--dns\n")
    }

    @Test("a nonzero exit is refused before any parse, even with a valid dump")
    func nonzeroExit() throws {
        let dumpFile = try Script { _ in "" }
        try Self.dump.write(toFile: dumpFile.file("dump"), atomically: false, encoding: .utf8)
        let script = try Script { _ in "/bin/cat '\(dumpFile.file("dump"))'\nexit 3" }
        #expect(read(script) == .failure(.exited))
    }

    @Test("output the strict parser cannot account for is unreadable")
    func unreadable() throws {
        let script = try Script { _ in "echo hello" }
        guard case .failure(.unreadable) = read(script) else { Issue.record("expected unreadable"); return }
    }

    @Test("a child that outlives the deadline is killed and reaped within the bound")
    func timeout() throws {
        let script = try Script { s in "echo $$ > '\(s.file("pid"))'\nexec /bin/sleep 30" }
        let started = ContinuousClock.now
        #expect(read(script, within: 3_000) == .failure(.timedOut))
        #expect(started.duration(to: .now) < .seconds(20))
        #expect(try childGone(script))
    }

    @Test("a child that exits late, after closing its output, still times out and is reaped")
    func lateExit() throws {
        let script = try Script { s in "echo $$ > '\(s.file("pid"))'\nexec 1>&-\nexec /bin/sleep 30" }
        let started = ContinuousClock.now
        #expect(read(script, within: 3_000) == .failure(.timedOut))
        #expect(started.duration(to: .now) < .seconds(20))
        #expect(try childGone(script))
    }

    @Test("output past the cap is refused and the child killed")
    func oversized() throws {
        let script = try Script { s in "echo $$ > '\(s.file("pid"))'\nexec /usr/bin/yes" }
        #expect(read(script) == .failure(.oversized))
        #expect(try childGone(script))
    }

    @Test("no child is spawned at or after the deadline")
    func expiredStart() throws {
        final class Signals: @unchecked Sendable {
            private let lock = NSLock()
            private var sent = 0
            var count: Int { lock.withLock { sent } }
            func record() { lock.withLock { sent += 1 } }
        }
        let signals = Signals()
        let script = try Script { s in "echo run >> '\(s.file("runs"))'\nexec /bin/sleep 30" }
        // A spawned child would be killed through the seam: none may be.
        let reader = ResolverRenderingReader(executable: script.path, signal: { signals.record(); return Darwin.kill($0, $1) })
        #expect(reader.read(until: .now - .milliseconds(1)) == .failure(.timedOut))
        #expect(signals.count == 0 && !reader.hasPendingChild)
        #expect(script.contents("runs") == nil)
    }

    @Test("a successful exit observed after the deadline is refused")
    func lateSuccess() throws {
        let dumpFile = try Script { _ in "" }
        try Self.dump.write(toFile: dumpFile.file("dump"), atomically: false, encoding: .utf8)
        let script = try Script { _ in "exec /bin/cat '\(dumpFile.file("dump"))'" }
        final class Offset: @unchecked Sendable {
            private let lock = NSLock()
            private var value: Duration = .zero
            var current: Duration { lock.withLock { value } }
            func jump() { lock.withLock { value = .seconds(60) } }
        }
        let offset = Offset()
        let reader = ResolverRenderingReader(executable: script.path, now: { ContinuousClock.now + offset.current })
        #expect((try? reader.read(until: .now + .seconds(5)).get()) != nil)
        reader.exitObserved = { offset.jump() }
        #expect(reader.read(until: .now + .seconds(5)) == .failure(.timedOut))
    }

    @Test("a killed child still unreaped stays owned: no spawn over it until it is reaped")
    func pendingChild() throws {
        let script = try Script { s in "echo $$ > '\(s.file("pid"))'\necho run >> '\(s.file("runs"))'\nexec /bin/sleep 30" }
        // The kill is withheld, so the child outlives the reap grace.
        let reader = ResolverRenderingReader(executable: script.path, signal: { _, _ in 0 }, reapGrace: .milliseconds(200))
        let started = ContinuousClock.now
        #expect(reader.read(until: .now + .seconds(3)) == .failure(.timedOut))
        #expect(started.duration(to: .now) < .seconds(20))
        #expect(reader.hasPendingChild && !reader.reapPending())
        #expect(reader.read(until: .now + .seconds(3)) == .failure(.childPending))
        #expect(script.contents("runs") == "run\n")

        let text = try #require(script.contents("pid"))
        let pid = try #require(pid_t(text.trimmingCharacters(in: .whitespacesAndNewlines)))
        #expect(kill(pid, SIGKILL) == 0)
        let limit = ContinuousClock.now + .seconds(5)
        while !reader.reapPending(), ContinuousClock.now < limit { usleep(5_000) }
        #expect(!reader.hasPendingChild && kill(pid, 0) == -1)
    }

    @Test("a missing executable fails to spawn")
    func spawnFailure() {
        let reader = ResolverRenderingReader(executable: "/nonexistent/zeo-render-\(UUID().uuidString)")
        #expect(reader.read(until: .now + .seconds(2)) == .failure(.spawnFailed))
    }

    @Test("the child gets no environment and no inherited descriptor past standard error")
    func isolation() throws {
        let leaked = open("/dev/null", O_RDONLY)
        try #require(leaked > 2)
        defer { close(leaked) }
        let script = try Script { s in
            "/usr/bin/env > '\(s.file("env"))'\n"
                + "if [ -e /dev/fd/\(leaked) ]; then echo leaked; else echo clean; fi > '\(s.file("fds"))'"
        }
        #expect(read(script) == .failure(.unreadable(.empty)))
        let environment = try #require(script.contents("env"))
        #expect(!environment.contains("HOME=") && !environment.contains("PATH=/usr"))
        #expect(script.contents("fds") == "clean\n")
    }
}
#endif

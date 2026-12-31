import Darwin
import Foundation
@testable import SessionBrokerCore
@testable import SessionBrokerRuntime
import TestFolders
import Testing

private let pinA = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let pinB = "pin-sha256:" + String(repeating: "b", count: 41) + "+/="

private func readyLine(_ slot: FixtureDNSSlot, pin: String, port: Int? = nil, server: String? = nil, domain: String? = nil) -> String {
    #"{"dnsDomains":["\#(domain ?? slot.domain)"],"dnsServers":["\#(server ?? slot.server)"],"event":"ready","pin":"\#(pin)","port":\#(port ?? slot.port),"slot":"\#(slot.name)"}"#
}

@Suite("Fixture DNS: readiness lines")
struct FixtureReadinessTests {
    private func accept(_ lines: [String]) throws -> FixtureReadiness {
        var readiness = FixtureReadiness()
        for line in lines { try readiness.accept(Array(line.utf8)) }
        return readiness
    }

    @Test func bothSlotsInEitherOrderComplete() throws {
        for lines in [[readyLine(.a, pin: pinA), readyLine(.b, pin: pinB)], [readyLine(.b, pin: pinB), readyLine(.a, pin: pinA)]] {
            let readiness = try accept(lines)
            #expect(readiness.isComplete)
            #expect(readiness.ready["A"] == FixtureSlotReady(slot: .a, pin: pinA))
            #expect(readiness.ready["B"] == FixtureSlotReady(slot: .b, pin: pinB))
        }
        #expect(try !accept([readyLine(.a, pin: pinA)]).isComplete)
    }

    @Test func theSlotTuplesAreFixed() {
        #expect(FixtureDNSSlot.all.map(\.port) == [18443, 18444])
        #expect(FixtureDNSSlot.a.server == "192.0.2.53" && FixtureDNSSlot.a.unusedPartner == "192.0.2.52")
        #expect(FixtureDNSSlot.b.server == "198.51.100.53" && FixtureDNSSlot.b.unusedPartner == "198.51.100.52")
        #expect(FixtureDNSSlot.all.allSatisfy { $0.domain.hasSuffix(".test") })
    }

    @Test(arguments: [
        (readyLine(.a, pin: pinA, port: 18444), FixtureReadiness.Failure.wrongPort("A")),
        (readyLine(.a, pin: pinA, server: "192.0.2.54"), .wrongDNS("A")),
        (readyLine(.b, pin: pinB, domain: "a.fixture.test"), .wrongDNS("B")),
        (readyLine(.a, pin: "pin-sha256:short="), .badPin("A")),
        (readyLine(.a, pin: "sha256:" + String(repeating: "A", count: 43) + "="), .badPin("A")),
        (readyLine(.a, pin: "pin-sha256:" + String(repeating: "A", count: 43) + "A"), .badPin("A")),
        (#"{"event":"ready","pin":"\#(pinA)","port":18443,"slot":"A"}"#, .unexpectedLine),
        (#"{"event":"tunnel-open","slot":"A"}"#, .unexpectedLine),
        (#"{"dnsDomains":["a.fixture.test"],"dnsServers":["192.0.2.53"],"event":"ready","pin":"\#(pinA)","port":18443,"slot":"C"}"#, .wrongSlot),
        (#"{"dnsDomains":["a.fixture.test","x.test"],"dnsServers":["192.0.2.53"],"event":"ready","pin":"\#(pinA)","port":18443,"slot":"A"}"#, .wrongDNS("A")),
        (#"{"caseID":"desktop-gateway","reason":"port-unavailable","status":"fail"}"#, .refused("port-unavailable")),
        (#"{"caseID":"desktop-gateway","reason":"Not Fixed","status":"fail"}"#, .unexpectedLine),
        ("not json", .malformedLine),
        (#"{"event":"ready","event":"ready"}"#, .malformedLine),
    ])
    func refuses(line: String, failure: FixtureReadiness.Failure) {
        #expect(throws: failure) { try accept([line]) }
    }

    @Test func aSecondLineForTheSameSlotIsRefused() {
        #expect(throws: FixtureReadiness.Failure.duplicateSlot("A")) { try accept([readyLine(.a, pin: pinA), readyLine(.a, pin: pinA)]) }
    }

    @Test func anOversizeLineIsRefused() {
        let line = readyLine(.a, pin: pinA) + String(repeating: " ", count: FixtureReadiness.maximumLineBytes)
        #expect(throws: FixtureReadiness.Failure.oversizeLine) { try accept([line]) }
    }
}

/// A stand-in fixture: a shell script that reports how it was started, then
/// behaves as `body` says.
private final class StubFixture {
    let directory: URL
    let script: String
    let errorLog: Int32
    let user = InvokingUser(uid: getuid(), gid: getgid())

    init(body: String) throws {
        directory = TestFolders.run.appendingPathComponent("zeo-fixture-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        script = directory.appendingPathComponent("fixture").path
        try ("#!/bin/sh\n" + body + "\n").write(toFile: script, atomically: false, encoding: .utf8)
        guard chmod(script, 0o755) == 0 else { throw POSIXError(.EPERM) }
        errorLog = open(directory.appendingPathComponent("stderr").path, O_WRONLY | O_CREAT | O_CLOEXEC, 0o600)
    }

    var errorText: String { (try? String(contentsOf: directory.appendingPathComponent("stderr"), encoding: .utf8)) ?? "" }

    deinit {
        close(errorLog)
        try? FileManager.default.removeItem(at: directory)
    }
}

private func reap(_ pid: pid_t) -> Int32? {
    var status: Int32 = 0
    for _ in 0..<500 {
        let result = waitpid(pid, &status, WNOHANG)
        if result == pid { return (status & 0x7f) == 0 ? (status >> 8) & 0xff : -1 }
        usleep(10_000)
    }
    kill(pid, SIGKILL)
    return nil
}

@Suite("Fixture DNS: launching the fixture", .serialized)
struct FixtureLaunchTests {
    @Test func startsWithTheFixedArgumentsAnEmptyEnvironmentNoInheritedDescriptorAndItsOwnGroup() throws {
        guard getuid() >= 500 else { return }
        // An inheritable descriptor in the broker never reaches the child. A
        // fresh one, never a fixed number: other suites run in this process.
        let inheritable = open("/dev/null", O_RDONLY)
        #expect(inheritable > 2 && fcntl(inheritable, F_GETFD) & FD_CLOEXEC == 0)
        defer { close(inheritable) }
        let stub = try StubFixture(body: """
            echo "args:$*" >&2
            echo "env:$(/usr/bin/env | /usr/bin/wc -l | /usr/bin/tr -d ' ')" >&2
            if [ -e /dev/fd/\(inheritable) ]; then echo "leaked" >&2; else echo "closed" >&2; fi
            echo "group:$(/bin/ps -o pgid= -p $$ | /usr/bin/tr -d ' ') self:$$" >&2
            echo '\(readyLine(.b, pin: pinB))'
            echo '\(readyLine(.a, pin: pinA))'
            echo '{"event":"tunnel-open","slot":"A"}'
            /bin/cat >/dev/null
            echo "eof" >&2
            """)
        let child = try FixtureLaunch.start(executable: stub.script, stateDirectory: "/state dir", user: stub.user,
                                            errorLog: stub.errorLog)
        let (ready, rest) = try FixtureLaunch.readReadiness(from: child.output, within: .seconds(10))
        #expect(ready["A"]?.pin == pinA && ready["B"]?.pin == pinB)
        // Anything after the second readiness line is handed back, not dropped.
        #expect(String(decoding: rest, as: UTF8.self).hasPrefix("{\"event\":\"tunnel-open\"") || rest.isEmpty)
        close(child.input)
        #expect(reap(child.pid) == 0)
        close(child.output)
        let lines = stub.errorText.split(separator: "\n").map(String.init)
        #expect(lines.contains("args:--serve-live /state dir --stop-on-eof --push-dns --answer-dns"))
        // /usr/bin/env under an empty environment still sees the few that
        // /bin/sh itself sets (PWD, SHLVL, _), never the test's.
        let count = try #require(lines.first { $0.hasPrefix("env:") }.flatMap { Int($0.dropFirst(4)) })
        #expect(count <= 3)
        #expect(lines.contains("closed"))
        let group = try #require(lines.first { $0.hasPrefix("group:") })
        let parts = group.split(separator: " ").map { $0.split(separator: ":")[1] }
        #expect(parts.count == 2 && parts[0] == parts[1])
        #expect(lines.last == "eof")
    }

    @Test func anotherUsersIdsAreRefusedWithoutRoot() throws {
        guard getuid() != 0, getuid() >= 500 else { return }
        let stub = try StubFixture(body: "exit 0")
        for user in [InvokingUser(uid: getuid() + 1, gid: getgid()), InvokingUser(uid: getuid(), gid: getgid() + 1)] {
            #expect(throws: FixtureLaunchFailure.spawn(EINVAL)) {
                try FixtureLaunch.start(executable: stub.script, stateDirectory: "/state", user: user, errorLog: stub.errorLog)
            }
        }
    }

    @Test func aPipeEndThatCannotBeMarkedCloseOnExecStartsNothingAndLeaksNothing() throws {
        guard getuid() >= 500 else { return }
        let marker = TestFolders.run.appendingPathComponent("zeo-started-\(UUID().uuidString)").path
        let stub = try StubFixture(body: "/usr/bin/touch '\(marker)'")
        for failing in 0..<4 {
            var calls = 0
            var ends: [(number: Int32, inode: ino_t, held: Int32)] = []
            defer { for end in ends { close(end.held) } }
            #expect(throws: FixtureLaunchFailure.closeOnExec(EBADF)) {
                try FixtureLaunch.start(executable: stub.script, stateDirectory: "/state", user: stub.user, errorLog: stub.errorLog,
                                        markCloseOnExec: { descriptor in
                                            defer { calls += 1 }
                                            var info = stat()
                                            if fstat(descriptor, &info) == 0 {
                                                let held = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
                                                if held >= 0 { ends.append((descriptor, info.st_ino, held)) }
                                            }
                                            if calls == failing { errno = EBADF; return -1 }
                                            return fcntl(descriptor, F_SETFD, FD_CLOEXEC)
                                        })
            }
            #expect(ends.count == failing + 1)
            // Each pipe end seen is closed: its number is free, or another
            // suite's descriptor reused it (a different inode). macOS gives a
            // closed pipe's inode to the next one, so each end is held open
            // here until it is compared.
            for end in ends {
                var info = stat()
                #expect(fstat(end.number, &info) != 0 || info.st_ino != end.inode)
            }
        }
        usleep(200_000)
        #expect(!FileManager.default.fileExists(atPath: marker))
    }

    @Test func readinessLinesThatArriveAfterTheDeadlineDoNotCount() throws {
        guard getuid() >= 500 else { return }
        let stub = try StubFixture(body: "echo '\(readyLine(.a, pin: pinA))'; echo '\(readyLine(.b, pin: pinB))'; /bin/cat >/dev/null")
        let child = try FixtureLaunch.start(executable: stub.script, stateDirectory: "/state", user: stub.user, errorLog: stub.errorLog)
        defer { close(child.input); _ = reap(child.pid); close(child.output) }
        // Both lines are already in the pipe, so the one read returns them
        // together; only the clock says they are late.
        var waiting = pollfd(fd: child.output, events: Int16(POLLIN), revents: 0)
        #expect(poll(&waiting, 1, 5_000) == 1)
        usleep(300_000)
        // The first two readings (the deadline and the wait before the read)
        // are on time; every later one is past the deadline, as if the read
        // returned late.
        let base = ContinuousClock.now
        var readings = 0
        #expect(throws: FixtureLaunchFailure.deadline) {
            try FixtureLaunch.readReadiness(from: child.output, within: .seconds(5), now: {
                readings += 1
                return readings <= 2 ? base : base + .seconds(6)
            })
        }
    }

    @Test func refusesARelativeExecutableOrStateDirectory() throws {
        guard getuid() >= 500 else { return }
        let stub = try StubFixture(body: "exit 0")
        #expect(throws: FixtureLaunchFailure.spawn(EINVAL)) {
            try FixtureLaunch.start(executable: "fixture", stateDirectory: "/state", user: stub.user, errorLog: stub.errorLog)
        }
        #expect(throws: FixtureLaunchFailure.spawn(EINVAL)) {
            try FixtureLaunch.start(executable: stub.script, stateDirectory: "state", user: stub.user, errorLog: stub.errorLog)
        }
    }

    @Test func aFixtureRefusalEndOfOutputOrSilenceEndsTheRead() throws {
        guard getuid() >= 500 else { return }
        let cases: [(String, FixtureLaunchFailure)] = [
            (#"echo '{"caseID":"desktop-gateway","reason":"port-unavailable","status":"fail"}'; exit 69"#,
             .readiness(.refused("port-unavailable"))),
            ("echo '\(readyLine(.a, pin: pinA))'; exit 0", .endOfOutput),
            ("/bin/sleep 5", .deadline),
            ("/usr/bin/printf '%2000s' x; /bin/sleep 5", .readiness(.oversizeLine)),
        ]
        for (body, failure) in cases {
            let stub = try StubFixture(body: body)
            let child = try FixtureLaunch.start(executable: stub.script, stateDirectory: "/state", user: stub.user,
                                                errorLog: stub.errorLog)
            let started = ContinuousClock.now
            let thrown = #expect(throws: FixtureLaunchFailure.self) { try FixtureLaunch.readReadiness(from: child.output, within: .milliseconds(800)) }
            let took = ContinuousClock.now - started
            close(child.input)
            // Whether the stub had ended by itself, looked at without reaping it.
            var end = siginfo_t()
            let looked = waitid(P_PID, id_t(child.pid), &end, WEXITED | WNOHANG | WNOWAIT)
            kill(-child.pid, SIGKILL)
            _ = reap(child.pid)
            close(child.output)
            #expect(thrown == failure, "after \(took); waitid \(looked), ended pid \(end.si_pid), code \(end.si_code), status \(end.si_status); stderr: \(stub.errorText)")
        }
    }
}

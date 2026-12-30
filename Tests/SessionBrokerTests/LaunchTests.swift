import Darwin
import Foundation
import SessionBrokerCore
@testable import SessionBrokerRuntime
import Testing

/// The built broker, beside the test bundle in the build products directory.
private let brokerURL: URL? = {
    var starts = Bundle.allBundles.map(\.bundleURL)
    starts.append(URL(fileURLWithPath: CommandLine.arguments[0]))
    if let index = CommandLine.arguments.firstIndex(of: "--test-bundle-path"), index + 1 < CommandLine.arguments.count {
        starts.append(URL(fileURLWithPath: CommandLine.arguments[index + 1]))
    }
    for start in starts where start.path.contains(".xctest") {
        var directory = start
        while directory.pathExtension != "xctest", directory.path != "/" { directory.deleteLastPathComponent() }
        let candidate = directory.deletingLastPathComponent().appendingPathComponent("ZeoVPNSessionBroker")
        if FileManager.default.isExecutableFile(atPath: candidate.path) { return candidate }
    }
    return nil
}()

/// Spawns the broker with stdin and stderr on /dev/null, stdout on a pipe,
/// and `extra` (if any) inherited at descriptor 300. Blocks: call through
/// `offPool`.
private func runBroker(_ arguments: [String], extra: Int32? = nil) -> (status: Int32, lines: [String])? {
    guard let path = brokerURL?.path else { return nil }
    var out: [Int32] = [-1, -1]
    guard pipe(&out) == 0 else { return nil }
    for fd in out { _ = fcntl(fd, F_SETFD, FD_CLOEXEC) }
    var actions: posix_spawn_file_actions_t?
    var attributes: posix_spawnattr_t?
    posix_spawn_file_actions_init(&actions)
    posix_spawnattr_init(&attributes)
    defer {
        posix_spawn_file_actions_destroy(&actions)
        posix_spawnattr_destroy(&attributes)
    }
    posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)
    posix_spawn_file_actions_adddup2(&actions, out[1], 1)
    posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)
    // A dup2 action survives POSIX_SPAWN_CLOEXEC_DEFAULT: the child inherits it.
    if let extra { posix_spawn_file_actions_adddup2(&actions, extra, 300) }
    posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT))
    let argv = ([path] + arguments).map { strdup($0) }
    defer { argv.forEach { free($0) } }
    var argvList: [UnsafeMutablePointer<CChar>?] = argv + [nil]
    var envList: [UnsafeMutablePointer<CChar>?] = [nil]
    var pid: pid_t = 0
    let spawned = posix_spawn(&pid, path, &actions, &attributes, &argvList, &envList)
    close(out[1])
    defer { close(out[0]) }
    guard spawned == 0 else { return nil }
    var bytes: [UInt8] = []
    var buffer = [UInt8](repeating: 0, count: 4096)
    while true {
        let got = read(out[0], &buffer, buffer.count)
        if got < 0 && errno == EINTR { continue }
        guard got > 0 else { break }
        bytes += buffer[..<got]
    }
    var status: Int32 = 0
    while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
    let lines = String(decoding: bytes, as: UTF8.self).split(separator: "\n").map(String.init)
    return ((status >> 8) & 0xff, lines)
}

@Suite(.timeLimit(.minutes(1))) struct LaunchTests {
    @Test func rolesAreExact() {
        let digest = String(repeating: "0123456789abcdef", count: 4)
        #expect(BrokerRole.parse(["b"]) == .stage)
        #expect(BrokerRole.parse(["b", "--self-test"]) == .selfTest)
        #expect(BrokerRole.parse(["b", "--staged", "session.A1b2C3d4E5f6", digest]) == .staged(name: "session.A1b2C3d4E5f6", manifestDigest: digest))
        for bad in [
            ["b", "--root-cases"], ["b", "--self-test", "x"], ["b", "--staged", "session.A1b2C3d4E5f6"],
            ["b", "--staged", "bin.A1b2C3d4E5f6", digest], ["b", "--staged", "session.short", digest],
            ["b", "--staged", "session.A1b2C3d4E5f6", digest.uppercased()], ["b", "--staged", "session.A1b2C3d4E5f6", String(digest.dropLast())],
            ["b", "--staged", "../session.A1b2C3d4E5f6", digest], ["b", "--staged", "session.A1b2C3d4E5f6", digest, "x"],
        ] {
            #expect(BrokerRole.parse(bad) == nil, "\(bad)")
        }
    }

    @Test func invokingUserRulesMatchTheLane() {
        let any: (uid_t, gid_t) -> Bool = { _, _ in true }
        #expect(InvokingUser.validate(uidText: "501", gidText: "20", lookup: any) == InvokingUser(uid: 501, gid: 20))
        for (uid, gid) in [("0", "0"), ("499", "20"), ("34000", "20"), ("34127", "20"), ("501", "0"), ("", "20"), ("501", nil),
                           ("+501", "20"), ("501 ", "20"), ("99999999999", "20")] as [(String?, String?)] {
            #expect(InvokingUser.validate(uidText: uid, gidText: gid, lookup: any) == nil, "\(String(describing: uid)) \(String(describing: gid))")
        }
        #expect(InvokingUser.validate(uidText: "501", gidText: "20", lookup: { _, _ in false }) == nil)
        #expect(InvokingUser.accountExists(uid: getuid(), gid: getgid()))
        // The first stage keeps only the invoking user of what sudo passed on.
        #expect(BrokerEnvironment.reduced([
            "SUDO_UID": "501", "SUDO_GID": "20", "SUDO_USER": "someone", "PATH": "/elsewhere", "LC_ALL": "xx", "HOME": "/Users/someone",
            "SSH_AUTH_SOCK": "/tmp/agent", "DYLD_INSERT_LIBRARIES": "/tmp/x.dylib", "EDITOR": "vi",
        ]) == InvokingUser(uid: 501, gid: 20).laneEnvironment)
        #expect(BrokerEnvironment.reduced([:]) == ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"])
        #expect(InvokingUser(uid: 501, gid: 20).laneEnvironment == [
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "SUDO_UID": "501", "SUDO_GID": "20",
        ])
    }

    @Test func theManifestReaderConsumesNotOneByteMore() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(pipe(&fds) == 0)
        defer { close(fds[0]) }
        let body = Array(#"{"version":1}"#.utf8)
        let stream = Array("manifest \(body.count)\n".utf8) + body + Array("next quiescence-root\n".utf8)
        #expect(stream.withUnsafeBytes { write(fds[1], $0.baseAddress, $0.count) } == stream.count)
        close(fds[1])
        let reader = fds[0]
        let result = await offPool { Result { try ManifestReader.read(fd: reader) } }
        #expect(try result.get() == body)
        var rest = [UInt8](repeating: 0, count: 256)
        let got = read(reader, &rest, rest.count)
        #expect(got > 0 && Array(rest[..<got]) == Array("next quiescence-root\n".utf8))
    }

    @Test func theManifestReaderRefusesBadStreams() async {
        for (stream, expected) in [
            ("", ManifestReadFailure.endOfInput),
            ("manifest 10\n{\"v\"", ManifestReadFailure.endOfInput),
            ("next quiescence-root\n", ManifestReadFailure.framing("invalid")),
            ("manifest 0\n", ManifestReadFailure.framing("invalid")),
        ] {
            var fds: [Int32] = [-1, -1]
            #expect(pipe(&fds) == 0)
            let bytes = Array(stream.utf8)
            if !bytes.isEmpty { _ = bytes.withUnsafeBytes { write(fds[1], $0.baseAddress, $0.count) } }
            close(fds[1])
            let reader = fds[0]
            let result = await offPool { Result { try ManifestReader.read(fd: reader) } }
            #expect(throws: expected, "\(stream)") { try result.get() }
            close(reader)
        }
    }

    @Test func aStalledPartialFrameIsRefusedAtTheDeadline() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(pipe(&fds) == 0)
        defer { close(fds[0]); close(fds[1]) }
        // The writer keeps the pipe open after half a frame.
        let partial = Array("manifest 10\n{\"v\"".utf8)
        #expect(partial.withUnsafeBytes { write(fds[1], $0.baseAddress, $0.count) } == partial.count)
        let reader = fds[0]
        // Timed on the reading thread: the wait to resume the test task on a
        // busy pool is not part of the bound.
        let (result, elapsed) = await offPool { () -> (Result<[UInt8], Error>, Duration) in
            let start = ContinuousClock.now
            let result = Result { try ManifestReader.read(fd: reader, deadline: .milliseconds(300)) }
            return (result, ContinuousClock.now - start)
        }
        #expect(throws: ManifestReadFailure.timedOut) { try result.get() }
        #expect(elapsed >= .milliseconds(300) && elapsed < .seconds(5), "\(elapsed)")
    }

    @Test func earlyWritesAreBoundedAndKeepTheDescriptorFlags() async throws {
        var fds: [Int32] = [-1, -1]
        #expect(pipe(&fds) == 0)
        defer { close(fds[0]); close(fds[1]) }
        // Fill the pipe; nobody reads it.
        let flags = fcntl(fds[1], F_GETFL)
        #expect(fcntl(fds[1], F_SETFL, flags | O_NONBLOCK) == 0)
        let chunk = [UInt8](repeating: 0x61, count: 4096)
        while chunk.withUnsafeBytes({ write(fds[1], $0.baseAddress, $0.count) }) > 0 {}
        #expect(fcntl(fds[1], F_SETFL, flags) == 0)
        let writer = fds[1]
        let (wrote, elapsed) = await offPool { () -> (Bool, Duration) in
            let start = ContinuousClock.now
            let wrote = BrokerEntry.emit(["event": "refused", "reason": "test"], to: writer, deadline: .milliseconds(300))
            return (wrote, ContinuousClock.now - start)
        }
        #expect(!wrote)
        #expect(elapsed < .seconds(5), "\(elapsed)")
        #expect(fcntl(fds[1], F_GETFL) & O_NONBLOCK == 0)
        // With a reader the same call writes the whole line.
        var drain = [UInt8](repeating: 0, count: 1 << 16)
        #expect(fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK) == 0)
        while read(fds[0], &drain, drain.count) > 0 {}
        #expect(await offPool { BrokerEntry.emit(["event": "refused"], to: writer) })
    }

    @Test func anEarlyStopWritesTheDurableNoteWithStdoutClosed() async throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        // An invalid descriptor stands for the runner's pipe gone. Never a
        // closed number: a concurrent test may own it again by then.
        let closedFD: Int32 = -1
        let bundle = staging.path
        let held = UncheckedParent(parent: parent)
        let code = await offPool {
            BrokerEntry.earlyStop(parent: held.parent, reason: "re-exec failed (errno 8)", safety: "unstage failed: test",
                                  bundle: bundle, outputFD: closedFD)
        }
        #expect(code == BrokerExit.safetyStop)
        let notes = try String(contentsOfFile: parent.path(RecoveryNotes.name), encoding: .utf8)
        #expect(notes.contains("reason: re-exec failed (errno 8)"))
        #expect(notes.contains("safety stop: unstage failed: test"))
        #expect(notes.contains("bundle: \(staging.path)"))
        #expect(notes.contains("  /bin/rm -rf '\(staging.path)'"))
        #expect(notes.contains("No lane ran from this bundle"))
    }

    struct UncheckedParent: @unchecked Sendable { let parent: StagingParent }

    @Test func aFramerPastTheManifestReadsCommandsAtOnce() {
        var after = BrokerInputFramer(manifestReceived: true)
        #expect(after.feed(Array("next quiescence-root\nabort\n".utf8)) == [.command(.next("quiescence-root")), .command(.abort)])
        var before = BrokerInputFramer(manifestReceived: false)
        #expect(before.feed(Array("next quiescence-root\n".utf8)) == [.command(.invalid)])
    }

    @Test func theTerminalSignalsTheBrokerIgnores() {
        #expect(BrokerSignals.ignored == [SIGINT, SIGQUIT, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU])
    }

    @Test func theSelfTestPassesWithAnInheritedDescriptorClosed() async throws {
        try #require(brokerURL != nil, "ZeoVPNSessionBroker was not built with the tests")
        var extra: [Int32] = [-1, -1]
        #expect(pipe(&extra) == 0)
        defer { close(extra[0]); close(extra[1]) }
        let inherited = extra[0]
        let result = try #require(await offPool { runBroker(["--self-test"], extra: inherited) })
        #expect(result.status == 0, "\(result.lines)")
        #expect(result.lines.count == 8)
        // The terminal cannot kill or stop the broker (main.swift ignores its
        // signals), and lanes it starts still get the default dispositions.
        #expect(result.lines.contains { $0.contains(#""check":"terminal-signals""#) })
        #expect(result.lines.contains { $0.contains(#""check":"lanes-get-default-signals""#) })
        #expect(result.lines.allSatisfy { $0.contains(#""status":"pass""#) }, "\(result.lines)")
    }

    @Test func rootRolesRefuseTheDesktopUserAndBadArgumentsAreUsage() async throws {
        try #require(brokerURL != nil, "ZeoVPNSessionBroker was not built with the tests")
        let stage = try #require(await offPool { runBroker([]) })
        #expect(stage.status == BrokerExit.refused)
        #expect(stage.lines == [#"{"event":"refused","exit":77,"reason":"root required"}"#])
        let digest = String(repeating: "a", count: 64)
        let staged = try #require(await offPool { runBroker(["--staged", "session.ABCDEFGHIJKL", digest]) })
        #expect(staged.status == BrokerExit.refused)
        let usage = try #require(await offPool { runBroker(["--live", "x"]) })
        #expect(usage.status == BrokerExit.usage)
    }
}

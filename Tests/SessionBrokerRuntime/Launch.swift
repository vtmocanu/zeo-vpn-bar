import Darwin
import Foundation
import SessionBrokerCore

/// What the broker was started to do, from its exact argument list.
public enum BrokerRole: Equatable, Sendable {
    /// `sudo <broker>`: read the manifest, stage, re-execute the staged copy.
    case stage
    /// The staged copy: `--staged <session.XXXXXXXXXXXX> <manifest SHA-256>`.
    case staged(name: String, manifestDigest: String)
    /// `--self-test`, as the desktop user: the broker's own guards.
    case selfTest

    /// Nil for anything else: no other role, option or argument exists.
    public static func parse(_ arguments: [String]) -> BrokerRole? {
        let rest = Array(arguments.dropFirst())
        switch rest.count {
        case 0:
            return .stage
        case 1 where rest[0] == "--self-test":
            return .selfTest
        case 3 where rest[0] == "--staged":
            let name = rest[1]
            let digest = rest[2]
            guard OwnedDirectory.isValidName(name), name.hasPrefix(SessionStaging.prefix + "."),
                  digest.utf8.count == 64,
                  digest.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
            return .staged(name: name, manifestDigest: digest)
        default:
            return nil
        }
    }
}

/// The broker's exit statuses. The session outcomes are 0, 1 and 9
/// (`SessionOutcome.exitCode`); the rest end before anything was staged, or
/// leave what was staged as a recovery bundle (9).
public enum BrokerExit {
    public static let completed: Int32 = 0
    /// Ended early with restoration verified, or refused before anything
    /// changed (a bad manifest, a failed staging that was rolled back).
    public static let ended: Int32 = 1
    public static let safetyStop: Int32 = 9
    public static let usage: Int32 = 64
    public static let selfTestFailed: Int32 = 70
    /// Not root (or root for the self-test), an invalid invoking user, or a
    /// staged role not running from its staging directory.
    public static let refused: Int32 = 77
}

/// The desktop user who ran `sudo`, from sudo's `SUDO_UID` and `SUDO_GID`,
/// checked by the same rules the lane applies before it is passed on.
public struct InvokingUser: Equatable, Sendable {
    public let uid: uid_t
    public let gid: gid_t

    public static func validate(uidText: String?, gidText: String?,
                                lookup: (uid_t, gid_t) -> Bool = InvokingUser.accountExists) -> InvokingUser? {
        guard let uidText, let gidText, !uidText.isEmpty, !gidText.isEmpty, uidText.utf8.count <= 10, gidText.utf8.count <= 10,
              uidText.utf8.allSatisfy({ (48...57).contains($0) }), gidText.utf8.allSatisfy({ (48...57).contains($0) }),
              let uid = UInt32(uidText), let gid = UInt32(gidText),
              uid >= 500, !(34_000...34_127).contains(uid), gid != 0, lookup(uid, gid) else { return nil }
        return InvokingUser(uid: uid, gid: gid)
    }

    /// An account with this uid whose primary group is `gid`, and that group.
    public static func accountExists(uid: uid_t, gid: gid_t) -> Bool {
        var account = passwd()
        var accountResult: UnsafeMutablePointer<passwd>?
        var accountBuffer = [CChar](repeating: 0, count: 65_536)
        let found = accountBuffer.withUnsafeMutableBufferPointer { storage in
            getpwuid_r(uid, &account, storage.baseAddress!, storage.count, &accountResult) == 0
                && accountResult != nil && account.pw_uid == uid && account.pw_gid == gid
        }
        guard found else { return false }
        var group = Darwin.group()
        var groupResult: UnsafeMutablePointer<Darwin.group>?
        var groupBuffer = [CChar](repeating: 0, count: 65_536)
        return groupBuffer.withUnsafeMutableBufferPointer { storage in
            getgrgid_r(gid, &group, storage.baseAddress!, storage.count, &groupResult) == 0
                && groupResult != nil && group.gr_gid == gid
        }
    }

    /// The only environment a lane (and the staged broker) receives.
    public var laneEnvironment: [String: String] {
        ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "SUDO_UID": String(uid), "SUDO_GID": String(gid)]
    }
}

public enum ManifestReadFailure: Error, Equatable, Sendable {
    case endOfInput
    case read(Int32)
    case framing(String)
    /// The whole manifest did not arrive within the startup deadline.
    case timedOut
}

/// Reads the framed manifest from the command pipe one byte at a time, so not
/// a byte past it is consumed: the staged copy, after the re-exec, reads the
/// commands that follow from the same pipe.
///
/// One monotonic deadline covers the whole read: before each byte it polls
/// with the time left, so a writer that leaves a partial frame on an open
/// pipe cannot hold the root broker.
public enum ManifestReader {
    public static let deadline: Duration = .seconds(30)

    public static func read(fd: Int32, deadline: Duration = ManifestReader.deadline) throws -> [UInt8] {
        var framer = BrokerInputFramer()
        let limit = BrokerInputFramer.maximumHeaderBytes + SessionManifest.maximumBytes + 1
        let clock = ContinuousClock()
        let end = clock.now + deadline
        var byte: UInt8 = 0
        var consumed = 0
        while consumed < limit {
            guard try BoundedIO.wait(fd: fd, events: Int16(POLLIN), until: end, clock: clock) else {
                throw ManifestReadFailure.timedOut
            }
            let got = Darwin.read(fd, &byte, 1)
            if got < 0 && errno == EINTR { continue }
            guard let count = IOCount.checked(got, offered: 1) else { throw ManifestReadFailure.read(errno) }
            guard count == 1 else { throw ManifestReadFailure.endOfInput }
            consumed += 1
            for input in framer.feed(CollectionOfOne(byte)) {
                switch input {
                case .manifest(let bytes): return bytes
                case .command(let command): throw ManifestReadFailure.framing("\(command)")
                }
            }
        }
        throw ManifestReadFailure.framing("oversize")
    }
}

/// Waiting on a descriptor against a monotonic deadline.
enum BoundedIO {
    /// Polls until `fd` is ready for `events` (or has hung up or failed, so
    /// the following read or write reports it). False when `end` passes
    /// first; throws when poll itself fails.
    static func wait(fd: Int32, events: Int16, until end: ContinuousClock.Instant, clock: ContinuousClock) throws -> Bool {
        while true {
            let left = end - clock.now
            guard left > .zero else { return false }
            let milliseconds = Int32(clamping: max(1, left.components.seconds * 1_000 + left.components.attoseconds / 1_000_000_000_000_000))
            var entry = pollfd(fd: fd, events: events, revents: 0)
            let ready = poll(&entry, 1, milliseconds)
            if ready < 0 {
                if errno == EINTR { continue }
                throw ManifestReadFailure.read(errno)
            }
            if ready > 0 { return true }
        }
    }
}

/// Signals from the terminal. The broker shares the runner's terminal and
/// process group (sudo allocates no pseudo-terminal), so Ctrl-C, a hangup or a
/// job-control stop would otherwise kill or freeze root mid-lane without
/// unstaging. It ignores them and ends only on the runner's abort, end of
/// input or its own deadlines. Lanes start with every signal back at its
/// default and in their own process group (`LaneRun.start`), so this is not
/// inherited by them.
public enum BrokerSignals {
    public static let ignored: [Int32] = [SIGINT, SIGQUIT, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU]

    /// Called first thing in both stages; the staged re-exec keeps the
    /// ignored dispositions across execve and sets them again.
    public static func ignoreTerminal() {
        for signal in ignored { Darwin.signal(signal, SIG_IGN) }
    }

    /// True when every signal in `ignored` is ignored in this process.
    public static func terminalIgnored() -> Bool {
        ignored.allSatisfy { signal in
            var current = sigaction()
            guard sigaction(signal, nil, &current) == 0 else { return false }
            return unsafeBitCast(current.__sigaction_u.__sa_handler, to: Int.self) == unsafeBitCast(SIG_IGN, to: Int.self)
        }
    }
}

/// The broker's own descriptors.
public enum Descriptors {
    /// Closes every descriptor above standard error. Called first thing in
    /// both stages, before anything else opens one.
    public static func closeInherited() {
        let limit = min(Int(getdtablesize()), 1 << 16)
        guard limit > 3 else { return }
        for fd in 3..<limit { close(Int32(fd)) }
    }

    /// The open descriptors and their kinds, or nil if they cannot be listed.
    public static func list() -> [(fd: Int32, type: UInt32)]? {
        let size = MemoryLayout<proc_fdinfo>.stride
        var capacity = 64
        while capacity <= 1 << 16 {
            var entries = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
            let bytes = entries.withUnsafeMutableBytes {
                proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count))
            }
            guard let filled = IOCount.checked(Int(bytes), offered: capacity * size), filled % size == 0, filled > 0 else {
                return nil
            }
            let count = filled / size
            if count < capacity { return entries.prefix(count).map { ($0.proc_fd, $0.proc_fdtype) } }
            capacity *= 4
        }
        return nil
    }
}

/// What the broker keeps of the environment it was started with. sudo's
/// configuration may pass more of the caller's than the broker needs.
public enum BrokerEnvironment {
    /// The invoking user, validated by each stage before use.
    static let kept: Set<String> = ["SUDO_UID", "SUDO_GID"]

    static func reduced(_ inherited: [String: String]) -> [String: String] {
        inherited.filter { kept.contains($0.key) }
            .merging(["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]) { _, fixed in fixed }
    }

    /// Reduces this process's own environment and returns what is left.
    public static func reduce() -> [String: String] {
        let inherited = ProcessInfo.processInfo.environment
        let result = reduced(inherited)
        for name in inherited.keys { unsetenv(name) }
        for (name, value) in result { setenv(name, value, 1) }
        return result
    }
}

/// The broker's entry points. `main.swift` closes inherited descriptors,
/// ignores SIGPIPE and sets the umask, then calls `run`.
public enum BrokerEntry {
    public static func run(arguments: [String], environment: [String: String]) -> Int32 {
        guard let role = BrokerRole.parse(arguments) else { return refuse("invalid arguments", BrokerExit.usage) }
        switch role {
        case .stage: return stage(environment: environment)
        case .staged(let name, let digest): return staged(name: name, manifestDigest: digest, environment: environment)
        case .selfTest: return selfTest()
        }
    }

    // MARK: First stage

    static func stage(environment: [String: String]) -> Int32 {
        guard geteuid() == 0 else { return refuse("root required", BrokerExit.refused) }
        guard let user = InvokingUser.validate(uidText: environment["SUDO_UID"], gidText: environment["SUDO_GID"]) else {
            return refuse("invoking user", BrokerExit.refused)
        }
        let bytes: [UInt8]
        do { bytes = try ManifestReader.read(fd: 0) } catch { return refuse("manifest: \(error)", BrokerExit.ended) }
        let parent: StagingParent
        do { parent = try StagingParent(policy: .production) } catch { return refuse("staging: \(error)", BrokerExit.ended) }
        let staging: SessionStaging
        do {
            staging = try SessionStaging.create(parent: parent, manifestBytes: bytes)
        } catch StagingFailure.rollbackFailed(let retained, let cause) {
            return earlyStop(parent: parent, reason: "staging failed", safety: "staging not removed: \(cause)",
                             bundle: retained)
        } catch {
            return refuse("staging: \(error)", BrokerExit.ended)
        }
        let code = execute(staging.brokerPath, ["--staged", staging.name, staging.manifestDigest], user.laneEnvironment)
        // Only reached when the re-exec failed: nothing ran from staging.
        do {
            try staging.remove()
            return refuse("re-exec of the staged broker failed (errno \(code))", BrokerExit.ended)
        } catch {
            return earlyStop(parent: parent, reason: "re-exec failed (errno \(code))", safety: "unstage failed: \(error)",
                             bundle: staging.path)
        }
    }

    /// A safety stop before the session exists: the bundle is kept, a note is
    /// appended to the durable recovery notes, and the event goes to the pipe
    /// if anyone still reads it. Nothing ran from staging, so the host needs
    /// no restoring. `parent` is nil when it could not be verified; then no
    /// note can be written either, and the event says so.
    static func earlyStop(parent: StagingParent?, reason: String, safety: String, bundle: String,
                          outputFD: Int32 = 1) -> Int32 {
        var fields: [String: Any] = ["event": "session-ended", "outcome": "safety-stop", "reason": reason,
                                     "safety": safety, "bundle": bundle]
        if let parent {
            fields["notes"] = parent.path(RecoveryNotes.name)
            if let failure = RecoveryNotes.append(in: parent, reason: reason, safety: safety, bundle: bundle,
                                                  retained: [], lanesRan: false) {
                fields["notesError"] = failure
            }
        } else {
            fields["notesError"] = "the staging parent could not be verified"
        }
        emit(fields, to: outputFD)
        return BrokerExit.safetyStop
    }

    /// execve with an exact argument list and environment. Returns only on
    /// failure, with the errno.
    static func execute(_ path: String, _ arguments: [String], _ environment: [String: String]) -> Int32 {
        let argv = ([path] + arguments).map { strdup($0) }
        let envp = environment.sorted { $0.key < $1.key }.map { strdup($0.key + "=" + $0.value) }
        defer { (argv + envp).forEach { free($0) } }
        guard !argv.contains(nil), !envp.contains(nil) else { return ENOMEM }
        var argvList: [UnsafeMutablePointer<CChar>?] = argv + [nil]
        var envList: [UnsafeMutablePointer<CChar>?] = envp + [nil]
        _ = execve(path, &argvList, &envList)
        return errno
    }

    // MARK: Staged copy

    static func staged(name: String, manifestDigest: String, environment: [String: String]) -> Int32 {
        guard geteuid() == 0 else { return refuse("root required", BrokerExit.refused) }
        guard let user = InvokingUser.validate(uidText: environment["SUDO_UID"], gidText: environment["SUDO_GID"]) else {
            return refuse("invoking user", BrokerExit.refused)
        }
        let policy = StagingPolicy.production
        let expected = policy.parent + "/" + name + "/" + SessionFile.broker.rawValue
        guard ownExecutablePath() == expected else { return refuse("not running from its staging directory", BrokerExit.refused) }
        let parent: StagingParent
        do { parent = try StagingParent(policy: policy) } catch {
            return earlyStop(parent: nil, reason: "staging verification failed", safety: "\(error)",
                             bundle: policy.parent + "/" + name)
        }
        let staging: SessionStaging
        do {
            staging = try SessionStaging.open(parent: parent, name: name, manifestDigest: manifestDigest)
        } catch {
            // It cannot be verified, so it is not removed either.
            return earlyStop(parent: parent, reason: "staging verification failed", safety: "\(error)",
                             bundle: parent.path(name))
        }
        let output = BrokerOutput(fd: 1)
        let configuration = SessionConfiguration(
            staging: staging, snapshotter: SystemSnapshotter(helperLabel: SessionHelper.label),
            quiescence: SystemQuiescence(policy: QuiescencePolicy(staging.manifest.quiescence)),
            processes: SystemProcessScanner(), laneEnvironment: user.laneEnvironment,
            // Reached only by a manifest naming the case (`--dns-fixture`).
            fixtureDNS: FixtureDNSRuntime(user: user)
        )
        let outcome = BrokerSession(configuration: configuration, output: output)
            .run(commandFD: 0, framer: BrokerInputFramer(manifestReceived: true))
        output.finish(timeout: .seconds(10))
        return outcome.exitCode
    }

    static func ownExecutablePath() -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = buffer.withUnsafeMutableBytes { proc_pidpath(getpid(), $0.baseAddress, UInt32($0.count)) }
        guard let count = IOCount.checked(Int(length), offered: buffer.count), count > 0 else { return nil }
        return String(decoding: buffer[..<count], as: UTF8.self)
    }

    // MARK: Self-test

    /// The broker's guards, checked in its own process as the desktop user.
    static func selfTest() -> Int32 {
        guard geteuid() != 0 else { return refuse("the self-test runs as the desktop user", BrokerExit.refused) }
        var passed = true
        func check(_ name: String, _ ok: Bool) {
            emit(["check": name, "status": ok ? "pass" : "fail"])
            if !ok { passed = false }
        }
        // Nothing but the pipe pair and standard error, and no socket: the
        // broker opens no listener and keeps no inherited descriptor.
        let descriptors = Descriptors.list()
        check("descriptors", descriptors.map { $0.map(\.fd).sorted() } == [0, 1, 2])
        check("no-socket", descriptors.map { $0.allSatisfy { $0.type != UInt32(PROX_FDTYPE_SOCKET) } } == true)
        check("allowlist", LaneAllowlist.invocations.map(\.id) == ["root-cases"]
            && LaneAllowlist.invocations.map(\.arguments) == [["--root-cases"]])
        var framer = BrokerInputFramer(manifestReceived: true)
        check("commands-carry-no-arguments", framer.feed(Array("next /tmp/lane --live\n".utf8)) == [.command(.invalid)])
        let digest = String(repeating: "a", count: 64)
        check("roles", BrokerRole.parse(["broker", "--root-cases"]) == nil
            && BrokerRole.parse(["broker", "--staged", "bin.ABCDEFGHIJKL", digest]) == nil
            && BrokerRole.parse(["broker", "--staged", "session.ABCDEFGHIJKL", digest]) == .staged(name: "session.ABCDEFGHIJKL", manifestDigest: digest))
        check("terminal-signals", BrokerSignals.terminalIgnored())
        check("lanes-get-default-signals", BrokerSignals.terminalIgnored() && laneSignalsAreDefault())
        check("invoking-user", InvokingUser.validate(uidText: "0", gidText: "0", lookup: { _, _ in true }) == nil
            && InvokingUser.validate(uidText: "501", gidText: "20", lookup: { _, _ in true }) != nil)
        return passed ? BrokerExit.completed : BrokerExit.selfTestFailed
    }

    /// A child started the way lanes are, from this process with the
    /// terminal signals ignored, is killed by its own SIGINT: the ignored
    /// dispositions are not inherited.
    static func laneSignalsAreDefault() -> Bool {
        guard let run = try? LaneRun.start(
            executable: "/bin/sh", arguments: ["-c", "kill -INT $$; exit 3"], environment: [:],
            workingDirectory: "/", limits: .production, onEvent: { _ in }) else { return false }
        return run.waitForResult(timeout: .seconds(10))?.termination == .signaled(SIGINT)
    }

    // MARK: Output before the session

    @discardableResult
    static func refuse(_ reason: String, _ code: Int32) -> Int32 {
        emit(["event": "refused", "reason": reason, "exit": Int(code)])
        return code
    }

    /// How long one message before the session may wait on a reader.
    static let earlyWriteDeadline: Duration = .seconds(5)

    /// One JSON line to standard output, for messages before the session's
    /// queue exists. Bounded: the descriptor is non-blocking for the write
    /// (its flags are restored after), and a reader that stops reading costs
    /// at most `deadline`. True when the whole line was written.
    @discardableResult
    static func emit(_ fields: [String: Any], to fd: Int32 = 1, deadline: Duration = earlyWriteDeadline) -> Bool {
        guard let line = BrokerOutput.encode(fields) else { return false }
        let flags = fcntl(fd, F_GETFL)
        guard flags >= 0 else { return false }
        if flags & O_NONBLOCK == 0 { guard fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { return false } }
        defer { if flags & O_NONBLOCK == 0 { _ = fcntl(fd, F_SETFL, flags) } }
        let clock = ContinuousClock()
        let end = clock.now + deadline
        var offset = 0
        while offset < line.count {
            let wrote = line[offset...].withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) }
            if wrote < 0 && errno == EINTR { continue }
            if wrote < 0 && errno == EAGAIN {
                guard (try? BoundedIO.wait(fd: fd, events: Int16(POLLOUT), until: end, clock: clock)) == true else { return false }
                continue
            }
            guard let wrote = IOCount.checked(wrote, offered: line.count - offset), wrote > 0 else { return false }
            offset += wrote
        }
        return true
    }
}

import Darwin
import FixtureDNSRecord
import Foundation
import SessionBrokerCore

/// Starts the fixture and reads its readiness. Production uses
/// `FixtureLaunch`; tests substitute a scripted child.
public protocol FixtureLaunching: Sendable {
    func start(executable: String, stateDirectory: String, user: InvokingUser, errorLog: Int32) throws -> FixtureChild
    func readReadiness(from output: Int32, within limit: Duration) throws
        -> (ready: [String: FixtureSlotReady], rest: [UInt8])
}

public struct SystemFixtureLauncher: FixtureLaunching {
    public init() {}

    public func start(executable: String, stateDirectory: String, user: InvokingUser, errorLog: Int32) throws -> FixtureChild {
        try FixtureLaunch.start(executable: executable, stateDirectory: stateDirectory, user: user, errorLog: errorLog)
    }

    public func readReadiness(from output: Int32, within limit: Duration) throws
        -> (ready: [String: FixtureSlotReady], rest: [UInt8]) {
        try FixtureLaunch.readReadiness(from: output, within: limit)
    }
}

/// What the fixture DNS record leaves on the host while the helper publishes
/// it: resolver blocks naming a fixture domain or server, and the server and
/// partner routes with their `/31` guards.
public protocol FixtureDNSResidueChecking: Sendable {
    /// The leftovers, empty when none. Returns or throws by `deadline` as far
    /// as its tools allow; the caller rejects anything that comes back later.
    func residue(until deadline: ContinuousClock.Instant) throws -> [String]
}

public enum FixtureDNSResidue {
    /// Every address and domain the record names, as text a resolver block
    /// or a resolver file entry would contain.
    static let resolverNeedles: [String] = FixtureDNSSlot.all.flatMap { [$0.domain, $0.server] }
    /// Route destinations, after a trailing `/32` is dropped.
    static let routeDestinations: Set<String> = Set(FixtureDNSSlot.all.flatMap {
        [$0.unusedPartner + "/31", $0.unusedPartner, $0.server]
    })

    /// `scutil --dns` for a withdrawal check, which must not take a cut
    /// answer for a clean one: a final newline; the ordinary and the scoped
    /// section, in that order, each with resolver blocks numbered from 1
    /// without gaps; and every block complete through its `flags` and
    /// `reach` lines, which scutil prints after a block's domain, search and
    /// nameserver lines. The baseline parser checks none of this.
    public static func strictResolvers(_ text: String) throws -> [String] {
        guard text.hasSuffix("\n") else { throw SnapshotFailure.resolvers("truncated (no final newline)") }
        var sections: [String] = []
        var blocks = 0
        var keys: Set<String>?
        func closeBlock() throws {
            if let found = keys, !found.isSuperset(of: ["flags", "reach"]) {
                throw SnapshotFailure.resolvers("resolver block \(blocks) incomplete")
            }
            keys = nil
        }
        func closeSection() throws {
            try closeBlock()
            if !sections.isEmpty && blocks == 0 { throw SnapshotFailure.resolvers("section without resolvers") }
            blocks = 0
        }
        for raw in text.split(separator: "\n", omittingEmptySubsequences: true) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("DNS configuration") {
                try closeSection()
                sections.append(line)
            } else if line.hasPrefix("resolver #") {
                try closeBlock()
                guard !sections.isEmpty, Int(line.dropFirst("resolver #".count)) == blocks + 1 else {
                    throw SnapshotFailure.resolvers("resolver numbering")
                }
                blocks += 1
                keys = []
            } else if let colon = line.firstIndex(of: ":") {
                let key = line[..<colon].trimmingCharacters(in: .whitespaces)
                keys?.insert(key.firstIndex(of: "[").map { String(key[..<$0]) } ?? key)
            }
        }
        try closeSection()
        guard sections == ["DNS configuration", "DNS configuration (for scoped queries)"] else {
            throw SnapshotFailure.resolvers("sections \(sections)")
        }
        return try SnapshotParsers.resolvers(text)
    }

    /// Every resolver file in `directory` as `resolver-file <name>: <text>`,
    /// so a fixture domain or server is found whatever the file is called.
    /// Bounded: at most 1,000 regular files of at most 64 KiB each.
    public static func resolverFileContents(directory: String) throws -> [String] {
        let fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return [] }
            throw SnapshotFailure.resolvers("directory errno \(errno)")
        }
        defer { close(fd) }
        let names: [String]
        do { names = try DirectoryTree.names(fd, label: directory) } catch { throw SnapshotFailure.resolvers("listing") }
        guard names.count <= 1_000 else { throw SnapshotFailure.resolvers("too many files") }
        let limit = 64 * 1024
        var out: [String] = []
        for name in names {
            let file = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard file >= 0 else { throw SnapshotFailure.resolvers("\(name) errno \(errno)") }
            defer { close(file) }
            var info = stat()
            guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= limit else {
                throw SnapshotFailure.resolvers("\(name) not a small regular file")
            }
            var bytes: [UInt8] = []
            var chunk = [UInt8](repeating: 0, count: limit + 1)
            while bytes.count <= limit {
                let want = limit + 1 - bytes.count
                let got = chunk.withUnsafeMutableBytes { Darwin.read(file, $0.baseAddress, want) }
                if got < 0 && errno == EINTR { continue }
                guard let count = IOCount.checked(got, offered: want) else { throw SnapshotFailure.resolvers("\(name) read errno \(errno)") }
                if count == 0 { break }
                bytes += chunk[..<count]
            }
            guard bytes.count <= limit else { throw SnapshotFailure.resolvers("\(name) grew past 64 KiB") }
            out.append("resolver-file \(name): " + String(decoding: bytes, as: UTF8.self))
        }
        return out
    }

    public static func leftovers(routes: [RouteRow], resolvers: [String]) -> [String] {
        var out: [String] = []
        for row in routes where row.family == "inet" {
            let destination = row.destination.hasSuffix("/32") ? String(row.destination.dropLast(3)) : row.destination
            if routeDestinations.contains(destination) { out.append("route: \(row)") }
        }
        for block in resolvers where resolverNeedles.contains(where: { block.contains($0) }) {
            out.append("resolver: \(block)")
        }
        return out
    }
}

/// Reads the route table (every row, kernel rows included), `scutil --dns`
/// (ordinary and scoped sections) and the resolver directory.
public struct SystemFixtureDNSResidue: FixtureDNSResidueChecking {
    public var netstat = "/usr/sbin/netstat"
    public var scutil = "/usr/sbin/scutil"
    public var resolverDirectory = "/etc/resolver"
    /// A tool is not started with less than this left before the deadline.
    static let minimumToolTime = Duration.seconds(1)

    public init() {}

    public func residue(until deadline: ContinuousClock.Instant) throws -> [String] {
        let routes = try SnapshotParsers.routes(try text(netstat, ["-rn"], until: deadline), keepingKernelRows: true)
        let resolvers = try FixtureDNSResidue.strictResolvers(try text(scutil, ["--dns"], until: deadline))
        let files = try FixtureDNSResidue.resolverFileContents(directory: resolverDirectory)
        return FixtureDNSResidue.leftovers(routes: routes, resolvers: resolvers + files)
    }

    /// The tool's timeout leaves room for its kill-and-reap allowance.
    private func text(_ path: String, _ arguments: [String], until deadline: ContinuousClock.Instant) throws -> String {
        let left = ContinuousClock.now.duration(to: deadline) - ToolCommand.settle
        guard left >= Self.minimumToolTime else { throw FixtureDNSResidueFailure.outOfTime }
        let output: ToolOutput
        do { output = try ToolCommand.run(path, arguments, timeout: left) } catch let failure as ToolFailure {
            throw SnapshotFailure.tool(failure)
        }
        guard output.status == .exited(0) else { throw SnapshotFailure.tool(.spawn(path, -1)) }
        guard let text = String(bytes: output.stdout, encoding: .utf8) else { throw SnapshotFailure.tool(.read(path, EILSEQ)) }
        return text
    }
}

public enum FixtureDNSResidueFailure: Error, Equatable, Sendable {
    case outOfTime
}

/// Everything the scoped-DNS fixture case needs beyond the session's own
/// configuration (PRD #4 M3 D2c-3).
public struct FixtureDNSRuntime: Sendable {
    /// The helper's state directory, which holds the fixture directory.
    public var helperRoot: String
    public var rootOwner: uid_t
    public var user: InvokingUser
    public var launcher: any FixtureLaunching
    public var probe: any FixtureOwnerProbing
    public var residue: any FixtureDNSResidueChecking
    /// Seconds since the epoch: the record's clock.
    public var wallClock: @Sendable () -> Int64
    public var readinessLimit: Duration
    public var withdrawWindow: Duration
    public var withdrawInterval: Duration
    public var stopGrace: Duration
    /// Tests: inside activation, after the record was written, with the
    /// fixture lock held.
    var afterActivationWrite: (@Sendable () -> Void)?
    /// Tests: inside activation, after the sweep, with the fixture lock held.
    var afterSweep: (@Sendable () -> Void)?
    /// Tests: in the monitor, before it handles each event.
    var beforeMonitorEvent: (@Sendable () -> Void)?
    /// Tests: after the controller is retired.
    var afterRetire: (@Sendable () -> Void)?
    /// Tests: inside activation, right before the rename, with the fixture
    /// lock held.
    var beforeRename: (@Sendable () -> Void)?
    /// Tests: replaces the process group listing; nil is a failed lookup.
    var groupMembers: (@Sendable (pid_t) -> [pid_t]?)?
    /// Tests: replaces the final `waitpid`; nil is a failed reap.
    var reap: (@Sendable (pid_t) -> Int32?)?
    /// Tests: edits the monitor's registrations before they are made.
    var beforeMonitorRegistration: (@Sendable (inout [kevent]) -> Void)?

    /// The most the end of a session waits for the fixture's cleanup: the
    /// withdrawal window plus the stop's bounded waits.
    var cleanupLimit: Duration { withdrawWindow + stopGrace * 6 + .seconds(5) }

    public static let productionHelperRoot = "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper"

    public init(helperRoot: String = productionHelperRoot, rootOwner: uid_t = 0, user: InvokingUser,
                launcher: any FixtureLaunching = SystemFixtureLauncher(),
                probe: any FixtureOwnerProbing = ProcessFixtureOwnerProbe.production,
                residue: any FixtureDNSResidueChecking = SystemFixtureDNSResidue(),
                wallClock: @escaping @Sendable () -> Int64 = { Int64(time(nil)) },
                readinessLimit: Duration = .seconds(30), withdrawWindow: Duration = .seconds(30),
                withdrawInterval: Duration = .seconds(1), stopGrace: Duration = .seconds(5)) {
        self.helperRoot = helperRoot
        self.rootOwner = rootOwner
        self.user = user
        self.launcher = launcher
        self.probe = probe
        self.residue = residue
        self.wallClock = wallClock
        self.readinessLimit = readinessLimit
        self.withdrawWindow = withdrawWindow
        self.withdrawInterval = withdrawInterval
        self.stopGrace = stopGrace
    }
}

public enum FixtureSetupFailure: Error, Equatable, Sendable {
    case directory(String)
    case file(String)
    case content(FixtureSetupState.Failure)
}

/// Reads the user's setup state with the runner's checks, as root: the
/// directory and the file must be the user's own and private.
enum FixtureSetupReader {
    static func verify(directory: String, user: InvokingUser, bound: ManifestFixtureDNS) throws(FixtureSetupFailure) {
        let dir = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dir >= 0 else { throw .directory("open errno \(errno)") }
        defer { close(dir) }
        var info = stat()
        guard fstat(dir, &info) == 0, info.st_mode & S_IFMT == S_IFDIR, info.st_uid == user.uid,
              info.st_mode & 0o7777 == 0o700 else { throw .directory("not the user's, mode 0700") }
        let fd = openat(dir, FixtureSetupState.fileName, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw .file("open errno \(errno)") }
        defer { close(fd) }
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == user.uid,
              info.st_mode & 0o7777 == 0o600, info.st_nlink == 1, info.st_size <= FixtureSetupState.maximumBytes else {
            throw .file("not a private regular file of at most 4 KiB")
        }
        let limit = FixtureSetupState.maximumBytes
        var bytes: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: limit + 1)
        while bytes.count <= limit {
            let got = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, limit + 1 - bytes.count) }
            if got < 0 && errno == EINTR { continue }
            guard let count = IOCount.checked(got, offered: limit + 1 - bytes.count) else { throw .file("read errno \(errno)") }
            if count == 0 { break }
            bytes += chunk[..<count]
        }
        do { try FixtureSetupState.verify(bytes, against: bound) } catch { throw .content(error) }
    }
}

/// Why the fixture was lost, as the monitor posts it to the session.
public struct FixtureLoss: Sendable {
    public let detail: String
    /// Nil when the record was withdrawn or none was held.
    public let revokeFailure: String?
    /// The exit status, when the fixture had exited by then.
    public let waitStatus: Int32?
    public let events: Int
}

public struct FixtureStopResult: Sendable {
    /// Why the fixture's end is not confirmed (reaped, with no other member
    /// of its process group left); nil when it is.
    public let unconfirmed: String?
    public let waitStatus: Int32?
    public let events: Int
    /// Everything that kept the stop from being clean: signals, other
    /// processes in the group, a nonzero exit, no end-of-input stopped line,
    /// and any other output during the stop.
    public let anomalies: [String]

    public var confirmed: Bool { unconfirmed == nil }
}

/// One fixture child, from its spawn to its reap, and the record it backs.
///
/// Only `stop` reaps the child, after the other members of its process group
/// are gone. Until then the child, exited or not, keeps its PID and its
/// process group, so a group signal never reaches a reused number; everyone
/// else sees the exit without reaping (`waitid` with `WNOWAIT`). `lock`
/// serializes the reap, the signals and the store. The monitor notes a loss
/// under `statsLock` before it waits for `lock`, so an activation holding
/// `lock` sees the loss after its write.
final class FixtureController: @unchecked Sendable {
    let child: FixtureChild
    private let runtime: FixtureDNSRuntime
    private let lock = NSLock()
    // Guarded by `lock`.
    private var reapOutcome: ReapOutcome?
    private var inputClosed = false
    private var outputClosed = false
    private var store: FixtureDNSStore?
    private var everWritten = false
    private var absenceVerified = false

    /// One stop at a time; a later caller gets the same result.
    private let stopLock = NSLock()
    private var stopResult: FixtureStopResult?

    private let statsLock = NSCondition()
    // Guarded by `statsLock`.
    private var observedLoss: String?
    private var lossPosted = false
    private var postedLoss: FixtureLoss?
    private var stopping = false
    private var retired = false
    private var sawEndOfInputStop = false
    private var events = 0
    private var anomalies: [String] = []
    private var monitorRunning = false
    private var monitorQueue: Int32 = -1
    /// The monitor's loss report, for an exit `stop` finds already done.
    private var lossReporter: (@Sendable (FixtureLoss) -> Void)?

    private enum ReapOutcome {
        case status(Int32)
        case unknown(String)
    }

    private enum ExitState {
        case running
        case exited(Int32)
        case unknown(String)
    }

    init(child: FixtureChild, runtime: FixtureDNSRuntime) {
        self.child = child
        self.runtime = runtime
    }

    /// The session is ending: no record is published from here on, and one
    /// written meanwhile is withdrawn by the activation itself.
    func retire() {
        statsLock.withLock { retired = true }
        runtime.afterRetire?()
    }

    /// The loss the monitor reported, if any.
    var reportedLoss: FixtureLoss? { statsLock.withLock { postedLoss } }

    // MARK: Monitor

    /// Starts the monitor, which owns the output descriptor from then on and
    /// reads `rest` first; `onLoss` is called at most once, after the
    /// revoke. Returns why the fixture cannot be watched instead, and the
    /// caller keeps the descriptor.
    func startMonitor(rest: [UInt8], output: BrokerOutput, onLoss: @escaping @Sendable (FixtureLoss) -> Void) -> String? {
        if statsLock.withLock({ stopping }) { return "the fixture is stopping" }
        let queue = kqueue()
        guard queue >= 0 else { return "kqueue errno \(errno)" }
        var changes = [
            kevent(ident: UInt(child.output), filter: Int16(EVFILT_READ), flags: UInt16(EV_ADD | EV_RECEIPT),
                   fflags: 0, data: 0, udata: nil),
            kevent(ident: 1, filter: Int16(EVFILT_USER), flags: UInt16(EV_ADD | EV_CLEAR | EV_RECEIPT),
                   fflags: 0, data: 0, udata: nil),
            kevent(ident: UInt(child.pid), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ONESHOT | EV_RECEIPT),
                   fflags: UInt32(NOTE_EXIT), data: 0, udata: nil),
        ]
        runtime.beforeMonitorRegistration?(&changes)
        var receipts = Array(repeating: kevent(), count: changes.count)
        let count = kevent(queue, &changes, Int32(changes.count), &receipts, Int32(receipts.count), nil)
        let (failure, exitedEarly) = Self.checkReceipts(count: count, errno: errno, receipts: receipts)
        if let failure {
            close(queue)
            return "monitor registration: \(failure)"
        }
        statsLock.withLock {
            monitorRunning = true
            monitorQueue = queue
            lossReporter = onLoss
        }
        let thread = Thread { [self] in
            monitor(queue: queue, exited: exitedEarly, rest: rest, output: output, onLoss: onLoss)
        }
        thread.name = "broker-fixture-monitor"
        thread.start()
        return nil
    }

    /// Each of the three registrations confirmed by its own receipt. A
    /// process that already exited cannot be watched (ESRCH); it is unreaped,
    /// so that means it exited.
    static func checkReceipts(count: Int32, errno code: Int32, receipts: [kevent]) -> (failure: String?, exited: Bool) {
        guard count == 3 else { return ("\(count) receipts (errno \(code))", false) }
        var exited = false
        var seen: Set<Int32> = []
        for receipt in receipts {
            let filter = Int32(receipt.filter)
            guard receipt.flags & UInt16(EV_ERROR) != 0, seen.insert(filter).inserted else {
                return ("an unconfirmed registration", false)
            }
            if receipt.data == 0 { continue }
            if filter == EVFILT_PROC && receipt.data == Int(ESRCH) {
                exited = true
                continue
            }
            return ("filter \(filter) errno \(receipt.data)", false)
        }
        guard seen == [EVFILT_READ, EVFILT_USER, EVFILT_PROC] else { return ("filters \(seen.sorted())", false) }
        return (nil, exited)
    }

    private func monitor(queue: Int32, exited initiallyExited: Bool, rest: [UInt8], output: BrokerOutput,
                         onLoss: @escaping @Sendable (FixtureLoss) -> Void) {
        defer {
            // Unpublished first: `stop` triggers the queue only under
            // `statsLock`, so it never reaches a reused descriptor number.
            statsLock.withLock { monitorQueue = -1 }
            close(queue)
            lock.withLock {
                outputClosed = true
                close(child.output)
            }
            statsLock.withLock {
                monitorRunning = false
                statsLock.broadcast()
            }
        }
        var pending = rest
        var ended = false
        var exited = initiallyExited
        if exited { problem("the fixture exited", expectedWhileStopping: true, onLoss) }
        let lineLimit = FixtureReadiness.maximumLineBytes
        func takeLines() {
            while let newline = pending.firstIndex(of: UInt8(ascii: "\n")) {
                let line = Array(pending[..<newline])
                pending.removeSubrange(...newline)
                handle(FixtureOutputLine.classify(line), output: output, onLoss: onLoss)
            }
            if pending.count > lineLimit {
                pending.removeAll()
                problem("an oversize fixture output line", onLoss)
            }
        }
        takeLines()
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while !(ended && exited) {
            var event = kevent()
            let count = kevent(queue, nil, 0, &event, 1, nil)
            if count < 0 {
                if errno == EINTR { continue }
                problem("the fixture monitor failed (errno \(errno))", onLoss)
                return
            }
            guard count == 1 else { continue }
            if Int32(event.filter) != EVFILT_USER { runtime.beforeMonitorEvent?() }
            switch Int32(event.filter) {
            case EVFILT_USER:
                return
            case EVFILT_PROC:
                exited = true
                problem("the fixture exited", expectedWhileStopping: true, onLoss)
            case EVFILT_READ:
                let got = buffer.withUnsafeMutableBytes { Darwin.read(child.output, $0.baseAddress, $0.count) }
                if got < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard let read = IOCount.checked(got, offered: buffer.count), read > 0 else {
                    ended = true
                    var remove = kevent(ident: UInt(child.output), filter: Int16(EVFILT_READ), flags: UInt16(EV_DELETE),
                                        fflags: 0, data: 0, udata: nil)
                    _ = kevent(queue, &remove, 1, nil, 0, nil)
                    if !pending.isEmpty { problem("a partial fixture output line", onLoss) }
                    problem("the fixture output ended", expectedWhileStopping: true, onLoss)
                    continue
                }
                pending += buffer[..<read]
                takeLines()
            default:
                continue
            }
        }
    }

    private func handle(_ line: FixtureOutputLine, output: BrokerOutput, onLoss: @escaping @Sendable (FixtureLoss) -> Void) {
        switch line {
        case .event, .dnsQuery:
            let sequence: Int? = statsLock.withLock {
                guard !sawEndOfInputStop else { return nil }
                events += 1
                return events
            }
            guard let sequence else {
                problem("fixture output after the stopped line", onLoss)
                return
            }
            switch line {
            case .event(let kind, let slot):
                output.sendDroppable(["event": "fixture-event", "kind": kind, "slot": slot, "seq": sequence])
            case .dnsQuery(let slot, let nonce):
                output.sendDroppable(["event": "fixture-event", "kind": "dns-query", "slot": slot, "seq": sequence,
                                      "nonce": nonce])
            default:
                break
            }
        case .stopped(let reason):
            let expected: Bool = statsLock.withLock {
                guard stopping, reason == FixtureOutputLine.endOfInput, !sawEndOfInputStop else { return false }
                sawEndOfInputStop = true
                return true
            }
            if !expected { problem("the fixture stopped (\(reason))", onLoss) }
        case .unexpected:
            problem(statsLock.withLock { sawEndOfInputStop } ? "fixture output after the stopped line"
                                                            : "an unexpected fixture output line", onLoss)
        }
    }

    /// Outside a stop, a loss: noted, then the record revoked, then reported
    /// once. During a stop an exit or the end of output is expected, and
    /// anything else is recorded for the stop.
    private func problem(_ detail: String, expectedWhileStopping: Bool = false,
                         _ onLoss: @escaping @Sendable (FixtureLoss) -> Void) {
        let first: Bool = statsLock.withLock {
            if stopping {
                if !expectedWhileStopping { anomalies.append(detail) }
                return false
            }
            if observedLoss == nil { observedLoss = detail }
            guard !lossPosted else { return false }
            lossPosted = true
            return true
        }
        guard first else { return }
        let (revokeFailure, status): (String?, Int32?) = lock.withLock {
            var status: Int32?
            if case .exited(let code) = exitStateLocked() { status = code }
            return (withdrawLocked(), status)
        }
        let loss = FixtureLoss(detail: detail, revokeFailure: revokeFailure, waitStatus: status,
                               events: statsLock.withLock { events })
        statsLock.withLock { postedLoss = loss }
        onLoss(loss)
    }

    // MARK: The child's state (under `lock`)

    /// Whether the child exited, without reaping it.
    private func exitStateLocked() -> ExitState {
        switch reapOutcome {
        case .status(let status)?: return .exited(status)
        case .unknown(let why)?: return .unknown(why)
        case nil: break
        }
        while true {
            var info = siginfo_t()
            if waitid(P_PID, id_t(child.pid), &info, WEXITED | WNOHANG | WNOWAIT) == 0 {
                guard info.si_pid == child.pid else { return .running }
                return .exited(Self.waitStatus(info))
            }
            if errno == EINTR { continue }
            return .unknown("wait errno \(errno)")
        }
    }

    /// The `waitpid` status an exit described by `waitid` would give.
    static func waitStatus(_ info: siginfo_t) -> Int32 {
        switch info.si_code {
        case CLD_EXITED: return (info.si_status & 0xff) << 8
        case CLD_DUMPED: return (info.si_status & 0x7f) | 0x80
        default: return info.si_status & 0x7f
        }
    }

    private func reapLocked() -> ReapOutcome {
        if let reapOutcome { return reapOutcome }
        let outcome: ReapOutcome
        if let reap = runtime.reap {
            outcome = reap(child.pid).map(ReapOutcome.status) ?? .unknown("the reap failed")
        } else {
            var status: Int32 = 0
            var result: pid_t
            repeat { result = waitpid(child.pid, &status, 0) } while result < 0 && errno == EINTR
            outcome = result == child.pid ? .status(status) : .unknown(result < 0 ? "wait errno \(errno)" : "wait returned \(result)")
        }
        reapOutcome = outcome
        return outcome
    }

    /// Why the fixture cannot back a record, or nil.
    private func lossLocked() -> String? {
        switch exitStateLocked() {
        case .exited(let status): return "the fixture exited (status \(status))"
        case .unknown(let why): return "the fixture's state is unknown (\(why))"
        case .running: break
        }
        return statsLock.withLock { observedLoss ?? (retired ? "the session is ending" : nil) }
    }

    // MARK: The record

    enum ActivationOutcome: Equatable {
        case activated
        case failed(String)
        /// Written and then not withdrawn: restoration unknown.
        case safety(String)
    }

    /// `deadlinePassed`: the record is not put in place once it answers true
    /// (the session loop's step deadline, on its monotonic clock).
    func activate(entries: [FixtureDNSEntryInput], owner: FixtureDNSActivation.Owner, window: Duration,
                  now: Int64, deadlinePassed: @escaping () -> Bool) -> ActivationOutcome {
        lock.lock()
        defer { lock.unlock() }
        if let loss = lossLocked() { return .failed("fixture lost before activation: \(loss)") }
        let store: FixtureDNSStore
        if let held = self.store {
            store = held
        } else {
            do { store = try FixtureDNSStore.acquire(rootPath: runtime.helperRoot, expectedOwner: runtime.rootOwner) } catch {
                return .failed("fixture directory: \(error)")
            }
            self.store = store
        }
        do { _ = try store.sweep(now: now, probe: runtime.probe) } catch { return .failed("sweep: \(error)") }
        runtime.afterSweep?()
        // The sweep can take a while (it probes owners): the child is
        // checked again right before the record is written.
        if let loss = lossLocked() { return .failed("fixture lost before publishing: \(loss)") }
        do {
            // Encoding, writing and syncing take time: the child, the
            // session and the deadline are checked again right before the
            // rename publishes the record.
            try store.activate(entries: entries, owner: owner, window: window, now: now, beforeRename: {
                self.runtime.beforeRename?()
                if deadlinePassed() { return "the step deadline passed before the rename" }
                return self.lossLocked().map { "fixture lost before the rename: \($0)" }
            })
        } catch {
            guard store.holdsRecord else { return .failed("activation: \(error)") }
            everWritten = true
            if let failure = withdrawLocked() { return .safety("activation: \(error); not withdrawn: \(failure)") }
            return .failed("activation: \(error)")
        }
        everWritten = true
        runtime.afterActivationWrite?()
        if let loss = lossLocked() {
            if let failure = withdrawLocked() { return .safety("fixture lost during activation: \(loss); not withdrawn: \(failure)") }
            return .failed("fixture lost during activation: \(loss)")
        }
        return .activated
    }

    /// Withdraws the record if one is held; nil on success.
    private func withdrawLocked() -> String? {
        guard let store, store.holdsRecord else { return nil }
        do { try store.withdraw() } catch { return "\(error)" }
        return nil
    }

    func withdraw() -> String? { lock.withLock { withdrawLocked() } }

    /// Whether a record was written and its absence has not been shown.
    var needsAbsenceCheck: Bool { lock.withLock { everWritten && !absenceVerified } }

    /// Polls for the record's leftovers until none remain or the window
    /// ends. A clean answer that arrives after the window does not count.
    func verifyAbsence() -> String? {
        let deadline = ContinuousClock.now.advanced(by: runtime.withdrawWindow)
        var last = "no check finished"
        while ContinuousClock.now < deadline {
            do {
                let leftovers = try runtime.residue.residue(until: deadline)
                guard ContinuousClock.now <= deadline else {
                    last = "the last check finished after the window"
                    break
                }
                if leftovers.isEmpty {
                    lock.withLock { absenceVerified = true }
                    return nil
                }
                last = leftovers.prefix(20).joined(separator: "; ")
            } catch {
                last = "check failed: \(error)"
            }
            let left = ContinuousClock.now.duration(to: deadline)
            guard left > .zero else { break }
            Thread.sleep(forTimeInterval: min(runtime.withdrawInterval, left).seconds)
        }
        return "fixture DNS withdrawal not verified within \(Int(runtime.withdrawWindow.seconds)) s: \(last)"
    }

    func release() {
        lock.withLock {
            store?.release()
            store = nil
        }
    }

    // MARK: Stopping

    /// Closes the child's input (it stops on end of input), then signals its
    /// process group if it does not exit, each step bounded by the stop
    /// grace. Once it exited, kills and waits out any other member of its
    /// group, then reaps it and waits for the monitor to drain.
    func stop() -> FixtureStopResult {
        stopLock.lock()
        defer { stopLock.unlock() }
        // Only a confirmed result is final; an unconfirmed one is tried
        // again, the unreaped child still anchoring its group.
        if let stopResult { return stopResult }
        // An exit that happened before the stop is a loss, even when the
        // monitor has not reported it yet: the stop did not cause it.
        if case .exited(let status) = lock.withLock({ exitStateLocked() }),
           let report = statsLock.withLock({ stopping ? nil : lossReporter }) {
            problem("the fixture exited (status \(status))", report)
        }
        statsLock.withLock { stopping = true }
        lock.withLock {
            if !inputClosed {
                inputClosed = true
                close(child.input)
            }
        }
        var notes: [String] = []
        var unconfirmed: String?
        var status: Int32?
        var state = waitExit()
        for signal in [SIGTERM, SIGKILL] {
            guard case .running = state else { break }
            lock.withLock { if reapOutcome == nil { _ = kill(-child.pid, signal) } }
            notes.append(signal == SIGTERM ? "sent SIGTERM" : "sent SIGKILL")
            state = waitExit()
        }
        switch state {
        case .running:
            unconfirmed = "the fixture did not exit"
        case .unknown(let why):
            unconfirmed = "the fixture's state is unknown (\(why))"
        case .exited:
            let strays = clearStrays()
            if strays.count > 0 { notes.append("\(strays.count) other process(es) in the fixture's group") }
            if !strays.cleared {
                // Not reaped: the child keeps the group id its own for a retry.
                unconfirmed = "the fixture's process group was not cleared"
            } else {
                switch lock.withLock({ reapLocked() }) {
                case .status(let code): status = code
                case .unknown(let why): unconfirmed = "the fixture's wait outcome is unknown (\(why))"
                }
            }
        }
        var monitorEnded = waitMonitor()
        if !monitorEnded {
            // The output is held open elsewhere: stop the monitor, which
            // closes the descriptor.
            statsLock.withLock {
                guard monitorQueue >= 0 else { return }
                var wake = kevent(ident: 1, filter: Int16(EVFILT_USER), flags: 0, fflags: UInt32(NOTE_TRIGGER), data: 0, udata: nil)
                _ = kevent(monitorQueue, &wake, 1, nil, 0, nil)
            }
            notes.append("the fixture output stayed open after the exit")
            monitorEnded = waitMonitor()
            if !monitorEnded { unconfirmed = unconfirmed ?? "the fixture monitor did not end" }
        }
        let (count, seen, sawStop) = statsLock.withLock { (events, anomalies, sawEndOfInputStop) }
        notes += seen
        if let status, status != 0 { notes.append("wait status \(status)") }
        if !sawStop { notes.append("no end-of-input stopped line") }
        let result = FixtureStopResult(unconfirmed: unconfirmed, waitStatus: status, events: count, anomalies: notes)
        if result.confirmed { stopResult = result }
        return result
    }

    /// Closes the output if no monitor took it.
    func closeUnmonitoredOutput() {
        lock.withLock {
            guard !outputClosed, !statsLock.withLock({ monitorRunning }) else { return }
            outputClosed = true
            close(child.output)
        }
    }

    private func waitExit() -> ExitState {
        let deadline = ContinuousClock.now.advanced(by: runtime.stopGrace)
        while true {
            let state = lock.withLock { exitStateLocked() }
            if case .running = state, ContinuousClock.now < deadline {
                usleep(10_000)
                continue
            }
            return state
        }
    }

    /// The other members of the child's group, SIGKILLed and confirmed gone.
    /// The child is exited but unreaped, so the group id is still its own.
    private func clearStrays() -> (count: Int, cleared: Bool) {
        // A listing must show the unreaped child itself: the kernel answers a
        // lookup it cannot match with an empty success.
        let list = runtime.groupMembers ?? LaneRun.groupMembers
        guard let initial = list(child.pid), initial.contains(child.pid) else { return (0, false) }
        let strays = initial.filter { $0 != child.pid }
        guard !strays.isEmpty else { return (0, true) }
        lock.withLock { if reapOutcome == nil { _ = kill(-child.pid, SIGKILL) } }
        let deadline = ContinuousClock.now.advanced(by: runtime.stopGrace)
        while ContinuousClock.now < deadline {
            guard let members = list(child.pid), members.contains(child.pid) else { return (strays.count, false) }
            var remaining = false
            for member in members where member != child.pid {
                switch LaneRun.processState(member) {
                // Killed members are zombies until their parent reaps them.
                case .zombie, .gone: continue
                case .running: remaining = true
                case .unknown: return (strays.count, false)
                }
            }
            if !remaining { return (strays.count, true) }
            usleep(10_000)
        }
        return (strays.count, false)
    }

    /// Polls on the monotonic clock, sleeping a relative interval outside
    /// the lock; no wall-clock wait.
    private func waitMonitor() -> Bool {
        let deadline = ContinuousClock.now.advanced(by: runtime.stopGrace)
        while statsLock.withLock({ monitorRunning }) {
            guard ContinuousClock.now < deadline else { return false }
            usleep(10_000)
        }
        return true
    }

    var eventCount: Int { statsLock.withLock { events } }
}

extension FixtureDNSActivation.Owner {
    /// This process, with its kernel start time and a fresh run ID.
    static func currentProcess(runID: UUID) -> FixtureDNSActivation.Owner? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return FixtureDNSActivation.Owner(runID: runID, pid: getpid(), startSeconds: Int64(info.pbi_start_tvsec),
                                          startMicroseconds: Int32(info.pbi_start_tvusec))
    }
}

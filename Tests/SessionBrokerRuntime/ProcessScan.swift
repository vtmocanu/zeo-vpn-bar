import Darwin
import Foundation
import SessionBrokerCore

/// Processes whose executable lies under a directory: the lane, gateway
/// fixture and runner copies all run from under the staging parent.
public struct ProcessScan: Equatable, Sendable {
    /// Matching processes, as `pid path`.
    public let matches: [String]
    /// Live processes whose path could not be read. As root none should be;
    /// any makes the restoration check unknown.
    public let unreadable: Int

    public init(matches: [String], unreadable: Int) {
        self.matches = matches
        self.unreadable = unreadable
    }
}

/// The one process a scan may pass over: the staged broker itself, and only
/// while its own executable path is the staged broker's.
public struct SparedProcess: Equatable, Sendable {
    public let pid: pid_t
    public let path: String

    public init(pid: pid_t, path: String) {
        self.pid = pid
        self.path = path
    }
}

public protocol ProcessScanning: Sendable {
    /// Nil when the process list itself cannot be read. `spared` is skipped
    /// only when both its pid and its path match; anything else under the
    /// directory is a match.
    func scan(under directory: String, sparing spared: SparedProcess?) -> ProcessScan?
}

/// A live process's executable path, as the kernel holds it.
enum ProcessPath: Equatable {
    /// `replaced`: the executable was deleted or replaced while it runs (an
    /// app that updated itself), so it has no path to look up any more.
    case path(String), replaced, gone, unreadable

    static func read(_ pid: pid_t) -> ProcessPath {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        errno = 0
        let length = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
        let failure = errno
        if let count = IOCount.checked(Int(length), offered: buffer.count), count > 0 {
            return .path(String(decoding: buffer[..<count], as: UTF8.self))
        }
        // Exited since the listing, or a zombie (no image left): neither runs
        // anything. One that is exiting has no path but still counts as
        // running for a moment, so it gets a second to finish.
        var state = LaneRun.processState(pid)
        for _ in 0..<100 where failure == ESRCH && state == .running {
            usleep(10_000)
            state = LaneRun.processState(pid)
        }
        switch state {
        case .gone, .zombie: return .gone
        case .running, .unknown: return failure == ENOENT ? .replaced : .unreadable
        }
    }
}

/// What the kernel holds about a live process, whatever became of its file.
enum ProcessFacts {
    /// The signing identity of the running code. Nil when unreadable; empty
    /// when the kernel reports the process unsigned.
    static func signingIdentity(_ pid: pid_t) -> String? {
        guard let csops = Self.csops else { return nil }
        // An 8-byte header (type, big-endian length), then the text and NUL.
        var blob = [UInt8](repeating: 0, count: 1_032)
        if blob.withUnsafeMutableBytes({ csops(pid, 11, $0.baseAddress, $0.count) }) == 0 {
            let text = blob.dropFirst(8)
            guard let end = text.firstIndex(of: 0), end > text.startIndex else { return nil }
            return String(bytes: text[..<end], encoding: .utf8)
        }
        var flags: UInt32 = 0
        guard withUnsafeMutableBytes(of: &flags, { csops(pid, 0, $0.baseAddress, $0.count) }) == 0,
              flags & 0x2000_0000 == 0 else { return nil }
        return ""
    }

    private typealias CSOps = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer?, Int) -> Int32
    private static let csops: CSOps? = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "csops")
        .map { unsafeBitCast($0, to: CSOps.self) }

    /// The name the kernel took from the executable at launch, cut to 15 bytes.
    static func commandName(_ pid: pid_t) -> String? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        let name = withUnsafeBytes(of: info.pbi_comm) { Array($0.prefix { $0 != 0 }) }
        return name.isEmpty ? nil : String(decoding: name, as: UTF8.self)
    }
}

/// Reads the kernel's process list and each process's executable path.
public struct SystemProcessScanner: ProcessScanning {
    /// The programs this session can have staged. The set is closed: staging
    /// copies no other file, and none signed under another identifier.
    let staged: [String]

    public init() { self.init(staged: SessionFile.allCases.map(\.rawValue)) }
    init(staged: [String]) { self.staged = staged }

    func isStaged(_ identity: String) -> Bool {
        staged.contains { StagedIdentity.matches(identity, name: $0) }
    }

    public func scan(under directory: String, sparing spared: SparedProcess?) -> ProcessScan? {
        let prefix = directory.hasSuffix("/") ? directory : directory + "/"
        guard let pids = Self.allPIDs() else { return nil }
        var matches: [String] = []
        var unreadable = 0
        for pid in pids where pid > 0 {
            let path: String
            switch ProcessPath.read(pid) {
            case .path(let read): path = read
            case .replaced:
                // No path says where it ran from, but its signing identity
                // says whether it is one of the files staging copies.
                guard let identity = ProcessFacts.signingIdentity(pid), !identity.isEmpty else {
                    if ProcessPath.read(pid) != .gone { unreadable += 1 }
                    continue
                }
                if isStaged(identity) { matches.append("\(pid) \(identity) (its file is gone)") }
                continue
            case .gone: continue
            case .unreadable: unreadable += 1; continue
            }
            if pid == spared?.pid && path == spared?.path { continue }
            if path.hasPrefix(prefix) { matches.append("\(pid) \(path)") }
        }
        return ProcessScan(matches: matches.sorted(), unreadable: unreadable)
    }

    static func allPIDs() -> [pid_t]? {
        var capacity = 4_096
        while capacity <= 1 << 20 {
            var pids = [pid_t](repeating: 0, count: capacity)
            let filled = pids.withUnsafeMutableBytes { proc_listallpids($0.baseAddress, Int32($0.count)) }
            // A process count, not bytes. Zero is a failure: the list always
            // holds at least this process.
            guard filled > 0 else { return nil }
            if Int(filled) < capacity { return Array(pids.prefix(Int(filled))) }
            capacity *= 4
        }
        return nil
    }
}

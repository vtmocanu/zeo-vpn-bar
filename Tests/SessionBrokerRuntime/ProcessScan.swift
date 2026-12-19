import Darwin
import Foundation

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

/// Reads the kernel's process list and each process's executable path.
public struct SystemProcessScanner: ProcessScanning {
    public init() {}

    public func scan(under directory: String, sparing spared: SparedProcess?) -> ProcessScan? {
        let prefix = directory.hasSuffix("/") ? directory : directory + "/"
        guard let pids = Self.allPIDs() else { return nil }
        var matches: [String] = []
        var unreadable = 0
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        for pid in pids where pid > 0 {
            let length = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
            guard let count = IOCount.checked(Int(length), offered: buffer.count), count > 0 else {
                // Exited since the listing, or a zombie (no image left): neither runs anything.
                switch LaneRun.processState(pid) {
                case .gone, .zombie: continue
                case .running, .unknown: unreadable += 1
                }
                continue
            }
            let path = String(decoding: buffer[..<count], as: UTF8.self)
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

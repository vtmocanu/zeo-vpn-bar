#if DEBUG
import Darwin
import Foundation
import SessionBrokerCore
import SessionBrokerRuntime

/// Measurement 18's interception check: the session broker's own
/// `SystemQuiescence`, run by the lane before and after each case. The
/// broker modules are imported here only, behind lane-local types.
enum RouteSliceQuiescence {
    /// The private allowlist, parsed by the manifest's own rules.
    struct Policy: Sendable {
        let value: ManifestQuiescence
        static let empty = Policy(value: ManifestQuiescence())
    }

    /// One check's result: quiet, or filtered by exactly these filters
    /// (identity and configuration fingerprint); nil when blocked.
    struct Result: Equatable, Sendable {
        let filters: [String]
    }

    static let readDeadline: Int64 = 5_000_000

    /// Reads the whole policy from `descriptor` (the launcher's pipe): at
    /// most the manifest limit, within the deadline, ending in end of file.
    /// Nil for anything truncated, oversized, late or malformed.
    static func readPolicy(from descriptor: Int32, within window: Int64 = readDeadline,
                           now: () -> Int64 = RelayExchange.now) -> Policy? {
        let limit = SessionManifest.maximumQuiescenceBytes
        var data: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: 4_096)
        let deadline = now() + window
        while true {
            let remaining = deadline - now()
            guard remaining > 0 else { return nil }
            var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            let polled = poll(&ready, 1, Int32(min(remaining / 1_000 + 1, 1_000)))
            if polled < 0 && errno == EINTR { continue }
            guard polled >= 0 else { return nil }
            if polled == 0 { continue }
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return nil }
            if count == 0 { break }
            guard data.count + count <= limit else { return nil }
            data += buffer.prefix(count)
        }
        // End of file seen at or after the deadline is late, not complete.
        guard now() < deadline else { return nil }
        guard let value = try? SessionManifest.parseQuiescencePolicy(data) else { return nil }
        return Policy(value: value)
    }

    /// Runs the broker's check now; nil when anything blocks.
    static func check(_ policy: Policy) -> Result? { look(policy).result }

    /// One look: the result, or why there is none.
    private static func look(_ policy: Policy) -> (result: Result?, reasons: [String]) {
        switch SystemQuiescence(policy: QuiescencePolicy(policy.value)).check(.root) {
        case .quiet: return (Result(filters: []), [])
        case .filtered(let filters):
            return (Result(filters: filters.map { filter in
                filter.configuration + "|" + filter.providers.map { $0.bundle + "/" + $0.team }.sorted().joined(separator: ",")
                    + "|" + filter.fingerprint
            }.sorted()), [])
        case .blocked(let reasons): return (nil, reasons)
        }
    }

    /// How `check` differs now from the look before; nil when it does not.
    /// Fixed words only: a reason itself can name another program.
    static func difference(before: Result?, policy: Policy) -> String? {
        let after = look(policy)
        return difference(before: before, after: after.result, reasons: after.reasons)
    }

    static func difference(before: Result?, after: Result?, reasons: [String]) -> String? {
        guard after != nil else { return "blocked-by-" + kinds(reasons) }
        return held(before: before, after: after) ? nil : "other-filters"
    }

    static func kinds(_ reasons: [String]) -> String {
        let known = [("tunnel interface", "tunnel-interface"), ("agent process", "agent-process"), ("port 53", "port-53"), ("content filter", "content-filter"),
                     ("network system extension", "system-extension"), ("enabled ", "enabled-tunnel")]
        return Set(reasons.map { reason in known.first { reason.hasPrefix($0.0) }?.1 ?? "other" }).sorted().joined(separator: "-and-")
    }

    /// What would block now, as far as the desktop user can read it.
    static func preview(_ policy: Policy) -> [String] {
        switch SystemQuiescence(policy: QuiescencePolicy(policy.value), sources: SystemQuiescenceSources(readsSockets: false)).check(.root) {
        case .quiet, .filtered: return []
        case .blocked(let reasons): return reasons
        }
    }

    /// Quiescent across the case: both checks passed with the same filters.
    static func held(before: Result?, after: Result?) -> Bool {
        guard let before, let after else { return false }
        return before == after
    }

    static func selfTest() throws {
        struct Failed: Error {}
        let quiet = Result(filters: []), filtered = Result(filters: ["a|b/T|f"]), changed = Result(filters: ["a|b/T|g"])
        guard held(before: quiet, after: quiet), held(before: filtered, after: filtered), !held(before: filtered, after: changed),
              !held(before: quiet, after: filtered), !held(before: nil, after: quiet), !held(before: quiet, after: nil) else { throw Failed() }
        guard kinds(["port 53 socket held by 1 /x", "tunnel interface utun9 holds an address", "tunnel interface utun8 holds an address"])
                == "port-53-and-tunnel-interface", kinds(["process list unreadable"]) == "other",
              difference(before: quiet, after: quiet, reasons: []) == nil, difference(before: quiet, after: filtered, reasons: []) == "other-filters",
              difference(before: nil, after: quiet, reasons: []) == "other-filters",
              difference(before: quiet, after: nil, reasons: ["agent process 1"]) == "blocked-by-agent-process" else { throw Failed() }
        // The policy reader: a whole valid file, then refusals.
        // The writer runs on its own thread: an input larger than the pipe
        // buffer would otherwise block before the reader starts.
        func feed(_ bytes: [UInt8], within window: Int64 = readDeadline, delay: useconds_t = 0,
                  now: @escaping () -> Int64 = RelayExchange.now) -> Policy? {
            var pair: [Int32] = [0, 0]
            guard pipe(&pair) == 0 else { return nil }
            let writer = pair[1]
            let wrote = DispatchSemaphore(value: 0)
            Thread {
                if delay > 0 { usleep(delay) }
                var offset = 0
                while offset < bytes.count {
                    let count = bytes[offset...].withUnsafeBufferPointer { write(writer, $0.baseAddress, $0.count) }
                    if count <= 0 { break }
                    offset += count
                }
                Darwin.close(writer)
                wrote.signal()
            }.start()
            let policy = readPolicy(from: pair[0], within: window, now: now)
            Darwin.close(pair[0])
            wrote.wait()
            return policy
        }
        guard feed(Array(#"{"filters":[],"agents":["openconnect"]}"#.utf8))?.value.agents == ["openconnect"],
              feed(Array(#"{"filters":[],"agents":[]"#.utf8)) == nil,
              feed(Array(#"{"filters":[]}"#.utf8)) == nil,
              feed([]) == nil else { throw Failed() }
        guard feed(Array(repeating: 0x20, count: SessionManifest.maximumQuiescenceBytes + 1)) == nil else { throw Failed() }
        // A whole valid policy whose end arrives after the deadline is refused.
        let valid = Array(#"{"filters":[],"agents":[]}"#.utf8)
        guard feed(valid, within: 2_000_000, delay: 50_000) != nil, feed(valid, within: 100_000, delay: 300_000) == nil else { throw Failed() }
        // End of file read in time but noticed only at the deadline: late.
        // The clock stands still until the read loop has ended, then jumps.
        func clock(jumpAfter calls: Int) -> () -> Int64 {
            let count = NSLock(); var seen = 0
            return { count.withLock { seen += 1; return seen > calls ? 1_000_000_000 : 0 } }
        }
        // The whole input is in the pipe and closed before the read starts,
        // so the clock is read exactly four times: the deadline, a pass that
        // reads the bytes, a pass that reads end of file, and the final check.
        func written(_ bytes: [UInt8], now: () -> Int64) -> Policy? {
            var pair: [Int32] = [0, 0]
            guard pipe(&pair) == 0 else { return nil }
            defer { Darwin.close(pair[0]) }
            let wrote = bytes.withUnsafeBufferPointer { write(pair[1], $0.baseAddress, $0.count) }
            Darwin.close(pair[1])
            guard wrote == bytes.count else { return nil }
            return readPolicy(from: pair[0], now: now)
        }
        guard written(valid, now: { 0 }) != nil, written(valid, now: clock(jumpAfter: 4)) != nil,
              written(valid, now: clock(jumpAfter: 3)) == nil else { throw Failed() }
    }
}
#endif

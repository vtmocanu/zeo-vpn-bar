import LocalChecks
import VPNCore

/// One time that a check started failing.
struct CheckFailure: Hashable, Sendable {
    let check: CheckID
    /// The number of the result that confirmed it.
    let result: UInt64
}

/// Which checks are failing, from the results of the scheduled runs. A check
/// starts failing when two in a row failed, and stops when two in a row passed.
struct CheckFailures: Sendable {
    private struct Row {
        let check: CheckDefinition
        var newest: UInt64 = 0
        var verdict = CheckVerdict.pass
        /// The last results in a row with that verdict, as many as are needed.
        var latest: [UInt64] = []
        var failure: CheckFailure?
        /// The older result of the two that confirmed the failure.
        var start: UInt64 = 0
        /// The last two failed results in a row.
        var lastFailed: (older: UInt64, newer: UInt64) = (0, 0)
    }

    private static let needed = 2
    private var rows: [CheckID: Row] = [:]

    var failing: [CheckID: CheckFailure] { rows.compactMapValues(\.failure) }

    /// Forgets every check that is not in the list as it was counted.
    mutating func keep(_ checks: [CheckDefinition]) {
        rows = rows.filter { checks.contains($0.value.check) }
    }

    /// The next result of the check is its first.
    mutating func forget(_ id: CheckID) { rows[id] = nil }

    /// The check was skipped: no result from before it counts any more. It can
    /// arrive late or twice; later results and what they confirmed stay. A
    /// failure from before it that later results confirm again is a new one.
    mutating func skip(_ check: CheckDefinition, number: UInt64) {
        var row = rows[check.id].flatMap { $0.check == check ? $0 : nil } ?? Row(check: check)
        row.newest = max(row.newest, number)
        row.latest.removeAll { $0 < number }
        if row.failure != nil, row.start < number {
            let isFailingAgain = row.lastFailed.older > number
            row.failure = isFailingAgain ? CheckFailure(check: check.id, result: row.lastFailed.newer) : nil
            row.start = row.lastFailed.older
        }
        rows[check.id] = row
    }

    /// Call with the results of one check in the order of its runs. Two
    /// requests can share a run: its result counts once.
    mutating func count(_ result: CheckResult, of check: CheckDefinition) {
        guard let verdict = result.verdict else { return }
        var row = rows[check.id].flatMap { $0.check == check ? $0 : nil } ?? Row(check: check)
        guard result.number > row.newest else { return }
        row.newest = result.number
        row.latest = verdict == row.verdict ? row.latest.suffix(Self.needed - 1) + [result.number] : [result.number]
        row.verdict = verdict
        if row.latest.count >= Self.needed {
            switch verdict {
            case .pass: row.failure = nil
            case .failed:
                row.lastFailed = (row.latest[0], result.number)
                if row.failure == nil {
                    row.failure = CheckFailure(check: check.id, result: result.number)
                    row.start = row.latest[0]
                }
            }
        }
        rows[check.id] = row
    }
}

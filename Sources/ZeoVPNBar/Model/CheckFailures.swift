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
struct CheckFailures: Equatable, Sendable {
    private struct Row: Equatable {
        let check: CheckDefinition
        var newest: UInt64 = 0
        var verdict = CheckVerdict.pass
        /// How often in a row it was that verdict.
        var count = 0
        var failure: CheckFailure?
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

    /// The check was skipped, which ends a failure and the count: only a later
    /// result counts again. If one was counted already, it is the first.
    mutating func skip(_ check: CheckDefinition, number: UInt64) {
        guard var row = rows[check.id], row.check == check, row.newest > number else {
            return rows[check.id] = Row(check: check, newest: number)
        }
        row.count = min(row.count, 1)
        row.failure = nil
        rows[check.id] = row
    }

    /// Call with the results of one check in the order of its runs. Two
    /// requests can share a run: its result counts once.
    mutating func count(_ result: CheckResult, of check: CheckDefinition) {
        guard let verdict = result.verdict else { return }
        var row = rows[check.id].flatMap { $0.check == check ? $0 : nil } ?? Row(check: check)
        guard result.number > row.newest else { return }
        row.newest = result.number
        row.count = verdict == row.verdict ? row.count + 1 : 1
        row.verdict = verdict
        if row.count >= Self.needed {
            switch verdict {
            case .pass: row.failure = nil
            case .failed: row.failure = row.failure ?? CheckFailure(check: check.id, result: result.number)
            }
        }
        rows[check.id] = row
    }
}

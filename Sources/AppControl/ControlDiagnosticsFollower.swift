/// One profile's diagnostics as the app holds them, split by producer.
public struct ControlDiagnosticsSnapshot: Equatable, Sendable {
    /// The attempt the diagnostics belong to; nil between attempts.
    public let attempt: String?
    /// App-side lines appended this attempt, including any no longer in
    /// ``localWindow``.
    public let localAppended: UInt64
    public let localWindow: [String]
    /// The helper's latest polled window. It has no count.
    public let helperWindow: [String]

    public init(attempt: String?, localAppended: UInt64, localWindow: [String], helperWindow: [String]) {
        self.attempt = attempt
        self.localAppended = localAppended
        self.localWindow = localWindow
        self.helperWindow = helperWindow
    }

    public static let idle = ControlDiagnosticsSnapshot(attempt: nil, localAppended: 0, localWindow: [], helperWindow: [])
}

/// Turns successive snapshots of one profile into the lines not yet sent.
///
/// App-side lines are exact: the append count says how many are new, and any
/// that already left the window are reported as skipped. Helper lines are
/// best-effort: consecutive windows are aligned on their longest overlap.
/// An unchanged window reports nothing, so repeated identical helper lines
/// that leave the window unchanged are not seen, and repeated text can make
/// an overlap look longer than it was. A changed window with no overlap is
/// reported as possibly missing lines.
public struct ControlDiagnosticsFollower: Sendable {
    private var last: ControlDiagnosticsSnapshot

    /// Starts from what the follower was already shown.
    public init(shown: ControlDiagnosticsSnapshot) {
        last = shown
    }

    /// The event for `next`, or nil when nothing changed for a reader.
    public mutating func advance(to next: ControlDiagnosticsSnapshot, id: String, name: String) -> ControlLogEvent? {
        let attemptChanged = next.attempt != last.attempt
        let ended = attemptChanged && last.attempt != nil
        let started = attemptChanged && next.attempt != nil
        let previous = attemptChanged ? ControlDiagnosticsSnapshot.idle : last
        last = next

        var lines: [String] = []
        var skipped = 0
        if next.localAppended > previous.localAppended {
            let fresh = next.localAppended - previous.localAppended
            let available = UInt64(next.localWindow.count)
            if fresh > available {
                skipped = Int(clamping: fresh - available)
                lines += next.localWindow
            } else {
                lines += next.localWindow.suffix(Int(fresh))
            }
        }

        var helperMissing = false
        if next.helperWindow != previous.helperWindow {
            let overlap = Self.overlap(previous.helperWindow, next.helperWindow)
            if overlap == 0, !previous.helperWindow.isEmpty { helperMissing = true }
            lines += next.helperWindow.dropFirst(overlap)
        }

        guard attemptChanged || !lines.isEmpty || skipped > 0 || helperMissing else { return nil }
        return ControlLogEvent(
            id: id, name: name, lines: lines, skippedLines: skipped,
            helperLinesMayBeMissing: helperMissing, attemptEnded: ended, attemptStarted: started
        )
    }

    /// The longest k with `old.suffix(k) == new.prefix(k)`.
    static func overlap(_ old: [String], _ new: [String]) -> Int {
        var k = min(old.count, new.count)
        while k > 0 {
            if Array(old.suffix(k)) == Array(new.prefix(k)) { return k }
            k -= 1
        }
        return 0
    }
}

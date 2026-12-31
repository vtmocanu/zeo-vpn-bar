/// One profile's diagnostics as the app holds them, split by producer.
public struct ControlDiagnosticsSnapshot: Equatable, Sendable {
    /// The attempt the diagnostics belong to; nil between attempts.
    public let attempt: String?
    /// App-side lines appended this attempt, including any no longer in
    /// ``localWindow``.
    public let localAppended: UInt64
    public let localWindow: [String]
    /// The same count for the helper's lines; nil when the helper sent none.
    public let helperAppended: UInt64?
    /// The helper's latest polled window.
    public let helperWindow: [String]

    public init(attempt: String?, localAppended: UInt64, localWindow: [String], helperAppended: UInt64? = nil, helperWindow: [String]) {
        self.attempt = attempt
        self.localAppended = localAppended
        self.localWindow = localWindow
        self.helperAppended = helperAppended
        self.helperWindow = helperWindow
    }

    public static let idle = ControlDiagnosticsSnapshot(attempt: nil, localAppended: 0, localWindow: [], helperWindow: [])
}

/// Turns successive snapshots of one profile into the lines not yet sent.
///
/// Lines with an append count are exact: it says how many are new, and any
/// that already left the window are reported as skipped. App-side lines always
/// have one, helper lines when the helper sends it. Without one they are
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
        func add(_ window: [String], appended: UInt64, since before: UInt64) {
            guard appended > before else { return }
            let fresh = Int(clamping: appended - before)
            let (sum, overflow) = skipped.addingReportingOverflow(max(0, fresh - window.count))
            skipped = overflow ? .max : sum
            lines += window.suffix(fresh)
        }
        add(next.localWindow, appended: next.localAppended, since: previous.localAppended)

        var helperMissing = false
        // Before the first line there is nothing to miss, counted or not.
        let helperBefore = previous.helperAppended ?? (previous.helperWindow.isEmpty ? 0 : nil)
        if let now = next.helperAppended, let helperBefore, now >= helperBefore {
            add(next.helperWindow, appended: now, since: helperBefore)
        } else if next.helperWindow != previous.helperWindow {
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

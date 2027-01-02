import Foundation

/// Counts the requests the helper is working on, so that it can end itself
/// between two of them and never during one.
///
/// When a request counts as finished is the caller's decision. The gate only
/// makes sure that each one is counted down once.
final class OpenRequestGate: @unchecked Sendable {
    /// One counted request. Leaving twice counts once.
    final class Entry: @unchecked Sendable {
        private let gate: OpenRequestGate
        private var left = false // Guarded by the gate's lock.

        fileprivate init(_ gate: OpenRequestGate) { self.gate = gate }

        func leave() {
            gate.lock.withLock {
                guard !left else { return }
                left = true
                gate.open -= 1
            }
        }
    }

    private let lock = NSLock()
    private var open = 0
    private var closed = false

    /// Nil only after the gate has closed. While a check runs, this waits for
    /// its answer, and a check that says no refuses nothing.
    func enter() -> Entry? {
        lock.withLock {
            guard !closed else { return nil }
            open += 1
            return Entry(self)
        }
    }

    /// Closes the gate and runs `end` when no request is open and `mayEnd`
    /// holds. Both run under the gate's lock, before any locks of the
    /// coordinator and the supervisor, and must not enter or leave the gate.
    @discardableResult
    func endIfIdle(mayEnd: () -> Bool, end: () -> Void) -> Bool {
        lock.withLock {
            guard !closed, open == 0, mayEnd() else { return false }
            closed = true
            end()
            return true
        }
    }
}

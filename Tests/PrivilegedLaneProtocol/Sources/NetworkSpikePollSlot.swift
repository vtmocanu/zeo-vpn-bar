import Foundation

/// One background job at a time, whose result must be taken before the next
/// may begin: a completion that lands between a caller's `take` and its next
/// `begin` is never overwritten or skipped.
public final class NetworkSpikePollSlot<Result: Sendable>: @unchecked Sendable {
    private enum State { case idle, running, done(Result) }
    private let lock = NSLock()
    private var state = State.idle

    public init() {}

    /// Idle: nothing running and no result waiting.
    public var idle: Bool { lock.withLock { if case .idle = state { true } else { false } } }

    /// Claims the slot; false while a job runs or its result is untaken.
    public func begin() -> Bool {
        lock.withLock {
            guard case .idle = state else { return false }
            state = .running
            return true
        }
    }

    /// Records the running job's result; ignored unless a job was begun.
    public func complete(_ result: Result) {
        lock.withLock { if case .running = state { state = .done(result) } }
    }

    /// The waiting result, freeing the slot; nil while running or idle.
    public func take() -> Result? {
        lock.withLock {
            guard case .done(let result) = state else { return nil }
            state = .idle
            return result
        }
    }
}

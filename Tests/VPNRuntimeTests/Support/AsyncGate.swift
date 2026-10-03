import Foundation
import Testing

/// A one-shot latch a test opens to release suspended fakes. Tracks how many
/// callers are waiting so a test can wait until a fake is actually parked.
///
/// Bounded: a gate still closed ``bound`` after it was created records an
/// issue and opens itself. The bound runs from creation, not from when a
/// caller parks, so a gate created long before its wait gets less time. A
/// test that forgets to open it (or stalls before doing so) ends as a
/// failure instead of stalling the run. This is
/// what ends such a test: `.timeLimit` cannot, because a fake usually waits
/// in a task the runtime spawned, which the test's cancellation never reaches.
final class AsyncGate: @unchecked Sendable {
    /// Far above any real wait in these tests, and below their `.timeLimit`.
    static let defaultBound: Duration = .seconds(30)

    let bound: Duration
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [UUID: CheckedContinuation<Void, Never>] = [:]
    private var cancelledBeforeParking: Set<UUID> = []
    private var arrivals = 0
    private var watchdog: Task<Void, Never>?

    /// The watchdog is an unstructured task created here, in the test's own
    /// task, so the issue it records is attributed to that test.
    init(bound: Duration = AsyncGate.defaultBound, sourceLocation: SourceLocation = #_sourceLocation) {
        self.bound = bound
        watchdog = Task { [weak self] in
            try? await Task.sleep(for: bound)
            guard !Task.isCancelled, let self, self.releaseIfClosed() else { return }
            Issue.record(
                "AsyncGate was still closed after \(bound); it released itself so the test could end",
                sourceLocation: sourceLocation
            )
        }
    }

    deinit {
        watchdog?.cancel()
    }

    /// How many callers have reached ``wait()`` (parked or passed through).
    var arrivedCount: Int {
        lock.withLock { arrivals }
    }

    /// Returns when the gate opens (by the test or by its bound) or when the
    /// waiting task is cancelled. Cancellation only helps a waiter in the
    /// test's own task tree; a fake parked in a runtime-spawned task is
    /// released by the bound.
    func wait() async {
        let id = UUID()
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let passThrough: Bool = lock.withLock {
                    arrivals += 1
                    if isOpen || cancelledBeforeParking.remove(id) != nil { return true }
                    waiters[id] = continuation
                    return false
                }
                if passThrough { continuation.resume() }
            }
        } onCancel: {
            let parked: CheckedContinuation<Void, Never>? = lock.withLock {
                if let parked = waiters.removeValue(forKey: id) { return parked }
                cancelledBeforeParking.insert(id)
                return nil
            }
            parked?.resume()
        }
    }

    func open() {
        _ = releaseIfClosed()
        watchdog?.cancel()
    }

    /// Opens the gate; returns false when it was already open.
    private func releaseIfClosed() -> Bool {
        let (wasClosed, pending): (Bool, [CheckedContinuation<Void, Never>]) = lock.withLock {
            let wasClosed = !isOpen
            isOpen = true
            defer { waiters.removeAll() }
            return (wasClosed, Array(waiters.values))
        }
        for waiter in pending { waiter.resume() }
        return wasClosed
    }
}

/// Polls `condition` on real time until it holds or `timeout` elapses. Used for
/// cross-actor settling only; runtime deadlines use ``ManualClock``.
func eventually(
    timeout: Duration = .seconds(30),
    _ condition: @Sendable () async -> Bool
) async -> Bool {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: timeout)
    while clock.now < deadline {
        if await condition() { return true }
        try? await Task.sleep(for: .milliseconds(2))
    }
    return await condition()
}

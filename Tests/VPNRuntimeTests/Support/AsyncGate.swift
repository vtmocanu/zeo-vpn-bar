import Foundation

/// A one-shot latch a test opens to release suspended fakes. Tracks how many
/// callers are waiting so a test can wait until a fake is actually parked.
final class AsyncGate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var arrivals = 0

    /// How many callers have reached ``wait()`` (parked or passed through).
    var arrivedCount: Int {
        lock.withLock { arrivals }
    }

    func wait() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let passThrough: Bool = lock.withLock {
                arrivals += 1
                if isOpen { return true }
                waiters.append(continuation)
                return false
            }
            if passThrough { continuation.resume() }
        }
    }

    func open() {
        let pending: [CheckedContinuation<Void, Never>] = lock.withLock {
            isOpen = true
            defer { waiters.removeAll() }
            return waiters
        }
        for waiter in pending { waiter.resume() }
    }
}

/// Polls `condition` on real time until it holds or `timeout` elapses. Used for
/// cross-actor settling only; runtime deadlines use ``ManualClock``.
func eventually(
    timeout: Duration = .seconds(5),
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

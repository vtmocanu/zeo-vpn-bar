import Foundation

/// A one-shot latch a test opens to release suspended fakes. Tracks how many
/// callers are waiting so a test can wait until a fake is actually parked.
final class AsyncGate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [UUID: CheckedContinuation<Void, Never>] = [:]
    private var cancelledBeforeParking: Set<UUID> = []
    private var arrivals = 0

    /// How many callers have reached ``wait()`` (parked or passed through).
    var arrivedCount: Int {
        lock.withLock { arrivals }
    }

    /// Returns when the gate opens or the waiting task is cancelled, so a
    /// test's `.timeLimit` can end a test stuck behind a gate.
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
        let pending: [CheckedContinuation<Void, Never>] = lock.withLock {
            isOpen = true
            defer { waiters.removeAll() }
            return Array(waiters.values)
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

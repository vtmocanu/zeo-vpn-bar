import Darwin

/// A mutex and condition whose timed wait takes a relative timeout, so a
/// wall-clock change never stretches or shortens it.
///
/// `NSCondition.wait(until:)` waits for an absolute wall-clock `Date`
/// (`pthread_cond_timedwait`): setting the clock back while a thread waits
/// would keep it asleep for as long as the clock moved. Here every timed
/// wait is `pthread_cond_timedwait_relative_np`, and callers re-arm it after
/// each wakeup from their own monotonic clock (`remaining = deadline -
/// now()`), so the deadline they enforce is monotonic.
final class MonotonicCondition: @unchecked Sendable {
    private let mutex = UnsafeMutablePointer<pthread_mutex_t>.allocate(capacity: 1)
    private let cond = UnsafeMutablePointer<pthread_cond_t>.allocate(capacity: 1)

    init() {
        precondition(pthread_mutex_init(mutex, nil) == 0 && pthread_cond_init(cond, nil) == 0)
    }

    deinit {
        pthread_cond_destroy(cond)
        pthread_mutex_destroy(mutex)
        cond.deallocate()
        mutex.deallocate()
    }

    func lock() { pthread_mutex_lock(mutex) }
    func unlock() { pthread_mutex_unlock(mutex) }

    func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }

    /// With the lock held: sleeps at most `timeout`, or until a broadcast.
    /// It may wake early (spuriously), so callers loop on their condition
    /// and recompute what remains. A non-positive timeout returns at once.
    func wait(for timeout: Duration) {
        guard timeout > .zero else { return }
        let (seconds, attoseconds) = timeout.components
        var relative = timespec(tv_sec: Int(min(seconds, Int64(Int32.max))), tv_nsec: Int(attoseconds / 1_000_000_000))
        _ = pthread_cond_timedwait_relative_np(cond, mutex, &relative)
    }

    /// With the lock held: sleeps until a broadcast (or a spurious wakeup).
    func wait() { pthread_cond_wait(cond, mutex) }

    func broadcast() { pthread_cond_broadcast(cond) }
}

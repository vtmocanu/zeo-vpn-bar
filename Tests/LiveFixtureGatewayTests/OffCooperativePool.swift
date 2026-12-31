import Foundation
import Testing

/// Runs each job on a new thread of its own, outside Swift's cooperative
/// pool, so a job that blocks holds only that thread.
@available(macOS 15.0, *)
final class DedicatedThreadExecutor: TaskExecutor {
    static let shared = DedicatedThreadExecutor()

    /// The name of every thread this executor starts, so a test can tell
    /// them from pool threads.
    static let threadName = "zeovpn-test-dedicated"

    /// Whether the calling thread is one this executor started.
    static var isCurrent: Bool { Thread.current.name == threadName }

    func enqueue(_ job: consuming ExecutorJob) {
        let job = UnownedJob(job)
        let executor = asUnownedTaskExecutor()
        let thread = Thread { job.runSynchronously(on: executor) }
        thread.name = Self.threadName
        thread.start()
    }
}

/// Runs every test of a suite on ``DedicatedThreadExecutor`` instead of the
/// cooperative pool.
///
/// The pool has one thread per CPU and does not add one when a thread blocks.
/// A synchronous test that waits on a socket, process, semaphore or sleep
/// holds a pool thread for the whole wait. When the work it waits for needs
/// the pool too (the control server answers each request from a `Task`),
/// enough such tests at once leave no thread to do that work, and every
/// waiting test runs to its deadline; unrelated async tests stall meanwhile.
/// Under this trait the test body keeps its task (so issues stay attributed
/// to the test and test case) but runs on a thread of its own. Before
/// macOS 15 there is no task executor preference and tests run as usual.
struct OffCooperativePool: SuiteTrait, TestTrait, TestScoping {
    var isRecursive: Bool { true }

    func provideScope(
        for test: Test, testCase: Test.Case?, performing function: @Sendable () async throws -> Void
    ) async throws {
        if #available(macOS 15.0, *) {
            try await withTaskExecutorPreference(DedicatedThreadExecutor.shared) { try await function() }
        } else {
            try await function()
        }
    }
}

/// A pause that needs no thread of the pool. `Task.sleep` resumes through the
/// pool, also in a task that prefers another executor, so it does not return
/// while doubles that block hold every pool thread.
func pauseOffPool(milliseconds: Int) async {
    await withCheckedContinuation { continuation in
        pauseQueue.asyncAfter(deadline: .now() + .milliseconds(milliseconds)) { continuation.resume() }
    }
}

/// A task of its own that also runs apart from the pool. A plain `Task` does not
/// take over the executor that its creator prefers.
func offPoolTask<Success: Sendable>(
    _ operation: sending @escaping () async throws -> Success
) -> Task<Success, any Error> {
    guard #available(macOS 15.0, *) else { return Task(operation: operation) }
    return Task(executorPreference: DedicatedThreadExecutor.shared, operation: operation)
}

private let pauseQueue = DispatchQueue(label: "zeovpn-test-pause")

extension Trait where Self == OffCooperativePool {
    /// See ``OffCooperativePool``.
    static var offCooperativePool: Self { Self() }
}

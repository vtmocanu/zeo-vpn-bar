import Foundation

/// Runs each job of a task on a new thread of its own.
///
/// All tasks share a few threads, one for each processor core, and none is added when
/// one of them waits. A check of a client certificate waits for another
/// process, up to its time limit, so it runs here. It stays a part of its
/// task: cancelling the task still reaches it, and the secrets that it borrows
/// need no copy.
final class OwnThread: TaskExecutor {
    static let shared = OwnThread()

    func enqueue(_ job: consuming ExecutorJob) {
        let job = UnownedJob(job)
        let executor = asUnownedTaskExecutor()
        Thread.detachNewThread { job.runSynchronously(on: executor) }
    }
}

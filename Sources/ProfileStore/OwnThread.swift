import Foundation

/// Runs each job of a task on a new thread of its own.
///
/// All tasks share a few threads, one for each processor core, and none is added when
/// one of them waits. A check of a client certificate waits for another
/// process, up to its time limit, so it runs here. The thread ends with the
/// job, however the check ends.
///
/// Other waits in Zeo use a detached thread that answers through a
/// continuation. That is outside the task: a check there would not see that it
/// was cancelled, and it could not borrow the certificate file and the
/// passphrase, so both would need a second copy.
final class OwnThread: TaskExecutor {
    static let shared = OwnThread()

    private static let threadName = "zeovpn-certificate-check"

    /// Whether the calling thread is one that this executor started.
    static var isCurrent: Bool { Thread.current.name == threadName }

    func enqueue(_ job: consuming ExecutorJob) {
        let job = UnownedJob(job)
        let executor = asUnownedTaskExecutor()
        let thread = Thread { job.runSynchronously(on: executor) }
        thread.name = Self.threadName
        thread.start()
    }
}

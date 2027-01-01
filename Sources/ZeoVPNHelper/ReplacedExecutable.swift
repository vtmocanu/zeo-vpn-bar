import Darwin

/// One look at the file at a path.
struct ExecutableFileState: Equatable, Sendable {
    let device: Int32
    let inode: UInt64
    let size: Int64
    let modifiedSeconds: Int
    let modifiedNanoseconds: Int
    /// The file system sets this one itself, also when a file is moved.
    let changedSeconds: Int
    let changedNanoseconds: Int

    /// Nil when nothing is there, when it is not a regular file, or when it
    /// cannot be read. A link at the path itself is not followed.
    static func read(_ path: String) -> ExecutableFileState? {
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        return ExecutableFileState(device: info.st_dev, inode: info.st_ino, size: info.st_size,
            modifiedSeconds: info.st_mtimespec.tv_sec, modifiedNanoseconds: info.st_mtimespec.tv_nsec,
            changedSeconds: info.st_ctimespec.tv_sec, changedNanoseconds: info.st_ctimespec.tv_nsec)
    }

    func isSameFile(as other: ExecutableFileState) -> Bool { device == other.device && inode == other.inode }
}

/// Whether another file has taken the place of the running program's own.
///
/// This only times a restart. It is no statement about who wrote the new
/// file, so nothing may trust the file because of it. Bytes changed inside the
/// same file, and a replacement before the first look, are not noticed.
struct ReplacedExecutable: Sendable {
    /// Another file, and the wait it has passed. A new wait makes it void.
    struct Replacement: Equatable, Sendable {
        let file: ExecutableFileState
        fileprivate let since: ContinuousClock.Instant
    }

    enum Look: Equatable, Sendable {
        /// The program's own file is there.
        case original
        /// No file is there. An update can take the old app away first.
        case missing
        /// Another file is there, but it has not stayed the same for long enough.
        case settling
        case replaced(Replacement)
    }

    private let path: String
    private let settleTime: Duration
    private let original: ExecutableFileState
    private var candidate: Replacement?

    /// Nil when the program's own file cannot be read at the start; a later
    /// file could then not be told apart from it.
    init?(path: String, settleTime: Duration) {
        guard let original = ExecutableFileState.read(path) else { return nil }
        self.path = path
        self.settleTime = settleTime
        self.original = original
    }

    mutating func look(now: ContinuousClock.Instant) -> Look {
        guard let current = ExecutableFileState.read(path) else {
            candidate = nil
            return .missing
        }
        // A running program keeps its file's inode in use, also once it is deleted.
        if current.isSameFile(as: original) {
            candidate = nil
            return .original
        }
        guard let candidate, candidate.file == current else {
            candidate = Replacement(file: current, since: now)
            return .settling
        }
        return now - candidate.since >= settleTime ? .replaced(candidate) : .settling
    }

    /// One more read right before the end: the file is there, has not
    /// changed since, and no later look has started its wait again.
    func isStillReplaced(by replacement: Replacement) -> Bool {
        candidate == replacement && ExecutableFileState.read(path) == replacement.file
    }
}

import Darwin
import Foundation

/// One folder for everything that a test process writes. It is removed when
/// the process ends. A process that was killed cannot do that, so the next
/// one removes what it left.
///
/// Tests write below `run`, never directly into the temporary folder:
/// Scripts/check-test-folders.py refuses that.
public enum TestFolders {
    /// Holds the folders of all test processes of this user.
    static let parentName = "zeo-tests"

    /// This process's folder, `<process ID>-<run>-<random>`. The last part is
    /// this process's own, so no path is used twice, and a folder whose
    /// process is gone cannot be one that a new process just made.
    /// check-test-folders.py sets the run, to find the folders of its own run.
    /// The name is short: the path of a socket has room for 103 characters.
    public static let run: URL = {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(parentName, isDirectory: true)
        let run = ProcessInfo.processInfo.environment["ZEO_TEST_RUN"] ?? "000000"
        let folder = parent.appendingPathComponent("\(getpid())-\(run)-" + UUID().uuidString.prefix(6).lowercased(), isDirectory: true)
        guard owner(of: folder.lastPathComponent) == getpid() else {
            fatalError("ZEO_TEST_RUN is not six hexadecimal digits: \(run)")
        }
        do {
            let ownerOnly: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o700)]
            try? FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false, attributes: ownerOnly)
            guard isPrivateFolder(parent.path) else {
                fatalError("not a private folder of this user: \(parent.path)")
            }
            removeLeftOvers(in: parent)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: ownerOnly)
        } catch {
            fatalError("no folder for this test process: \(error)")
        }
        atexit {
            // A forked child that calls exit() must not take its parent's folder.
            guard TestFolders.owner(of: TestFolders.run.lastPathComponent) == getpid() else { return }
            TestFolders.remove(TestFolders.run)
        }
        return folder
    }()

    /// Removes the folders of processes that no longer run, and any with this
    /// process's own ID, which an earlier process left. A process ID in use
    /// again keeps an old folder until a later run.
    static func removeLeftOvers(in parent: URL) {
        for name in (try? FileManager.default.contentsOfDirectory(atPath: parent.path)) ?? [] {
            guard let process = Self.owner(of: name), process == getpid() || !isRunning(process) else { continue }
            remove(parent.appendingPathComponent(name))
        }
    }

    /// The process ID in the name of a folder made here; nil for any other name.
    static func owner(of name: String) -> pid_t? {
        guard let match = name.wholeMatch(of: /([1-9][0-9]*)-[0-9a-f]{6}-[0-9a-f]{6}/) else { return nil }
        return pid_t(match.1)
    }

    /// A folder, not a link to one, that only this user can open.
    static func isPrivateFolder(_ path: String) -> Bool {
        var status = stat()
        return lstat(path, &status) == 0 && status.st_mode & S_IFMT == S_IFDIR
            && status.st_uid == getuid() && status.st_mode & 0o077 == 0
    }

    /// Only "no such process" proves that a process is gone.
    private static func isRunning(_ process: pid_t) -> Bool {
        kill(process, 0) == 0 || errno != ESRCH
    }

    /// Removes a folder, also when a test left a folder in it that its owner
    /// may not change. A write that is still going on can put a file back, so
    /// it tries again for up to a quarter of a second.
    static func remove(_ folder: URL) {
        for attempt in 0..<6 {
            if attempt > 0 { usleep(50_000) }
            if (try? FileManager.default.removeItem(at: folder)) != nil { return }
            var status = stat()
            if lstat(folder.path, &status) != 0, errno == ENOENT { return }
            openFolders(folder)
        }
    }

    /// Lets the owner change a folder and every folder below it. It goes from
    /// one open folder to the next, so no link can lead it elsewhere.
    private static func openFolders(_ folder: URL) {
        let parent = open(folder.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { return }
        defer { close(parent) }
        openFolder(folder.lastPathComponent, in: parent)
    }

    private static func openFolder(_ name: String, in parent: Int32) {
        var status = stat()
        guard fstatat(parent, name, &status, AT_SYMLINK_NOFOLLOW) == 0, status.st_mode & S_IFMT == S_IFDIR,
              fchmodat(parent, name, 0o700, AT_SYMLINK_NOFOLLOW) == 0
        else { return }
        let folder = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        // The listing owns the descriptor and closes it.
        guard folder >= 0, let listing = fdopendir(folder) else { return }
        defer { closedir(listing) }
        while let entry = readdir(listing) {
            let child = withUnsafeBytes(of: &entry.pointee.d_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if child != ".", child != ".." { openFolder(child, in: folder) }
        }
    }
}

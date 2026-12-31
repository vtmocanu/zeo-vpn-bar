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
        let folder = parent.appendingPathComponent("\(getpid())-\(run)-" + UUID().uuidString.suffix(12).lowercased(), isDirectory: true)
        guard owner(of: folder.lastPathComponent) == getpid() else {
            fatalError("ZEO_TEST_RUN is not six hexadecimal digits: \(run)")
        }
        do {
            let ownerOnly: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o700)]
            try? FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false, attributes: ownerOnly)
            guard removeLeftOvers(in: parent) else {
                fatalError("not a private folder of this user: \(parent.path)")
            }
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
    /// again keeps an old folder until a later run. False, and nothing is
    /// removed, if `parent` is not a private folder of this user.
    static func removeLeftOvers(in parent: URL) -> Bool {
        withPrivateFolder(parent) { parent in
            for name in names(in: parent) {
                guard let process = owner(of: name), process == getpid() || !isRunning(process) else { continue }
                remove(name, in: parent)
            }
        }
    }

    /// The process ID in the name of a folder made here; nil for any other name.
    static func owner(of name: String) -> pid_t? {
        guard let match = name.wholeMatch(of: /([1-9][0-9]*)-[0-9a-f]{6}-[0-9a-f]{12}/) else { return nil }
        return pid_t(match.1)
    }

    /// Only "no such process" proves that a process is gone.
    private static func isRunning(_ process: pid_t) -> Bool {
        kill(process, 0) == 0 || errno != ESRCH
    }

    /// Removes a folder of `run`'s parent. A write that is still going on can
    /// put a file back, so it tries again for up to a quarter of a second.
    static func remove(_ folder: URL) {
        _ = withPrivateFolder(folder.deletingLastPathComponent()) { parent in
            for attempt in 0..<6 {
                if attempt > 0 { usleep(50_000) }
                if remove(folder.lastPathComponent, in: parent) { return }
            }
        }
    }

    // Everything below goes from one open folder to the next, so no link can
    // lead it out of the parent.

    /// Opens a folder, not a link to one, that only this user can open.
    private static func withPrivateFolder(_ url: URL, _ body: (Int32) -> Void) -> Bool {
        let folder = open(url.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard folder >= 0 else { return false }
        defer { close(folder) }
        var status = stat()
        guard fstat(folder, &status) == 0, status.st_uid == getuid(), status.st_mode & 0o077 == 0 else { return false }
        body(folder)
        return true
    }

    /// Removes an entry with everything in it, also a folder that a test
    /// closed to its owner. Of a link only the link goes. True when it is gone.
    @discardableResult
    private static func remove(_ name: String, in parent: Int32) -> Bool {
        var status = stat()
        guard fstatat(parent, name, &status, AT_SYMLINK_NOFOLLOW) == 0 else { return errno == ENOENT }
        guard status.st_mode & S_IFMT == S_IFDIR else { return unlinkat(parent, name, 0) == 0 }
        _ = fchmodat(parent, name, 0o700, AT_SYMLINK_NOFOLLOW)
        let folder = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard folder >= 0 else { return false }
        for child in names(in: folder) { remove(child, in: folder) }
        close(folder)
        return unlinkat(parent, name, AT_REMOVEDIR) == 0
    }

    private static func names(in folder: Int32) -> [String] {
        // The listing closes the descriptor it reads, so it gets one of its own.
        let copy = openat(folder, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard copy >= 0 else { return [] }
        guard let listing = fdopendir(copy) else { close(copy); return [] }
        defer { closedir(listing) }
        var names: [String] = []
        while let entry = readdir(listing) {
            let name = withUnsafeBytes(of: &entry.pointee.d_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            if name != ".", name != ".." { names.append(name) }
        }
        return names
    }
}

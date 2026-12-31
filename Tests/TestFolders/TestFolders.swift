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

    /// This process's folder, `<process ID>-<run>`. check-test-folders.py sets
    /// the run, so that it finds the folders of its own run; without it, it is
    /// random. So no name is used twice, and a folder whose process is gone
    /// cannot be one that a new process just made. It is short, because the
    /// path of a socket has room for 103 characters.
    public static let run: URL = {
        let parent = FileManager.default.temporaryDirectory.appendingPathComponent(parentName, isDirectory: true)
        let name = ProcessInfo.processInfo.environment["ZEO_TEST_RUN"] ?? String(UUID().uuidString.prefix(6))
        let folder = parent.appendingPathComponent("\(getpid())-" + name, isDirectory: true)
        do {
            let ownerOnly: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o700)]
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true, attributes: ownerOnly)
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

    /// The process ID at the start of a folder's name; nil for any other name.
    static func owner(of name: String) -> pid_t? {
        guard let digits = name.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false).first,
              !digits.isEmpty, digits.allSatisfy({ $0.isASCII && $0.isNumber }),
              let owner = pid_t(digits), owner > 0
        else { return nil }
        return owner
    }

    private static func isRunning(_ process: pid_t) -> Bool {
        kill(process, 0) == 0 || errno == EPERM
    }

    /// Removes a folder, also when a test left a folder in it that its owner
    /// may not change.
    static func remove(_ folder: URL) {
        let files = FileManager.default
        if (try? files.removeItem(at: folder)) != nil { return }
        openFolders(folder.path)
        try? files.removeItem(at: folder)
    }

    /// Lets the owner change every folder below `path`, and follows no link.
    private static func openFolders(_ path: String) {
        var status = stat()
        guard lstat(path, &status) == 0, status.st_mode & S_IFMT == S_IFDIR else { return }
        _ = chmod(path, 0o700)
        for name in (try? FileManager.default.contentsOfDirectory(atPath: path)) ?? [] {
            openFolders(path + "/" + name)
        }
    }
}

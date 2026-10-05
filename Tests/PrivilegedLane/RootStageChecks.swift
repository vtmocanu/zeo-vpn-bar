#if DEBUG
import Darwin
import Foundation
import RunnerTrust

func verifyRootStagedGeneration(_ path: String, root: String) throws {
    let prefix = root + "/runners/" + RunnerCodeIdentity.runnerIdentifier + "."
    guard path.hasPrefix(prefix) else { throw RootJourneyFailure.runnerIdentity }
    let suffix = path.dropFirst(prefix.count)
    guard suffix.utf8.count == 16, suffix.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
        throw RootJourneyFailure.runnerIdentity
    }
    let parts = path.split(separator: "/")
    var component = ""
    for (offset, part) in parts.enumerated() {
        component += "/" + part
        var info = stat()
        guard lstat(component, &info) == 0, info.st_uid == 0 else { throw RootJourneyFailure.runnerIdentity }
        let mode = info.st_mode & 0o7777
        if offset == parts.count - 1 {
            guard info.st_mode & S_IFMT == S_IFREG, mode == 0o555, info.st_gid == 0 else { throw RootJourneyFailure.runnerIdentity }
        } else {
            guard info.st_mode & S_IFMT == S_IFDIR, mode & 0o022 == 0, mode & 0o001 != 0 else {
                throw RootJourneyFailure.runnerIdentity
            }
            if component == root + "/runners", mode != 0o755 { throw RootJourneyFailure.runnerIdentity }
        }
    }
}
#endif

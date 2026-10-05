#if DEBUG
import Darwin
import Foundation

func fileControls() throws {
    let temporary = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-lane-files-\(UUID())")
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: temporary) }
    guard let canonical = realpath(temporary.path, nil) else { throw LaneFileFailure.open }
    let base = String(cString: canonical)
    free(canonical)
    let owned = base + "/owned"
    guard mkdir(owned, 0o700) == 0 else { throw LaneFileFailure.open }
    let outside = base + "/outside"
    let outsideBytes = Data("outside-must-survive".utf8)
    try outsideBytes.write(to: URL(fileURLWithPath: outside))
    let inputPath = owned + "/input"
    let body = Data((0..<150_000).map { UInt8(truncatingIfNeeded: $0) })
    try body.write(to: URL(fileURLWithPath: inputPath))
    guard chmod(inputPath, 0o700) == 0 else { throw LaneFileFailure.open }
    let input = try LaneFiles.openExecutable(inputPath, invokingUID: getuid())
    defer { Darwin.close(input) }
    let outputPath = owned + "/copy"
    let output = Darwin.open(outputPath, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o700)
    guard output >= 0 else { throw LaneFileFailure.open }
    defer { Darwin.close(output) }
    let digest = try LaneFiles.digest(input)
    try LaneFiles.copy(from: input, to: output)
    guard try LaneFiles.digest(output) == digest, try Data(contentsOf: URL(fileURLWithPath: outputPath)) == body else {
        throw LaneFileFailure.copy
    }
    // Mutate the real file after the capture; the hash must now disagree.
    guard lseek(output, 0, SEEK_SET) == 0 else { throw LaneFileFailure.open }
    var changed: UInt8 = 255
    guard Darwin.write(output, &changed, 1) == 1, try LaneFiles.digest(output) != digest else { throw LaneFileFailure.changed }
    let link = owned + "/outside-link"
    guard symlink(outside, link) == 0 else { throw LaneFileFailure.open }
    do { _ = try LaneFiles.openExecutable(link, invokingUID: getuid()); throw LaneFileFailure.changed }
    catch LaneFileFailure.open {}
    let externalDirectory = base + "/external-directory"
    guard mkdir(externalDirectory, 0o700) == 0,
          symlink(externalDirectory, owned + "/directory-link") == 0 else { throw LaneFileFailure.open }
    let nested = owned + "/nested"
    guard mkdir(nested, 0o700) == 0 else { throw LaneFileFailure.open }
    try Data([1]).write(to: URL(fileURLWithPath: nested + "/file"))
    let root = Darwin.open(owned, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
    guard root >= 0 else { throw LaneFileFailure.open }
    defer { Darwin.close(root) }
    try LaneFiles.emptyDirectory(root)
    guard try FileManager.default.contentsOfDirectory(atPath: owned).isEmpty,
          try Data(contentsOf: URL(fileURLWithPath: outside)) == outsideBytes,
          FileManager.default.fileExists(atPath: externalDirectory) else { throw LaneFileFailure.cleanup }
    try LaneFiles.emptyDirectory(root)
}
#endif

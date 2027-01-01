import Darwin
import Foundation

/// The layouts of a private folder with one record that the helper's reader
/// (in the lease store) must read alike for every kind of record it has, and
/// the broker's reader (in its record store) too (PRD #4 M3 D2c-3). Each test
/// target maps its own reader's result to `Outcome` and runs every case.
/// Unprivileged: the expected owner is the test user, so a wrong owner is out
/// of reach here and each target tests it its own way.
public enum FixtureRecordFileCase: String, CaseIterable, Sendable {
    case missingDirectory
    case missingFile
    case validRecord
    case directorySymlink
    case directoryIsAFile
    case directoryOpenToGroup
    case directoryOpenToOthers
    case fileSymlink
    case fileIsAFIFO
    case fileIsADirectory
    case fileReadableByGroup
    case fileReadOnly
    case fileExecutable
    case secondHardLink
    case oversize

    public enum Outcome: Equatable, Sendable {
        case absent
        case bytes
        case wrongType
        case wrongMode
        case linked
        case tooLarge
    }

    public var expected: Outcome {
        switch self {
        case .missingDirectory, .missingFile: return .absent
        case .validRecord: return .bytes
        case .directorySymlink, .directoryIsAFile, .fileSymlink, .fileIsAFIFO, .fileIsADirectory: return .wrongType
        case .directoryOpenToGroup, .directoryOpenToOthers, .fileReadableByGroup, .fileReadOnly, .fileExecutable: return .wrongMode
        case .secondHardLink: return .linked
        case .oversize: return .tooLarge
        }
    }

    /// A well-formed record; the readers return bytes and never parse them.
    public static let recordText = "{\"version\":2,\"expiresAt\":1800000600,\"owner\":{\"runID\":\"0000feed-0000-4000-8000-0000000000d2\","
        + "\"pid\":4242,\"startSeconds\":1700000000,\"startMicroseconds\":7},\"entries\":[{\"profileID\":"
        + "\"6f9619ff-8b86-4011-b42d-00c04fc964ff\",\"endpoint\":{\"host\":\"gateway-a.test\",\"port\":8443},\"serverPin\":"
        + "\"pin-sha256:\(String(repeating: "A", count: 43))=\",\"servers\":[\"192.0.2.53\"],\"domains\":[\"corp.test\"],"
        + "\"unusedPartners\":[\"192.0.2.52\"]}]}"

    public static let recordName = "activation.json"
    /// One byte past the activation file's bound (4096).
    public static let oversizeBytes = 4097

    public struct LayoutFailure: Error, CustomStringConvertible {
        public let description: String
    }

    /// Lays the case out at `directory`, the folder's path, which must not
    /// exist yet, for a record `name` whose reader refuses `oversize` bytes.
    public func lay(at directory: String, name: String = Self.recordName, oversize: Int = Self.oversizeBytes) throws {
        let record = directory + "/" + name
        switch self {
        case .missingDirectory:
            return
        case .missingFile:
            try Self.check(mkdir(directory, 0o700), "mkdir")
        case .validRecord:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o600)
        case .directorySymlink:
            try Self.write(directory + "-real", name, Data(Self.recordText.utf8), mode: 0o600)
            try Self.check(symlink(directory + "-real", directory), "symlink")
        case .directoryIsAFile:
            guard FileManager.default.createFile(atPath: directory, contents: Data()) else { throw LayoutFailure(description: "create") }
        case .directoryOpenToGroup:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o600)
            try Self.check(chmod(directory, 0o750), "chmod")
        case .directoryOpenToOthers:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o600)
            try Self.check(chmod(directory, 0o701), "chmod")
        case .fileSymlink:
            try Self.check(mkdir(directory, 0o700), "mkdir")
            try Self.writeFile(directory + "/real.json", Data(Self.recordText.utf8), mode: 0o600)
            try Self.check(symlink(directory + "/real.json", record), "symlink")
        case .fileIsAFIFO:
            try Self.check(mkdir(directory, 0o700), "mkdir")
            try Self.check(mkfifo(record, 0o600), "mkfifo")
        case .fileIsADirectory:
            try Self.check(mkdir(directory, 0o700), "mkdir")
            try Self.check(mkdir(record, 0o700), "mkdir")
        case .fileReadableByGroup:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o640)
        case .fileReadOnly:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o400)
        case .fileExecutable:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o700)
        case .secondHardLink:
            try Self.write(directory, name, Data(Self.recordText.utf8), mode: 0o600)
            try Self.check(link(record, directory + "/second.json"), "link")
        case .oversize:
            try Self.write(directory, name, Data(repeating: UInt8(ascii: " "), count: oversize), mode: 0o600)
        }
    }

    private static func write(_ directory: String, _ name: String, _ bytes: Data, mode: mode_t) throws {
        try check(mkdir(directory, 0o700), "mkdir")
        try writeFile(directory + "/" + name, bytes, mode: mode)
    }

    private static func writeFile(_ path: String, _ bytes: Data, mode: mode_t) throws {
        guard FileManager.default.createFile(atPath: path, contents: bytes) else { throw LayoutFailure(description: "create \(path)") }
        try check(chmod(path, mode), "chmod")
    }

    private static func check(_ result: Int32, _ what: String) throws {
        guard result == 0 else { throw LayoutFailure(description: "\(what) errno \(errno)") }
    }
}

import CryptoKit
import Darwin
import Foundation
import SessionBrokerCore
import Testing

@Suite(.timeLimit(.minutes(1))) final class FileDigestTests {
    let directory: URL

    init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("broker-digest-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    deinit { try? FileManager.default.removeItem(at: directory) }

    private func write(_ name: String, _ data: Data) throws -> (String, ManifestEntry) {
        let url = directory.appendingPathComponent(name)
        try data.write(to: url)
        let hex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return (url.path, ManifestEntry(path: url.path, size: data.count, sha256: hex))
    }

    @Test func acceptsAMatchingFileAcrossChunks() throws {
        // Larger than one read chunk, and not a multiple of it.
        let data = Data((0..<(200 * 1024 + 7)).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        let (path, entry) = try write("lane", data)
        try FileDigest.verify(path: path, against: entry)
    }

    @Test func refusesASizeMismatch() throws {
        let (path, entry) = try write("lane", Data("abc".utf8))
        let wrong = ManifestEntry(path: path, size: 4, sha256: entry.sha256)
        #expect(throws: FileDigest.Failure.sizeMismatch(expected: 4, actual: 3)) {
            try FileDigest.verify(path: path, against: wrong)
        }
    }

    @Test func refusesADigestMismatch() throws {
        let (path, entry) = try write("lane", Data("abc".utf8))
        // Swap the content after the manifest was written, keeping the size.
        try Data("abd".utf8).write(to: URL(fileURLWithPath: path))
        #expect(throws: FileDigest.Failure.digestMismatch) { try FileDigest.verify(path: path, against: entry) }
    }

    @Test func refusesASymlink() throws {
        let (path, entry) = try write("lane", Data("abc".utf8))
        let link = directory.appendingPathComponent("link").path
        #expect(symlink(path, link) == 0)
        #expect(throws: FileDigest.Failure.open(ELOOP)) { try FileDigest.verify(path: link, against: entry) }
    }

    @Test func refusesADirectoryAndAMissingFile() throws {
        let entry = ManifestEntry(path: directory.path, size: 1, sha256: String(repeating: "0", count: 64))
        #expect(throws: FileDigest.Failure.notRegularFile) { try FileDigest.verify(path: directory.path, against: entry) }
        #expect(throws: FileDigest.Failure.open(ENOENT)) {
            try FileDigest.verify(path: directory.appendingPathComponent("none").path, against: entry)
        }
    }

    @Test func refusesAFIFOWithNoWriterPromptly() throws {
        let fifo = directory.appendingPathComponent("fifo").path
        #expect(mkfifo(fifo, 0o600) == 0)
        let entry = ManifestEntry(path: fifo, size: 1, sha256: String(repeating: "0", count: 64))
        // A blocking open would wait for a writer forever.
        let start = ContinuousClock.now
        #expect(throws: FileDigest.Failure.notRegularFile) { try FileDigest.verify(path: fifo, against: entry) }
        #expect(ContinuousClock.now - start < .seconds(5))
    }

    @Test func hashIsBoundedByTheLimit() throws {
        let (path, _) = try write("lane", Data(repeating: 7, count: 100))
        let fd = open(path, O_RDONLY)
        #expect(fd >= 0)
        defer { close(fd) }
        let (hex, count) = try FileDigest.sha256(descriptor: fd, limit: 10)
        #expect(count == 10)
        #expect(hex == SHA256.hash(data: Data(repeating: 7, count: 10)).map { String(format: "%02x", $0) }.joined())
    }
}

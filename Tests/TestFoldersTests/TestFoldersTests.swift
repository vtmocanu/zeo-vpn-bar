import Darwin
import Foundation
import Testing
@testable import TestFolders

@Suite("One folder for each test process")
struct TestFoldersTests {
    private let files = FileManager.default

    /// A parent of its own, so that no other test process's folder is touched.
    private func makeParent() throws -> URL {
        let url = TestFolders.run.appendingPathComponent("parent-" + UUID().uuidString)
        try files.createDirectory(at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return url
    }

    private func folder(_ name: String, in parent: URL) throws -> URL {
        let url = parent.appendingPathComponent(name)
        try files.createDirectory(at: url.appendingPathComponent("test"), withIntermediateDirectories: true)
        try Data("x".utf8).write(to: url.appendingPathComponent("test/file"))
        return url
    }

    /// The ID of a process that has ended and was collected.
    private func endedProcess() throws -> pid_t {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try process.run()
        process.waitUntilExit()
        return process.processIdentifier
    }

    @Test("this process's folder belongs to it and only its user can open it")
    func ownFolder() throws {
        let run = TestFolders.run
        #expect(TestFolders.owner(of: run.lastPathComponent) == getpid())
        #expect(run.deletingLastPathComponent().lastPathComponent == TestFolders.parentName)
        #expect(try files.attributesOfItem(atPath: run.path)[.posixPermissions] as? Int == 0o700)
    }

    @Test("a killed run's folder goes, a running one's and a stranger's stay")
    func leftOvers() throws {
        let parent = try makeParent(), ended = try endedProcess()
        let gone = try [folder("\(ended)-000000-0a1b2c3d4e5f", in: parent), folder("\(getpid())-000000-0a1b2c3d4e5f", in: parent)]
        // Process 1 always runs and belongs to another user.
        let kept = try [folder("1-000000-0a1b2c3d4e5f", in: parent), folder("\(getppid())-000000-0a1b2c3d4e5f", in: parent),
                       folder("notes", in: parent), folder("\(ended)", in: parent), folder("\(ended)-notes", in: parent)]
        // A link with a name of ours goes, what it points to stays.
        let link = parent.appendingPathComponent("\(ended)-000000-ffffffffffff")
        try files.createSymbolicLink(at: link, withDestinationURL: parent.appendingPathComponent("notes"))
        #expect(TestFolders.removeLeftOvers(in: parent))
        #expect((try? files.destinationOfSymbolicLink(atPath: link.path)) == nil)
        for url in gone { #expect(!files.fileExists(atPath: url.path), "\(url.lastPathComponent)") }
        for url in kept { #expect(files.fileExists(atPath: url.appendingPathComponent("test/file").path), "\(url.lastPathComponent)") }
    }

    @Test("a folder that a test closed is removed too, and what a link points to stays as it is")
    func closedFolder() throws {
        let parent = try makeParent(), target = try folder("target", in: parent), closed = try folder("closed", in: parent)
        #expect(chmod(target.path, 0o500) == 0)
        try files.createSymbolicLink(at: closed.appendingPathComponent("test/link"), withDestinationURL: target)
        #expect(chmod(closed.appendingPathComponent("test").path, 0) == 0)
        TestFolders.remove(closed)
        #expect(!files.fileExists(atPath: closed.path))
        #expect(files.fileExists(atPath: target.appendingPathComponent("test/file").path))
        #expect(try files.attributesOfItem(atPath: target.path)[.posixPermissions] as? Int == 0o500)
    }

    @Test("nothing is removed below a link or below a folder that others can open")
    func privateParent() throws {
        let parent = try makeParent(), link = parent.appendingPathComponent("link"), target = parent.appendingPathComponent("target")
        let left = try folder("\(endedProcess())-000000-0a1b2c3d4e5f", in: target)
        try files.createSymbolicLink(at: link, withDestinationURL: target)
        #expect(chmod(target.path, 0o700) == 0 && !TestFolders.removeLeftOvers(in: link))
        #expect(chmod(target.path, 0o750) == 0 && !TestFolders.removeLeftOvers(in: target))
        #expect(!TestFolders.removeLeftOvers(in: parent.appendingPathComponent("missing")))
        #expect(files.fileExists(atPath: left.appendingPathComponent("test/file").path))
        #expect(chmod(target.path, 0o700) == 0 && TestFolders.removeLeftOvers(in: target))
        #expect(!files.fileExists(atPath: left.path))
    }

    @Test("only a name made here has an owner", arguments: [
        ("12-000000-0a1b2c3d4e5f", 12), ("", nil), ("12", nil), ("12-34", nil), ("12-000000", nil), ("0-000000-0a1b2c3d4e5f", nil),
        ("-12-000000-0a1b2c3d4e5f", nil), ("12-000000-0A1B2C3D4E5F", nil), ("12-000000-0a1b2c3d4e5f-1", nil), ("99999999999-000000-0a1b2c3d4e5f", nil),
    ] as [(String, pid_t?)])
    func owner(name: String, expected: pid_t?) {
        #expect(TestFolders.owner(of: name) == expected)
    }
}

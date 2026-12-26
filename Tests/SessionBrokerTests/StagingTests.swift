import CryptoKit
import Darwin
import Foundation
import RunnerTrust
import SessionBrokerCore
@testable import SessionBrokerRuntime
import Testing

/// A temporary tree owned by the test user: `root/build` holds the "build
/// products", `root/m9` is the staging parent.
final class StagingFixture {
    let root: URL
    let build: URL
    var parentPath: String { root.appendingPathComponent("m9").path }
    /// The products are not programs: by default each counts as signed under its own name.
    var signingIdentifiers: @Sendable (String) -> [String]? = { [($0 as NSString).lastPathComponent] }
    var policy: StagingPolicy {
        StagingPolicy(parent: parentPath, ancestors: [root.path], owner: getuid(), group: getgid(), signingIdentifiers: signingIdentifiers)
    }
    private(set) var entries: [String: (String, Int, String)] = [:]

    init() throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("broker-staging-\(UUID().uuidString)")
        build = root.appendingPathComponent("build")
        try FileManager.default.createDirectory(at: build, withIntermediateDirectories: true)
        #expect(chmod(root.path, 0o755) == 0)
        for (index, file) in SessionFile.allCases.enumerated() {
            try product(file, Data((0..<(1_000 + index * 77_000)).map { UInt8(truncatingIfNeeded: $0 &* (index + 3)) }))
        }
    }

    deinit {
        // Staged files are 0555 and directories 0755: make them removable.
        if let walker = FileManager.default.enumerator(atPath: root.path) {
            for case let relative as String in walker { chmod(root.appendingPathComponent(relative).path, 0o700) }
        }
        try? FileManager.default.removeItem(at: root)
    }

    func product(_ file: SessionFile, _ data: Data) throws {
        let url = build.appendingPathComponent(file.rawValue)
        try data.write(to: url)
        entries[file.rawValue] = (url.path, data.count, SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined())
    }

    func manifestBytes(overriding: [String: (String, Int, String)] = [:]) -> [UInt8] {
        let merged = entries.merging(overriding) { $1 }
        let files = merged.sorted { $0.key < $1.key }
            .map { #""\#($0.key)":{"path":"\#($0.value.0)","size":\#($0.value.1),"sha256":"\#($0.value.2)"}"# }
            .joined(separator: ",")
        let sha = String(repeating: "b", count: 40)
        return Array(#"{"version":1,"sha":"\#(sha)","phases":"root,helper","lanes":["root-cases"],"files":{\#(files)}}"#.utf8)
    }

    func stage(_ bytes: [UInt8]? = nil) throws -> (StagingParent, SessionStaging) {
        let bytes = bytes ?? manifestBytes()
        let parent = try StagingParent(policy: policy)
        return (parent, try SessionStaging.create(parent: parent, manifestBytes: bytes))
    }

    func parentEntries() throws -> [String] { try FileManager.default.contentsOfDirectory(atPath: parentPath).sorted() }

    func mode(_ path: String) -> mode_t {
        var info = stat()
        #expect(lstat(path, &info) == 0)
        return info.st_mode & 0o7777
    }
}

@Suite(.timeLimit(.minutes(1))) struct StagingTests {
    @Test func stagesExactlyTheManifestFiles() throws {
        let fixture = try StagingFixture()
        let (_, staging) = try fixture.stage()
        #expect(staging.name.hasPrefix("session."))
        #expect(staging.path == fixture.parentPath + "/" + staging.name)
        let names = try FileManager.default.contentsOfDirectory(atPath: staging.path).sorted()
        #expect(names == (SessionFile.allCases.map(\.rawValue) + ["logs", "manifest.json", "work"]).sorted())
        #expect(fixture.mode(staging.path) == 0o755)
        #expect(fixture.mode(fixture.parentPath) == 0o755)
        for file in SessionFile.allCases { #expect(fixture.mode(staging.path + "/" + file.rawValue) == 0o555) }
        #expect(fixture.mode(staging.path + "/manifest.json") == 0o444)
        #expect(fixture.mode(staging.workPath) == 0o700)
        #expect(fixture.mode(staging.logsPath) == 0o700)
        #expect(staging.brokerPath == staging.path + "/ZeoVPNSessionBroker")
        try staging.verify()
    }

    @Test func aSourceThatDiffersFromTheManifestIsRefusedAndNothingIsLeft() throws {
        let fixture = try StagingFixture()
        let lane = fixture.entries[SessionFile.lane.rawValue]!
        // Same size, different content: the destination digest refuses it.
        try fixture.product(.lane, Data(repeating: 1, count: lane.1))
        let bytes = fixture.manifestBytes(overriding: [SessionFile.lane.rawValue: lane])
        #expect(throws: StagingFailure.self) { try fixture.stage(bytes) }
        #expect(try fixture.parentEntries() == [])
        // Wrong size is refused at the source.
        let wrongSize = fixture.manifestBytes(overriding: [SessionFile.lane.rawValue: (lane.0, lane.1 + 1, lane.2)])
        #expect(throws: StagingFailure.source(.lane, "size \(lane.1)")) { try fixture.stage(wrongSize) }
        #expect(try fixture.parentEntries() == [])
    }

    @Test func aSymlinkOrFIFOSourceIsRefused() throws {
        let fixture = try StagingFixture()
        let lane = fixture.entries[SessionFile.lane.rawValue]!
        let link = fixture.build.appendingPathComponent("link").path
        #expect(symlink(lane.0, link) == 0)
        #expect(throws: StagingFailure.source(.lane, "open errno \(ELOOP)")) {
            try fixture.stage(fixture.manifestBytes(overriding: [SessionFile.lane.rawValue: (link, lane.1, lane.2)]))
        }
        let fifo = fixture.build.appendingPathComponent("fifo").path
        #expect(mkfifo(fifo, 0o600) == 0)
        #expect(throws: StagingFailure.source(.lane, "not a regular file")) {
            try fixture.stage(fixture.manifestBytes(overriding: [SessionFile.lane.rawValue: (fifo, lane.1, lane.2)]))
        }
        #expect(try fixture.parentEntries() == [])
    }

    @Test func aStagedFileSwappedAfterStagingIsRefusedAtReverification() throws {
        let fixture = try StagingFixture()
        let (_, staging) = try fixture.stage()
        let path = staging.path + "/" + SessionFile.fixture.rawValue
        let size = fixture.entries[SessionFile.fixture.rawValue]!.1
        #expect(chmod(path, 0o755) == 0)
        try Data(repeating: 9, count: size).write(to: URL(fileURLWithPath: path))
        #expect(chmod(path, 0o555) == 0)
        #expect(throws: StagingFailure.self) { try staging.verify() }
        #expect(throws: StagingFailure.self) { _ = try staging.makeLaneCopy(for: LaneAllowlist.rootCases) }
    }

    @Test func extraEntriesLinksAndModesAreRefused() throws {
        let fixture = try StagingFixture()
        do {
            let (_, staging) = try fixture.stage()
            #expect(FileManager.default.createFile(atPath: staging.path + "/extra", contents: Data()))
            #expect(throws: StagingFailure.self) { try staging.verify() }
        }
        do {
            let (_, staging) = try fixture.stage()
            let target = staging.path + "/" + SessionFile.runner.rawValue
            #expect(link(target, staging.workPath + "/second-link") == 0)
            #expect(throws: StagingFailure.verify(SessionFile.runner.rawValue, "owner, mode, type or links")) { try staging.verify() }
        }
        do {
            let (_, staging) = try fixture.stage()
            #expect(chmod(staging.path + "/" + SessionFile.broker.rawValue, 0o755) == 0)
            #expect(throws: StagingFailure.verify(SessionFile.broker.rawValue, "owner, mode, type or links")) { try staging.verify() }
        }
        do {
            let (_, staging) = try fixture.stage()
            #expect(chmod(staging.path, 0o775) == 0)
            #expect(throws: StagingFailure.verify(staging.name, "directory owner or mode")) { try staging.verify() }
        }
    }

    @Test func reopeningReadsTheStagedManifestAndVerifies() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        let reopened = try SessionStaging.open(parent: parent, name: staging.name, manifestDigest: staging.manifestDigest)
        #expect(reopened.manifest == staging.manifest)
        #expect(reopened.manifestBytes == staging.manifestBytes)
        for bad in ["bin.ABCDEFGHIJKL", "session.ABC", "session.ABCDEFGHIJK/", "session.ABCDEFGHIJ..", "../x", staging.name + "x"] {
            #expect(throws: StagingFailure.invalidName(bad)) {
                _ = try SessionStaging.open(parent: parent, name: bad, manifestDigest: staging.manifestDigest)
            }
        }
        #expect(throws: StagingFailure.manifestFile("digest")) {
            _ = try SessionStaging.open(parent: parent, name: staging.name, manifestDigest: String(repeating: "0", count: 64))
        }
        // A changed staged manifest mode is refused.
        let manifestPath = staging.path + "/manifest.json"
        #expect(chmod(manifestPath, 0o644) == 0)
        #expect(throws: StagingFailure.manifestFile("owner, mode, type or links")) {
            _ = try SessionStaging.open(parent: parent, name: staging.name, manifestDigest: staging.manifestDigest)
        }
    }

    @Test func laneCopiesAreFreshExactAndVerified() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        let first = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
        let second = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
        #expect(first.name != second.name)
        for copy in [first, second] {
            #expect(copy.name.hasPrefix("bin."))
            #expect(copy.name.utf8.count == 4 + 12)
            #expect(copy.executable == copy.path + "/ZeoVPNPrivilegedLane")
            let names = try FileManager.default.contentsOfDirectory(atPath: copy.path).sorted()
            #expect(names == ["ZeoVPNPrivilegedGatewayFixture", "ZeoVPNPrivilegedLane", RunnerCodeIdentity.runnerIdentifier].sorted())
            #expect(fixture.mode(copy.path) == 0o755)
            for name in names { #expect(fixture.mode(copy.path + "/" + name) == 0o555) }
            #expect(try parent.state(of: copy.name) == .present)
        }
        try staging.verify()
        try parent.remove(first.directory)
        #expect(try parent.state(of: first.name) == .absent)
        #expect(try parent.state(of: second.name) == .present)
    }

    @Test func removeEmptiesWithoutFollowingSymlinksAndVerifiesGone() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        let outside = fixture.root.appendingPathComponent("outside")
        try Data("keep".utf8).write(to: outside)
        try FileManager.default.createDirectory(atPath: staging.workPath + "/a/b", withIntermediateDirectories: true)
        try Data("lane output".utf8).write(to: URL(fileURLWithPath: staging.workPath + "/a/b/file"))
        #expect(symlink(outside.path, staging.workPath + "/a/link") == 0)
        #expect(symlink(fixture.root.path, staging.workPath + "/dirlink") == 0)
        let name = staging.name
        try staging.remove()
        #expect(try parent.state(of: name) == .absent)
        #expect(try Data(contentsOf: outside) == Data("keep".utf8))
        #expect(FileManager.default.fileExists(atPath: fixture.build.path))
    }

    @Test func removeRefusesATreeDeeperThanItsBound() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        try FileManager.default.createDirectory(atPath: staging.workPath + "/1/2/3/4/5", withIntermediateDirectories: true)
        #expect(throws: StagingFailure.remove("4", ELOOP)) { try staging.remove() }
        #expect(try parent.state(of: staging.name) == .present)
        // Nothing was deleted: the bundle is whole.
        try staging.verify()
    }

    @Test func theParentIsCreatedOrRefused() throws {
        let fixture = try StagingFixture()
        _ = try StagingParent(policy: fixture.policy)
        #expect(fixture.mode(fixture.parentPath) == 0o755)
        #expect(chmod(fixture.parentPath, 0o775) == 0)
        #expect(throws: StagingFailure.unsafeParent(fixture.parentPath)) { _ = try StagingParent(policy: fixture.policy) }
        #expect(rmdir(fixture.parentPath) == 0)
        let elsewhere = fixture.root.appendingPathComponent("elsewhere")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: false)
        #expect(chmod(elsewhere.path, 0o755) == 0)
        #expect(symlink(elsewhere.path, fixture.parentPath) == 0)
        #expect(throws: StagingFailure.unsafeParent(fixture.parentPath)) { _ = try StagingParent(policy: fixture.policy) }
        #expect(unlink(fixture.parentPath) == 0)
        #expect(chmod(fixture.root.path, 0o775) == 0)
        #expect(throws: StagingFailure.unsafeAncestor(fixture.root.path)) { _ = try StagingParent(policy: fixture.policy) }
        #expect(chmod(fixture.root.path, 0o755) == 0)
        let wrongOwner = StagingPolicy(parent: fixture.parentPath, ancestors: [], owner: getuid() + 1, group: getgid(),
                                       signingIdentifiers: fixture.signingIdentifiers)
        #expect(throws: StagingFailure.self) { _ = try StagingParent(policy: wrongOwner) }
    }

    @Test func createStagesExactlyTheBytesItParsed() throws {
        let fixture = try StagingFixture()
        let bytes = fixture.manifestBytes()
        let (_, staging) = try fixture.stage(bytes)
        #expect(try Array(Data(contentsOf: URL(fileURLWithPath: staging.path + "/manifest.json"))) == bytes)
        #expect(staging.manifestBytes == bytes)
        #expect(staging.manifest == (try SessionManifest.parse(bytes)))
    }

    /// The staged manifest is rewritten with a different itinerary (phases)
    /// or file list, keeping its 0444 mode.
    private func rewriteManifest(_ staging: SessionStaging, _ bytes: [UInt8]) throws {
        let path = staging.path + "/manifest.json"
        #expect(chmod(path, 0o644) == 0)
        try Data(bytes).write(to: URL(fileURLWithPath: path))
        #expect(chmod(path, 0o444) == 0)
    }

    @Test func aConflictingStagedManifestIsRejectedAcrossTheReexec() throws {
        let fixture = try StagingFixture()
        let original = fixture.manifestBytes()
        let allPhases = Array(String(decoding: original, as: UTF8.self)
            .replacingOccurrences(of: #""phases":"root,helper""#, with: #""phases":"all""#).utf8)
        #expect(allPhases != original)
        let laneDigest = fixture.entries[SessionFile.lane.rawValue]!.2
        let otherFiles = Array(String(decoding: original, as: UTF8.self)
            .replacingOccurrences(of: laneDigest, with: String(repeating: "0", count: 64)).utf8)
        #expect(otherFiles != original)
        for conflicting in [allPhases, otherFiles] {
            let (parent, staging) = try fixture.stage(original)
            let digest = staging.manifestDigest
            try rewriteManifest(staging, conflicting)
            // The running broker notices before its next step...
            #expect(throws: StagingFailure.manifestFile("staged copy differs")) { try staging.verify() }
            // ...and the re-executed broker refuses it by digest.
            #expect(throws: StagingFailure.manifestFile("digest")) {
                _ = try SessionStaging.open(parent: parent, name: staging.name, manifestDigest: digest)
            }
        }
    }

    @Test func removalIsConfinedToAValidatedName() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        let sentinel = fixture.root.appendingPathComponent("sentinel")
        try FileManager.default.createDirectory(at: sentinel, withIntermediateDirectories: false)
        try Data("keep".utf8).write(to: sentinel.appendingPathComponent("file"))
        for name in ["../sentinel", "session.ABCDEFGHIJKL/../../sentinel", "sentinel", "/tmp", "", "work"] {
            let forged = OwnedDirectory(name: name, device: staging.directory.device, inode: staging.directory.inode)
            #expect(throws: StagingFailure.invalidName(name)) { try parent.remove(forged) }
            #expect(throws: StagingFailure.invalidName(name)) { _ = try parent.state(of: name) }
        }
        #expect(try Data(contentsOf: sentinel.appendingPathComponent("file")) == Data("keep".utf8))
        try staging.verify()
    }

    @Test func aReplacedDirectoryIsNotDeleted() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        let copy = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
        // Swap in a different directory under the same name.
        for name in try FileManager.default.contentsOfDirectory(atPath: copy.path) {
            #expect(chmod(copy.path + "/" + name, 0o700) == 0)
        }
        try FileManager.default.removeItem(atPath: copy.path)
        try FileManager.default.createDirectory(atPath: copy.path, withIntermediateDirectories: false)
        try Data("keep".utf8).write(to: URL(fileURLWithPath: copy.path + "/sentinel"))
        #expect(throws: StagingFailure.replaced(copy.name)) { try parent.remove(copy.directory) }
        #expect(try Data(contentsOf: URL(fileURLWithPath: copy.path + "/sentinel")) == Data("keep".utf8))
        // A symlink under the name is not followed either.
        try FileManager.default.removeItem(atPath: copy.path)
        #expect(symlink(fixture.build.path, copy.path) == 0)
        #expect(throws: StagingFailure.replaced(copy.name)) { try parent.remove(copy.directory) }
        #expect(FileManager.default.fileExists(atPath: fixture.build.appendingPathComponent(SessionFile.lane.rawValue).path))
    }

    @Test func aFailedRollbackOfStagingNamesTheRetainedDirectory() throws {
        let fixture = try StagingFixture()
        let lane = fixture.entries[SessionFile.lane.rawValue]!
        let fifo = fixture.build.appendingPathComponent("fifo").path
        #expect(mkfifo(fifo, 0o600) == 0)
        let parent = try StagingParent(policy: fixture.policy)
        parent.faults.removal = EIO
        let bytes = fixture.manifestBytes(overriding: [SessionFile.lane.rawValue: (fifo, lane.1, lane.2)])
        do {
            _ = try SessionStaging.create(parent: parent, manifestBytes: bytes)
            Issue.record("staging should have failed")
        } catch StagingFailure.rollbackFailed(let retained, let cause) {
            let name = URL(fileURLWithPath: retained).lastPathComponent
            #expect(retained == fixture.parentPath + "/" + name)
            #expect(name.hasPrefix("session."))
            #expect(cause.contains("not a regular file"))
            #expect(try parent.state(of: name) == .present)
        }
        // Without the fault the same failure leaves nothing behind.
        parent.faults.removal = nil
        #expect(throws: StagingFailure.source(.lane, "not a regular file")) {
            _ = try SessionStaging.create(parent: parent, manifestBytes: bytes)
        }
        #expect(try fixture.parentEntries().filter { $0.hasPrefix("session.") }.count == 1)
    }

    @Test func aFailureRightAfterMakingALaneCopyIsRolledBackOrReported() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        parent.faults.afterCreate = "bin"
        do {
            _ = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
            Issue.record("lane copy should have failed")
        } catch StagingFailure.create(let name, let code) {
            #expect(name.hasPrefix("bin."))
            #expect(code == EIO)
        }
        #expect(try fixture.parentEntries().filter { $0.hasPrefix("bin.") } == [])
        parent.faults.removal = EIO
        do {
            _ = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
            Issue.record("lane copy should have failed")
        } catch StagingFailure.rollbackFailed(let retained, _) {
            let name = URL(fileURLWithPath: retained).lastPathComponent
            #expect(name.hasPrefix("bin."))
            #expect(try parent.state(of: name) == .present)
        }
    }

    @Test func aDirectoryWhoseIdentityIsUnknownIsLeftAloneAndNamed() throws {
        let fixture = try StagingFixture()
        let (parent, staging) = try fixture.stage()
        parent.faults.identityUnavailable = "bin"
        do {
            _ = try staging.makeLaneCopy(for: LaneAllowlist.rootCases)
            Issue.record("lane copy should have failed")
        } catch StagingFailure.rollbackFailed(let retained, let cause) {
            let name = URL(fileURLWithPath: retained).lastPathComponent
            #expect(retained == fixture.parentPath + "/" + name)
            #expect(name.hasPrefix("bin."))
            #expect(cause.hasPrefix("identity unknown"))
            // Nothing was removed by name.
            #expect(try parent.state(of: name) == .present)
        }
    }
}

@Suite struct StagedIdentityTests {
    /// With its reviewed digest, but signed under another identifier: once
    /// its file is gone nothing would recognize a running copy.
    @Test(arguments: SessionFile.allCases) func aProgramSignedUnderAnotherIdentifierIsNotStaged(file: SessionFile) throws {
        let name = file.rawValue
        // A universal program needs the right one for each architecture.
        for identifiers in [["com.example.other"], [name + "x"], ["x-" + name], [name, "com.example.other"], [], nil] {
            let fixture = try StagingFixture()
            fixture.signingIdentifiers = { path in
                let staged = (path as NSString).lastPathComponent
                return staged == name ? identifiers : [staged]
            }
            let found = identifiers.flatMap { $0.isEmpty ? nil : $0.joined(separator: ", ") } ?? "missing"
            #expect(throws: StagingFailure.verify(name, "signing identifier \(found)")) { try fixture.stage() }
            #expect(try FileManager.default.contentsOfDirectory(atPath: fixture.parentPath) == [])
        }
        let hashed = try StagingFixture()
        hashed.signingIdentifiers = { let name = ($0 as NSString).lastPathComponent; return [name, name + "-5555494456ed4291"] }
        _ = try hashed.stage()
    }

    @Test func theIdentifierOfEachArchitectureIsRead() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("identity-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        func run(_ tool: String, _ arguments: [String]) throws {
            try #require(try ToolCommand.run(tool, arguments, timeout: .seconds(30)).status == .exited(0))
        }
        let intel = directory.path + "/intel", arm = directory.path + "/arm", both = directory.path + "/both"
        for (path, architecture, identifier) in [(intel, "x86_64", "com.example.one"), (arm, "arm64e", "com.example.two")] {
            try run("/usr/bin/lipo", ["/bin/sleep", "-thin", architecture, "-output", path])
            try run("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", identifier, path])
        }
        try run("/usr/bin/lipo", ["-create", intel, arm, "-output", both])
        #expect(StagedIdentity.read(intel) == ["com.example.one"])
        #expect(StagedIdentity.read(arm) == ["com.example.two"])
        #expect(StagedIdentity.read(both)?.sorted() == ["com.example.one", "com.example.two"])
        // A file that is no program, and no file.
        #expect(StagedIdentity.read("/etc/hosts") == nil)
        #expect(StagedIdentity.read(directory.path + "/none") == nil)
    }
}

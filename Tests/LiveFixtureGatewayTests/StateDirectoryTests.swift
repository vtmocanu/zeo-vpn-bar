import Darwin
import Foundation
import LiveFixtureGateway
import Testing

private let slot = LiveSlotConfiguration.slotA

private func identity(_ directory: TemporaryStateDirectory) throws -> LiveSlotIdentity {
    try LiveSlotIdentity(directory: LiveStateDirectory(path: directory.path), slot: slot, limits: .production)
}

private func expectRefusal(_ expected: LiveStateError, _ body: () throws -> Void) {
    do {
        try body()
        Issue.record("expected \(expected)")
    } catch {
        #expect(error as? LiveStateError == expected)
    }
}

@Suite("Live fixture: state directory and key files")
struct StateDirectoryTests {
    @Test func keysPersistSoThePinIsStableAndANewDirectoryDiffers() throws {
        let directory = try TemporaryStateDirectory()
        let first = try identity(directory)
        let second = try identity(directory)
        #expect(first.pin == second.pin)
        #expect(first.pin.hasPrefix("pin-sha256:"))
        let other = try identity(TemporaryStateDirectory())
        #expect(other.pin != first.pin)
        for name in [slot.serverKeyFile, slot.caKeyFile] {
            var info = stat()
            #expect(lstat(directory.file(name), &info) == 0)
            #expect(info.st_mode & S_IFMT == S_IFREG)
            #expect(info.st_mode & 0o7777 == 0o600)
            #expect(info.st_nlink == 1)
        }
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasPrefix(".") }
        #expect(leftovers.isEmpty)
    }

    @Test func aSymlinkedKeyIsRefused() throws {
        let directory = try TemporaryStateDirectory()
        let elsewhere = try TemporaryStateDirectory()
        _ = try identity(elsewhere)
        #expect(symlink(elsewhere.file(slot.serverKeyFile), directory.file(slot.serverKeyFile)) == 0)
        let state = try LiveStateDirectory(path: directory.path)
        expectRefusal(.keyType) { _ = try state.loadOrCreateKey(named: slot.serverKeyFile) }
    }

    @Test func aKeyWithASecondLinkIsRefused() throws {
        let directory = try TemporaryStateDirectory()
        _ = try identity(directory)
        #expect(link(directory.file(slot.serverKeyFile), directory.file("second-link")) == 0)
        let state = try LiveStateDirectory(path: directory.path)
        expectRefusal(.keyLinks) { _ = try state.readKey(named: slot.serverKeyFile) }
    }

    @Test(arguments: [0o644, 0o640, 0o400, 0o700])
    func aKeyWithAnotherModeIsRefused(_ mode: Int) throws {
        let directory = try TemporaryStateDirectory()
        _ = try identity(directory)
        #expect(chmod(directory.file(slot.caKeyFile), mode_t(mode)) == 0)
        let state = try LiveStateDirectory(path: directory.path)
        expectRefusal(.keyMode) { _ = try state.readKey(named: slot.caKeyFile) }
    }

    @Test func aKeyOwnedBySomeoneElseIsRefused() throws {
        let directory = try TemporaryStateDirectory()
        _ = try identity(directory)
        let state = try LiveStateDirectory(path: directory.path, keyOwner: getuid() &+ 1)
        expectRefusal(.keyOwner) { _ = try state.readKey(named: slot.serverKeyFile) }
    }

    @Test func aFIFOUnderTheKeyNameIsRefusedWithoutBlocking() throws {
        let directory = try TemporaryStateDirectory()
        #expect(mkfifo(directory.file(slot.serverKeyFile), 0o600) == 0)
        let state = try LiveStateDirectory(path: directory.path)
        expectRefusal(.keyType) { _ = try state.loadOrCreateKey(named: slot.serverKeyFile) }
    }

    @Test func anEmptyOrCorruptKeyIsRefused() throws {
        let directory = try TemporaryStateDirectory()
        #expect(FileManager.default.createFile(atPath: directory.file(slot.serverKeyFile), contents: Data(),
            attributes: [.posixPermissions: NSNumber(value: 0o600)]))
        let state = try LiveStateDirectory(path: directory.path)
        expectRefusal(.keySize) { _ = try state.readKey(named: slot.serverKeyFile) }
        #expect(unlink(directory.file(slot.serverKeyFile)) == 0)
        #expect(FileManager.default.createFile(atPath: directory.file(slot.serverKeyFile), contents: Data("not a key".utf8),
            attributes: [.posixPermissions: NSNumber(value: 0o600)]))
        expectRefusal(.keyMaterial) { _ = try LiveSlotIdentity(directory: state, slot: slot, limits: .production) }
    }

    @Test func aDirectorySwappedForASymlinkAfterTheCheckDoesNotRedirectTheKeyOpen() throws {
        let directory = try TemporaryStateDirectory()
        let original = try identity(directory)
        let state = try LiveStateDirectory(path: directory.path)
        let decoy = try TemporaryStateDirectory()
        _ = try identity(decoy)
        let moved = directory.path + "-moved"
        #expect(rename(directory.path, moved) == 0)
        defer { _ = unlink(directory.path); _ = rename(moved, directory.path) }
        #expect(symlink(decoy.path, directory.path) == 0)
        let reused = try LiveSlotIdentity(directory: state, slot: slot, limits: .production)
        #expect(reused.pin == original.pin)
        let viaPath = try identity(decoy)
        #expect(viaPath.pin != original.pin)
    }

    @Test func badStateDirectoriesAreRefused() throws {
        let directory = try TemporaryStateDirectory()
        expectRefusal(.directoryPath) { _ = try LiveStateDirectory(path: "relative/state") }
        expectRefusal(.directoryOwner) { _ = try LiveStateDirectory(path: directory.path, owner: getuid() &+ 1) }
        #expect(chmod(directory.path, 0o755) == 0)
        expectRefusal(.directoryMode) { _ = try LiveStateDirectory(path: directory.path) }
        #expect(chmod(directory.path, 0o700) == 0)
        let link = directory.file("link")
        let target = try TemporaryStateDirectory()
        #expect(symlink(target.path, link) == 0)
        do {
            _ = try LiveStateDirectory(path: link)
            Issue.record("a symlinked state directory was accepted")
        } catch {
            #expect(error == .directoryOpen || error == .directoryType)
        }
        let file = directory.file("plain")
        #expect(FileManager.default.createFile(atPath: file, contents: Data()))
        expectRefusal(.directoryType) { _ = try LiveStateDirectory(path: file) }
    }

    @Test func keyNamesNeverCarryASeparator() throws {
        let directory = try TemporaryStateDirectory()
        let state = try LiveStateDirectory(path: directory.path)
        for name in ["../escape", "a/b", ".hidden", "", "..", String(repeating: "k", count: 65)] {
            expectRefusal(.keyName) { _ = try state.readKey(named: name) }
        }
    }
}

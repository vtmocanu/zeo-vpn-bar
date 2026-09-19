import Foundation
import Testing
import VPNCore
@testable import ProfileStore

// FU-C: mutation-anchored regressions for three guards that were implemented but
// not previously reddened by a test. Fixtures are neutral; scope is test-only.

@Test
func storeDirectorySymlinkIsRefusedAndTargetUntouched() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    // Plant a symlink where the store directory belongs, pointing at a real dir.
    let target = base.appendingPathComponent("decoy-target", isDirectory: true)
    try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(at: files.paths.storeDirectory, withDestinationURL: target)

    let store = ProfileStore(paths: files.paths)
    // Loading is read-only and finds no file through the link (empty, ready).
    try await store.load()

    // Any write must refuse rather than follow the symlink into the target.
    await #expect(throws: (any Error).self) {
        try await store.upsert(Fixtures.profile())
    }

    // Nothing was written into the symlink target.
    let contents = try FileManager.default.contentsOfDirectory(atPath: target.path)
    #expect(contents.isEmpty)
}

@Test
func restoreRefusesNonRegularCorruptOriginalWithoutFollowingIt() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    // Seed a valid store so a decodable backup exists.
    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Keep me"))

    // Replace the primary with a non-regular file (a symlink to a decoy).
    let decoy = base.appendingPathComponent("decoy-primary.json")
    try Data("decoy contents".utf8).write(to: decoy)
    POSIXFile.remove(files.paths.profilesFile)
    try FileManager.default.createSymbolicLink(at: files.paths.profilesFile, withDestinationURL: decoy)

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(recoveryReason(await store.state) != nil)

    await #expect(throws: ProfileStoreError.corruptOriginalUnretainable) {
        try await store.restoreFromValidatedBackup()
    }

    // The non-regular original was neither destroyed nor followed: it is still a
    // symlink pointing at the untouched decoy.
    let linkTarget = try FileManager.default.destinationOfSymbolicLink(atPath: files.paths.profilesFile.path)
    #expect(linkTarget == decoy.path)
    #expect(try Data(contentsOf: decoy) == Data("decoy contents".utf8))
}

@Test
func manifestDecodeRejectsUnknownEntryKey() {
    // Positive control: the same entry without the extra key decodes cleanly, so
    // the extra key is provably the sole cause of rejection (non-vacuous).
    let valid = #"{"entries":[{"profileID":"\#(Fixtures.idA)","steps":[]}],"schemaVersion":1}"#
    #expect((try? CleanupManifestCodec.decode(Data(valid.utf8))) != nil)

    let withUnknownKey = #"{"entries":[{"extra":1,"profileID":"\#(Fixtures.idA)","steps":[]}],"schemaVersion":1}"#
    #expect(throws: ProfileStoreError.manifestCorrupt) {
        try CleanupManifestCodec.decode(Data(withUnknownKey.utf8))
    }
}

@Test
func manifestDecodeRejectsUnknownStepKey() {
    // Positive control: the identical step without the extra key decodes cleanly.
    let validStep = #"{"kind":"credentialSweep","slotID":null,"status":{"state":"pending"}}"#
    let valid = #"{"entries":[{"profileID":"\#(Fixtures.idA)","steps":[\#(validStep)]}],"schemaVersion":1}"#
    #expect((try? CleanupManifestCodec.decode(Data(valid.utf8))) != nil)

    let unknownStep = #"{"extra":1,"kind":"credentialSweep","slotID":null,"status":{"state":"pending"}}"#
    let withUnknownKey = #"{"entries":[{"profileID":"\#(Fixtures.idA)","steps":[\#(unknownStep)]}],"schemaVersion":1}"#
    #expect(throws: ProfileStoreError.manifestCorrupt) {
        try CleanupManifestCodec.decode(Data(withUnknownKey.utf8))
    }
}

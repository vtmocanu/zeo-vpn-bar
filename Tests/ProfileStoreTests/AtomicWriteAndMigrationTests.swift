import Foundation
import os
import Testing
import VPNCore
@testable import ProfileStore

@Test
func failedWriteBeforeRenameLeavesPrimaryIntact() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Original"))
    let before = try files.readProfiles()

    let failing = AtomicFileWriter(failureHook: { phase in
        if phase == .beforeRename { throw ProfileStoreError.ioFailure(code: -1) }
    })
    let store = ProfileStore(paths: files.paths, migrators: [], writer: failing)
    try await store.load()

    await #expect(throws: (any Error).self) {
        try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "New"))
    }

    #expect(try files.readProfiles() == before)
    #expect(!hasTempArtifact(in: files.paths.storeDirectory))
}

@Test
func failedWriteAfterTempWriteLeavesPrimaryIntact() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Original"))
    let before = try files.readProfiles()

    let failing = AtomicFileWriter(failureHook: { phase in
        if phase == .afterTempWrite { throw ProfileStoreError.ioFailure(code: -1) }
    })
    let store = ProfileStore(paths: files.paths, migrators: [], writer: failing)
    try await store.load()

    await #expect(throws: (any Error).self) {
        try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "New"))
    }

    #expect(try files.readProfiles() == before)
    #expect(!hasTempArtifact(in: files.paths.storeDirectory))
}

@Test
func knownMigrationRunsSeamRevalidatesAndPreservesOriginal() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let v0 = rootJSON(schemaVersion: "0", profiles: [profileObjectJSON(id: Fixtures.idA, displayName: "Legacy")])
    try files.writeProfiles(v0)

    let store = ProfileStore(paths: files.paths, migrators: [SchemaZeroToOneMigrator()])
    try await store.load()

    #expect(await store.state == .ready)
    #expect(try await store.profiles().first?.displayName == "Legacy")
    // Load never wrote: the pre-migration original is byte-identical.
    #expect(try files.readProfiles() == Data(v0.utf8))

    // The next save persists v1 and retains the pre-migration file as backup.
    try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "New"))
    #expect(try files.readBackup() == Data(v0.utf8))

    let reloaded = ProfileStore(paths: files.paths)
    try await reloaded.load()
    #expect(try await reloaded.profiles().map(\.id.rawValue) == [Fixtures.idA, Fixtures.idB])
}

@Test
func olderVersionWithoutMigratorEntersRecovery() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let v0 = rootJSON(schemaVersion: "0", profiles: [profileObjectJSON(id: Fixtures.idA)])
    try files.writeProfiles(v0)

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .schemaMismatch(found: 0))
    #expect(try files.readProfiles() == Data(v0.utf8))
}

private func hasTempArtifact(in directory: URL) -> Bool {
    let contents = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
    return contents.contains { $0.lastPathComponent.hasPrefix(".tmp.") }
}

@Test("after a migration, a first write that fails once it is in place keeps the older file, and the next one refreshes the backup")
func aFailedFirstWriteAfterAMigration() async throws {
    let base = Fixtures.makeBase()
    defer { try? FileManager.default.removeItem(at: base) }
    let files = StoreFiles(base: base)
    let original = rootJSON(schemaVersion: "0", profiles: [profileObjectJSON(id: Fixtures.idA, displayName: "Legacy")])
    try files.writeProfiles(original)
    let failing = OSAllocatedUnfairLock(initialState: true)
    let store = ProfileStore(paths: files.paths, migrators: [SchemaZeroToOneMigrator()], writer: AtomicFileWriter(failureHook: { phase in
        if phase == .afterRename, failing.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) }
    }))
    try await store.load()
    try await store.upsert(Fixtures.profile())
    #expect(try files.readBackup() == Data(original.utf8))
    failing.withLock { $0 = false }
    try await store.upsert(Fixtures.profile(endpoints: [("192.0.2.9", 8443)]))
    #expect(try files.readBackup() == files.readProfiles())
}

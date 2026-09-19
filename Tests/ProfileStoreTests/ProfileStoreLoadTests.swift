import Foundation
import Testing
import VPNCore
@testable import ProfileStore

@Test
func firstRunYieldsEmptyReadyStore() async throws {
    let base = Fixtures.makeBase()
    let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: base))
    try await store.load()

    #expect(await store.state == .ready)
    #expect(try await store.profiles().isEmpty)
}

@Test
func upsertPersistsWithOwnerOnlyPermissions() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let store = ProfileStore(paths: files.paths)
    try await store.load()

    try await store.upsert(Fixtures.profile())

    #expect(files.profilesPermissions() == 0o600)
    #expect(files.directoryPermissions() == 0o700)

    // A fresh store reloads exactly what was written.
    let reloaded = ProfileStore(paths: files.paths)
    try await reloaded.load()
    let profiles = try await reloaded.profiles()
    #expect(profiles.count == 1)
    #expect(profiles.first?.id.rawValue == Fixtures.idA)
}

@Test
func upsertMaintainsValidatedBackup() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let store = ProfileStore(paths: files.paths)
    try await store.load()

    try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "First"))
    try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Second", backend: .openVPN))

    // Backup is the most recent validated content and decodes cleanly.
    let backup = try files.readBackup()
    guard case .success(let decoded) = ProfilesCodec.decodeStrict(backup) else {
        Issue.record("backup did not decode")
        return
    }
    #expect(decoded.profiles.map(\.id.rawValue) == [Fixtures.idA, Fixtures.idB])
}

@Test
func mutationRejectedInRecovery() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeProfiles("{ this is not json")
    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .malformedJSON)
    await #expect(throws: ProfileStoreError.recoveryRequired) {
        try await store.upsert(Fixtures.profile())
    }
}

@Test
func duplicateKeysAtLoadEnterDuplicateKeyRecovery() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeProfiles(#"{"profiles":[],"schemaVersion":1,"schemaVersion":1}"#)
    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .duplicateKeys)
}

import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private let operationB = "55555555-5555-4555-8555-555555555555"

private func reference(_ raw: String) throws -> OperationReference {
    try #require(OperationReference(rawValue: raw))
}

private func profileID(_ raw: String) throws -> ProfileID {
    try #require(ProfileID(rawValue: raw))
}

private func intentJSON(_ profile: String, _ operation: String) -> String {
    #"{"operationID":"\#(operation)","profileID":"\#(profile)"}"#
}

private func loadedStore(_ files: StoreFiles) async throws -> ProfileStore {
    let store = ProfileStore(paths: files.paths)
    try await store.load()
    return store
}

@Test
func v1ManifestMigratesInMemoryWithAnEmptyLedgerAndIsRewrittenAsV3() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    try files.writeProfiles(try ProfilesCodec.encode(Fixtures.catalog(Fixtures.profile(id: Fixtures.idB))))
    let v1 = Data(#"{"entries":[{"profileID":"\#(Fixtures.idA)","steps":[{"kind":"credentialSweep","slotID":null,"status":{"state":"pending"}}]}],"schemaVersion":1}"#.utf8)
    try files.writeManifest(v1)

    let store = try await loadedStore(files)
    #expect(await store.manifestState == .ready)
    #expect(try await store.leaseIntents().isEmpty)
    #expect(try await store.cleanupEntries().map(\.profileID.rawValue) == [Fixtures.idA])
    // Load never writes.
    #expect(try Data(contentsOf: files.paths.manifestFile) == v1)

    try await store.recordLeaseIntent(profileID: profileID(Fixtures.idB), operation: reference(Fixtures.operationID))
    let written = String(decoding: try Data(contentsOf: files.paths.manifestFile), as: UTF8.self)
    #expect(written.contains(#""schemaVersion":3"#))
    #expect(written.contains(#""leaseIntents":[{"operationID":"\#(Fixtures.operationID)","profileID":"\#(Fixtures.idB)"}]"#))
}

@Test
func leaseIntentsRoundTripAndRecordAndClearAreIdempotent() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let store = try await loadedStore(files)
    try await store.upsert(Fixtures.profile(id: Fixtures.idA))
    let id = try profileID(Fixtures.idA)

    try await store.recordLeaseIntent(profileID: id, operation: reference(Fixtures.operationID))
    try await store.recordLeaseIntent(profileID: id, operation: reference(Fixtures.operationID))
    try await store.recordLeaseIntent(profileID: id, operation: reference(operationB))

    let reloaded = try await loadedStore(files)
    #expect(try await reloaded.leaseIntents() == [
        LeaseIntent(profileID: id, operation: try reference(Fixtures.operationID)),
        LeaseIntent(profileID: id, operation: try reference(operationB)),
    ])

    try await reloaded.clearLeaseIntent(profileID: id, operation: reference(Fixtures.operationID))
    try await reloaded.clearLeaseIntent(profileID: id, operation: reference(Fixtures.operationID))
    #expect(try await loadedStore(files).leaseIntents().map(\.operation.rawValue) == [operationB])
}

@Test(arguments: [
    // Unknown key inside an intent.
    #"{"entries":[],"leaseIntents":[{"extra":1,"operationID":"\#(Fixtures.operationID)","profileID":"\#(Fixtures.idA)"}],"schemaVersion":2}"#,
    // Duplicate intent.
    #"{"entries":[],"leaseIntents":[\#(intentJSON(Fixtures.idA, Fixtures.operationID)),\#(intentJSON(Fixtures.idA, Fixtures.operationID))],"schemaVersion":2}"#,
    // One operation ID bound to two profiles.
    #"{"entries":[],"leaseIntents":[\#(intentJSON(Fixtures.idA, Fixtures.operationID)),\#(intentJSON(Fixtures.idB, Fixtures.operationID))],"schemaVersion":2}"#,
    // v2 without the ledger key.
    #"{"entries":[],"schemaVersion":2}"#,
    // v1 carrying a ledger key.
    #"{"entries":[],"leaseIntents":[],"schemaVersion":1}"#,
    // Non-canonical operation ID.
    #"{"entries":[],"leaseIntents":[\#(intentJSON(Fixtures.idA, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"))],"schemaVersion":2}"#,
])
func malformedLedgersAreRejected(json: String) {
    #expect(throws: ProfileStoreError.manifestCorrupt) {
        try CleanupManifestCodec.decode(Data(json.utf8))
    }
}

@Test
func anOversizedLedgerEntersRecoveryWithTheOriginalByteIdentical() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let intents = (0...ManifestContract.maximumLeaseIntents).map { _ in
        intentJSON(Fixtures.idA, UUID().uuidString.lowercased())
    }
    let original = Data(#"{"entries":[],"leaseIntents":[\#(intents.joined(separator: ","))],"schemaVersion":2}"#.utf8)
    try files.writeManifest(original)

    let store = try await loadedStore(files)
    #expect(await store.manifestState == .recovery)
    #expect(try Data(contentsOf: files.paths.manifestFile) == original)
    await #expect(throws: ProfileStoreError.manifestRecoveryRequired) { try await store.leaseIntents() }
}

@Test
func aFutureManifestVersionIsRejectedByteIdentical() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let original = Data(#"{"entries":[],"leaseIntents":[],"schemaVersion":4}"#.utf8)
    try files.writeManifest(original)

    let store = try await loadedStore(files)
    #expect(await store.manifestState == .recovery)
    #expect(try Data(contentsOf: files.paths.manifestFile) == original)
}

@Test
func recordingIsRefusedForMissingTombstonedOrConflictingProfiles() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let store = try await loadedStore(files)
    try await store.upsert(Fixtures.profile(id: Fixtures.idA))
    try await store.upsert(Fixtures.profile(id: Fixtures.idB, name: "Other VPN"))
    let a = try profileID(Fixtures.idA)
    let b = try profileID(Fixtures.idB)

    await #expect(throws: ProfileStoreError.profileNotFound) {
        try await store.recordLeaseIntent(profileID: profileID(Fixtures.idC), operation: reference(Fixtures.operationID))
    }

    try await store.recordLeaseIntent(profileID: a, operation: reference(Fixtures.operationID))
    await #expect(throws: ProfileStoreError.leaseIntentConflict) {
        try await store.recordLeaseIntent(profileID: b, operation: reference(Fixtures.operationID))
    }

    try await store.deleteProfile(id: a, cleanupSteps: [
        .helperLeaseRecover(operation: try reference(Fixtures.operationID), status: .pending),
    ])
    await #expect(throws: ProfileStoreError.profileDeletionPending) {
        try await store.recordLeaseIntent(profileID: a, operation: reference(operationB))
    }
    // A tombstoned profile's intent stays listed and clearable.
    #expect(try await store.leaseIntents().map(\.profileID) == [a])
    try await store.clearLeaseIntent(profileID: a, operation: reference(Fixtures.operationID))
    #expect(try await store.leaseIntents().isEmpty)
}

@Test
func theLedgerIsBoundedAt128Intents() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let store = try await loadedStore(files)
    try await store.upsert(Fixtures.profile(id: Fixtures.idA))
    let a = try profileID(Fixtures.idA)
    for _ in 0..<ManifestContract.maximumLeaseIntents {
        try await store.recordLeaseIntent(profileID: a, operation: reference(UUID().uuidString.lowercased()))
    }
    await #expect(throws: ProfileStoreError.leaseIntentLimitExceeded) {
        try await store.recordLeaseIntent(profileID: a, operation: reference(UUID().uuidString.lowercased()))
    }
    #expect(try await loadedStore(files).leaseIntents().count == ManifestContract.maximumLeaseIntents)
}

@Test
func upsertRefusesATombstonedProfileID() async throws {
    let files = StoreFiles(base: Fixtures.makeBase())
    let store = try await loadedStore(files)
    let profile = try Fixtures.profile(id: Fixtures.idA)
    try await store.upsert(profile)
    try await store.deleteProfile(id: profile.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])

    await #expect(throws: ProfileStoreError.profileDeletionPending) {
        try await store.upsert(profile)
    }
    try await store.removeCleanupEntry(profileID: profile.id)
    try await store.upsert(profile)
    #expect(try await store.profiles().map(\.id) == [profile.id])
}

import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private let identityRaw = "6666aaaa-6666-4666-8666-66666666bbbb"

private func identityStepJSON(identityID: String = "\"\(identityRaw)\"", extra: String = "") -> String {
    #"{"identityID":\#(identityID),"kind":"removeClientIdentity",\#(extra)"status":{"state":"pending"}}"#
}

private func manifestJSON(version: Int, steps: [String]) -> String {
    let entries = #"[{"profileID":"\#(Fixtures.idA)","steps":[\#(steps.joined(separator: ","))]}]"#
    if version == 1 {
        return #"{"entries":\#(entries),"schemaVersion":1}"#
    }
    return #"{"entries":\#(entries),"leaseIntents":[],"schemaVersion":\#(version)}"#
}

/// Manifest v3 adds the client identity cleanup step. A v1 or v2 file cannot
/// carry it, and the step's identity reference is a canonical identity ID.
@Suite("ProfileStore: the client identity cleanup step and manifest v3")
struct ClientIdentityStepTests {
    @Test
    func version3WritesTheStepToGoldenBytesAndReadsItBack() throws {
        let identity = try #require(ClientIdentityID(rawValue: identityRaw))
        var manifest = CleanupManifest()
        manifest.record(
            profileID: try #require(ProfileID(rawValue: Fixtures.idA)),
            steps: [.removeClientIdentity(identity: identity, status: .failed(retryable: true, code: 5))]
        )
        let data = try CleanupManifestCodec.encode(manifest)
        let expected = #"{"entries":[{"profileID":"\#(Fixtures.idA)","steps":[{"identityID":"\#(identityRaw)","kind":"removeClientIdentity","status":{"code":5,"retryable":true,"state":"failed"}}]}],"leaseIntents":[],"schemaVersion":3}"#
        #expect(String(decoding: data, as: UTF8.self) == expected)
        #expect(try CleanupManifestCodec.decode(data) == manifest)
    }

    @Test(arguments: [1, 2])
    func anOlderManifestCarryingTheStepIsCorrupt(version: Int) {
        let json = manifestJSON(version: version, steps: [identityStepJSON()])
        #expect(throws: ProfileStoreError.manifestCorrupt) { try CleanupManifestCodec.decode(Data(json.utf8)) }
    }

    @Test(arguments: [
        identityStepJSON(identityID: #""../x""#),
        identityStepJSON(identityID: "\"\(identityRaw.uppercased())\""),
        identityStepJSON(identityID: #""00000000-0000-0000-0000-000000000000""#),
        identityStepJSON(identityID: "null"),
        identityStepJSON(identityID: "7"),
        identityStepJSON(extra: #""slotID":null,"#),
        #"{"kind":"removeClientIdentity","status":{"state":"pending"}}"#,
    ])
    func aMalformedStepIsCorruptEvenAtVersion3(step: String) {
        let json = manifestJSON(version: 3, steps: [step])
        #expect(throws: ProfileStoreError.manifestCorrupt) { try CleanupManifestCodec.decode(Data(json.utf8)) }
    }

    @Test
    func aFutureVersionIsCorrupt() {
        let json = manifestJSON(version: 4, steps: [])
        #expect(throws: ProfileStoreError.manifestCorrupt) { try CleanupManifestCodec.decode(Data(json.utf8)) }
    }

    /// The store, not only the codec, refuses the step in a pre-v3 file: the
    /// manifest enters recovery, stays byte-identical, and cleanup is blocked.
    @Test(arguments: [1, 2])
    func theStoreRefusesTheStepInAnOlderManifest(version: Int) async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let original = Data(manifestJSON(version: version, steps: [identityStepJSON()]).utf8)
        try files.writeManifest(original)

        let store = ProfileStore(paths: files.paths)
        try await store.load()
        #expect(await store.manifestState == .recovery)
        await #expect(throws: ProfileStoreError.manifestRecoveryRequired) { try await store.cleanupEntries() }
        #expect(try Data(contentsOf: files.paths.manifestFile) == original)
    }

    @Test
    func aVersion2ManifestMigratesAndIsRewrittenAsVersion3() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let sweep = #"{"kind":"credentialSweep","slotID":null,"status":{"state":"pending"}}"#
        let original = Data(manifestJSON(version: 2, steps: [sweep]).utf8)
        try files.writeManifest(original)
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        #expect(await store.manifestState == .ready)
        #expect(try Data(contentsOf: files.paths.manifestFile) == original)

        let id = try #require(ProfileID(rawValue: Fixtures.idA))
        try await store.markCleanupStep(profileID: id, index: 0, status: .completed)
        let written = String(decoding: try Data(contentsOf: files.paths.manifestFile), as: UTF8.self)
        #expect(written.contains(#""schemaVersion":3"#))
    }

    @Test
    func deletionRecordsTheStepDurably() async throws {
        let files = StoreFiles(base: Fixtures.makeBase())
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        try await store.upsert(Fixtures.profile(id: Fixtures.idA, name: "Doomed"))
        let id = try #require(ProfileID(rawValue: Fixtures.idA))
        let step = CleanupStep.removeClientIdentity(identity: try #require(ClientIdentityID(rawValue: identityRaw)), status: .pending)
        try await store.deleteProfile(id: id, cleanupSteps: [step])

        let reloaded = ProfileStore(paths: files.paths)
        try await reloaded.load()
        #expect(try await reloaded.pendingCleanups() == [CleanupEntry(profileID: id, steps: [step])])
        #expect(try await reloaded.profiles().isEmpty)
    }
}

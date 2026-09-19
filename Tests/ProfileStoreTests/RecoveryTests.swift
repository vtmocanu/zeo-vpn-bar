import Foundation
import Testing
import VPNCore
@testable import ProfileStore

private let corruptSentinel = "GARBAGE_SENTINEL_DO_NOT_LEAK"

@Test
func corruptOriginalRemainsByteIdentical() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let corrupt = Data("{\"broken\":true,\"marker\":\"\(corruptSentinel)\"".utf8)
    try files.writeProfiles(corrupt)

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .malformedJSON)
    #expect(try files.readProfiles() == corrupt)
}

@Test
func futureVersionEntersRecoveryAndPreservesOriginal() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let future = rootJSON(schemaVersion: "2", profiles: [profileObjectJSON(id: Fixtures.idA)])
    try files.writeProfiles(future)

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .schemaMismatch(found: 2))
    #expect(try files.readProfiles() == Data(future.utf8))
}

@Test
func oversizeInputEntersRecoveryWithoutReading() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    let oversize = Data(repeating: UInt8(ascii: "a"), count: ProfileStoreLimits.maximumProfilesFileBytes + 16)
    try files.writeProfiles(oversize)

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    #expect(recoveryReason(await store.state) == .oversizeInput)
    #expect(try files.readProfiles() == oversize)
}

@Test
func restoreFromBackupInstallsBackupAndQuarantinesCorruptOriginal() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    // Establish a valid store (creates a validated backup).
    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Keep me"))

    // Corrupt only the primary; the backup stays valid.
    let corrupt = Data("not json \(corruptSentinel)".utf8)
    try files.writeProfiles(corrupt)

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(recoveryReason(await store.state) != nil)

    try await store.restoreFromValidatedBackup()

    #expect(await store.state == .ready)
    let profiles = try await store.profiles()
    #expect(profiles.first?.displayName == "Keep me")

    // The corrupt original was quarantined by copy, byte-for-byte.
    let quarantine = try #require(quarantineFile(in: files.paths.storeDirectory))
    #expect(try Data(contentsOf: quarantine) == corrupt)

    // The primary now decodes.
    #expect(ProfilesCodec.decodeStrict(try files.readProfiles()).isSuccess)
}

@Test
func restoreRetainsOversizeCorruptOriginal() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    let seed = ProfileStore(paths: files.paths)
    try await seed.load()
    try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Keep me"))

    // Replace the primary with an oversized corrupt file.
    let oversize = Data(repeating: UInt8(ascii: "a"), count: ProfileStoreLimits.maximumProfilesFileBytes + 32)
    try files.writeProfiles(oversize)

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(recoveryReason(await store.state) == .oversizeInput)

    try await store.restoreFromValidatedBackup()
    #expect(await store.state == .ready)

    // The oversized corrupt original was retained byte-for-byte (uncapped copy).
    let quarantine = try #require(quarantineFile(in: files.paths.storeDirectory))
    #expect(try Data(contentsOf: quarantine) == oversize)
    #expect(try await store.profiles().first?.displayName == "Keep me")
}

@Test
func backupAvailableReflectsDecodabilityNotExistence() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)

    // A present-but-undecodable backup alongside a corrupt primary.
    try files.writeBackup(Data("not a valid backup".utf8))
    try files.writeProfiles("not json")

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    guard case .recovery(let report) = await store.state else {
        Issue.record("expected recovery")
        return
    }
    #expect(report.backupAvailable == false)
}

@Test
func restoreFailsWhenNoValidBackupExists() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeProfiles("not json")

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    await #expect(throws: ProfileStoreError.backupUnavailable) {
        try await store.restoreFromValidatedBackup()
    }
}

@Test
func diagnosticExportIsStructuredAndNeverLeaksRawBytes() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeProfiles(Data("{\"junk\":\"\(corruptSentinel)\"".utf8))

    let store = ProfileStore(paths: files.paths)
    try await store.load()

    let exportURL = base.appendingPathComponent("diagnostic.json")
    try await store.exportDiagnostic(to: exportURL)

    let text = try String(contentsOf: exportURL, encoding: .utf8)
    #expect(!text.contains(corruptSentinel))
    #expect(text.contains("reason"))
    #expect(text.contains("originalSHA256"))
    #expect(text.contains("backupAvailable"))

    // Written with the same fail-closed 0600 discipline as store artifacts.
    let perms = try FileManager.default.attributesOfItem(atPath: exportURL.path)[.posixPermissions] as? Int
    #expect(perms == 0o600)
}

@Test
func discardCorruptOriginalClearsToEmptyReady() async throws {
    let base = Fixtures.makeBase()
    let files = StoreFiles(base: base)
    try files.writeProfiles("not json")

    let store = ProfileStore(paths: files.paths)
    try await store.load()
    #expect(recoveryReason(await store.state) != nil)

    try await store.discardCorruptOriginal()
    #expect(await store.state == .ready)
    #expect(try await store.profiles().isEmpty)
}

private func quarantineFile(in directory: URL) -> URL? {
    let contents = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
    return contents.first { $0.lastPathComponent.hasPrefix("profiles.corrupt-") }
}

private extension Result where Success == ProfileCatalog, Failure == RecoveryReport.Reason {
    var isSuccess: Bool {
        if case .success = self { return true }
        return false
    }
}

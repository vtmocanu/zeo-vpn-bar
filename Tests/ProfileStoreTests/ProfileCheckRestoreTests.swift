import Foundation
import os
import Testing
import VPNCore
@testable import ProfileStore

extension ProfileStore {
    /// For tests that are not about checks.
    func restoreFromValidatedBackup() async throws {
        try await restoreFromValidatedBackup(clearing: CheckStore(paths: paths))
    }
}

/// PRD #53: a restore can bring back a deleted profile's ID, so no old check
/// of a VPN may outlive it.
@Suite("Restoring profiles clears the VPNs' checks")
struct ProfileCheckRestoreTests {
    let files = StoreFiles(base: Fixtures.makeBase())

    /// A store in recovery with a good backup, and a checks file.
    func damaged(_ checks: [CheckDefinition]) async throws -> (store: ProfileStore, corrupt: Data) {
        let seed = ProfileStore(paths: files.paths)
        try await seed.load()
        try await seed.upsert(Fixtures.profile(id: Fixtures.idA, name: "Keep me"))
        try await CheckStore(paths: files.paths).save(checks)
        let corrupt = Data("not json".utf8)
        try files.writeProfiles(corrupt)
        let store = ProfileStore(paths: files.paths)
        try await store.load()
        return (store, corrupt)
    }

    func checks() throws -> (own: [CheckDefinition], vpn: CheckDefinition) {
        (try CheckStoreTests.checks(), try CheckStoreTests.profileCheck(ProfileID()))
    }

    @Test("they are gone before the profiles are back, and new ones can be saved after it")
    func clears() async throws {
        let (own, vpn) = try checks()
        let (store, _) = try await damaged(own + [vpn])
        let checkStore = CheckStore(paths: files.paths)
        try await store.restoreFromValidatedBackup(clearing: checkStore)
        #expect(await store.state == .ready)
        #expect(await CheckStore(paths: files.paths).load() == .ready(own))
        try await checkStore.save([vpn])
    }

    private static func failing(_ phase: AtomicFileWriter.Phase, _ isOn: OSAllocatedUnfairLock<Bool>) -> AtomicFileWriter {
        AtomicFileWriter { if $0 == phase, isOn.withLock({ $0 }) { throw ProfileStoreError.ioFailure(code: EIO) } }
    }

    @Test("a restore that fails once the good file is in place counts, and Discard never deletes that file",
          arguments: [AtomicFileWriter.Phase.afterRename, .directorySync])
    func lateFailure(phase: AtomicFileWriter.Phase) async throws {
        _ = try await damaged([])
        let failing = OSAllocatedUnfairLock(initialState: true)
        let store = ProfileStore(paths: files.paths, migrators: [], writer: Self.failing(phase, failing))
        try await store.load()
        try? await store.restoreFromValidatedBackup(clearing: CheckStore(paths: files.paths))
        failing.withLock { $0 = false }
        #expect(await store.state == .ready)
        #expect(try await store.profiles().map(\.displayName) == ["Keep me"])
        // The first one removes the copy that was kept of the damaged file.
        try await store.discardCorruptOriginal()
        await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardCorruptOriginal() }
        let next = ProfileStore(paths: files.paths)
        try await next.load()
        #expect(try await next.profiles().map(\.displayName) == ["Keep me"])
    }

    @Test("the same for the cleanup records", arguments: [AtomicFileWriter.Phase.afterRename, .directorySync])
    func lateFailureOfTheRecords(phase: AtomicFileWriter.Phase) async throws {
        let seed = ProfileStore(paths: files.paths)
        try await seed.load()
        let profile = try Fixtures.profile()
        try await seed.upsert(profile)
        let operation = try #require(OperationReference(rawValue: UUID().uuidString.lowercased()))
        try await seed.recordLeaseIntent(profileID: profile.id, operation: operation)
        try Data("not json".utf8).write(to: files.paths.manifestFile)
        let failing = OSAllocatedUnfairLock(initialState: true)
        let store = ProfileStore(paths: files.paths, migrators: [], writer: Self.failing(phase, failing))
        try await store.load()
        try? await store.restoreManifestFromBackup()
        failing.withLock { $0 = false }
        #expect(await store.manifestState == .ready)
        await #expect(throws: ProfileStoreError.notInRecovery) { try await store.discardCorruptManifest() }
        #expect(try await store.leaseIntents().map(\.operation) == [operation])
    }

    @Test("a file that was repaired while the restore prepared its own is used, not replaced")
    func repairedMeanwhile() async throws {
        _ = try await damaged([])
        let other = StoreFiles(base: Fixtures.makeBase())
        let repaired = ProfileStore(paths: other.paths)
        try await repaired.load()
        try await repaired.upsert(Fixtures.profile(id: Fixtures.idB, name: "Repaired"))
        let good = try other.readProfiles()
        let file = files.paths.profilesFile
        let store = ProfileStore(paths: files.paths, migrators: [], writer: AtomicFileWriter { if $0 == .afterTempWrite { try good.write(to: file) } })
        try await store.load()
        try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: files.paths))
        #expect(try await store.profiles().map(\.displayName) == ["Repaired"])
        #expect(try files.readProfiles() == good)
    }

    @Test("a damaged file that is gone by now is restored, not taken for an empty list")
    func missingFile() async throws {
        let (store, _) = try await damaged([])
        try FileManager.default.removeItem(at: files.paths.profilesFile)
        try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: files.paths))
        #expect(try await store.profiles().map(\.displayName) == ["Keep me"])
        #expect(!(await store.hasRetainedCorruptProfiles))
    }

    @Test("after a discard the next run of the app still confirms it before it removes a certificate copy")
    func discardAndRestart() async throws {
        let (store, _) = try await damaged([])
        try await store.discardCorruptOriginal()
        let copy = ClientIdentityID()
        try FileManager.default.createDirectory(at: files.paths.identitiesDirectory, withIntermediateDirectories: true)
        try Data([1]).write(to: files.paths.identityFile(copy))
        let failing = OSAllocatedUnfairLock(initialState: true)
        let next = ProfileStore(paths: files.paths, migrators: [], writer: Self.failing(.directorySync, failing))
        try await next.load()
        await #expect(throws: ProfileStoreError.savedNotSynced) { try await next.removeUnreferencedClientIdentities() }
        #expect(FileManager.default.fileExists(atPath: files.paths.identityFile(copy).path))
        failing.withLock { $0 = false }
        // The discard leaves no profile file, so the copy goes only once there is one again.
        #expect(try await next.removeUnreferencedClientIdentities().isEmpty)
        try await next.upsert(Fixtures.profile())
        #expect(try await next.removeUnreferencedClientIdentities() == [copy])
    }

    @Test("Discard reads the file again: one that is good by now is used, and one that cannot be read is kept", arguments: [true, false])
    func discardReadsAgain(isReadable: Bool) async throws {
        let (store, _) = try await damaged([])
        let good = try files.readBackup()
        try files.writeProfiles(good)
        try await store.load()
        try await store.recordLeaseIntent(profileID: #require(ProfileID(rawValue: Fixtures.idA)),
                                          operation: #require(OperationReference(rawValue: UUID().uuidString.lowercased())))
        let records = try Data(contentsOf: files.paths.manifestFile)
        for file in [files.paths.profilesFile, files.paths.manifestFile] { try Data("not json".utf8).write(to: file) }
        try await store.load()
        try good.write(to: files.paths.profilesFile)
        try records.write(to: files.paths.manifestFile)
        if !isReadable {
            for file in [files.paths.profilesFile, files.paths.manifestFile] {
                try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: file.path)
            }
        }
        await #expect(throws: ProfileStoreError.self) { try await store.discardCorruptOriginal() }
        await #expect(throws: ProfileStoreError.self) { try await store.discardCorruptManifest() }
        #expect(await store.state == .ready || !isReadable)
        for file in [files.paths.profilesFile, files.paths.manifestFile] {
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        }
        #expect(try files.readProfiles() == good)
        #expect(try Data(contentsOf: files.paths.manifestFile) == records)
    }

    @Test("a checks file that cannot be cleared refuses the restore, and nothing changes", arguments: [
        ("not json", CheckClearingError.unreadable), (#"{"schemaVersion":6}"#, .newerVersion),
        (String(repeating: " ", count: CheckStore.maximumFileBytes + 1), .blocked),
    ])
    func refused(text: String, error: CheckClearingError) async throws {
        let (store, corrupt) = try await damaged([])
        try Data(text.utf8).write(to: files.paths.checksFile)
        await #expect(throws: error) { try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: files.paths)) }
        #expect(await store.state != .ready)
        #expect(try files.readProfiles() == corrupt)
        #expect(try Data(contentsOf: files.paths.checksFile) == Data(text.utf8))
    }

    @Test("a clearing that is not confirmed refuses the restore, also when the file was replaced", arguments: [
        AtomicFileWriter.Phase.beforeRename, .afterRename,
    ])
    func notConfirmed(phase: AtomicFileWriter.Phase) async throws {
        let (own, vpn) = try checks()
        let (store, corrupt) = try await damaged(own + [vpn])
        let failing = CheckStore(paths: files.paths, writer: AtomicFileWriter(failureHook: {
            if $0 == phase { throw ProfileStoreError.writeVerificationFailed }
        }))
        // The second time the list can look cleared already.
        for _ in 1...2 {
            await #expect(throws: CheckClearingError.notConfirmed) { try await store.restoreFromValidatedBackup(clearing: failing) }
            #expect(try files.readProfiles() == corrupt)
        }
        // It is not left in the middle of a restore.
        try await store.restoreFromValidatedBackup(clearing: CheckStore(paths: files.paths))
        #expect(await store.state == .ready)
    }

    @Test("the checks of another folder are neither cleared nor enough for a restore")
    func otherFolder() async throws {
        let (own, vpn) = try checks()
        let (store, corrupt) = try await damaged(own + [vpn])
        let elsewhere = CheckStore(paths: ProfileStorePaths(baseDirectory: Fixtures.makeBase()))
        try await elsewhere.save([vpn])
        await #expect(throws: CheckClearingError.notConfirmed) { try await store.restoreFromValidatedBackup(clearing: elsewhere) }
        #expect(await elsewhere.load() == .ready([vpn]))
        #expect(await CheckStore(paths: files.paths).load() == .ready(own + [vpn]))
        #expect(try files.readProfiles() == corrupt)
    }

    @Test("no good backup changes no check, and profiles that cannot be written leave them cleared")
    func laterFailure() async throws {
        let (own, vpn) = try checks()
        let (store, _) = try await damaged(own + [vpn])
        let checkStore = CheckStore(paths: files.paths)
        let backup = try Data(contentsOf: files.paths.profilesBackupFile)
        try Data("not json".utf8).write(to: files.paths.profilesBackupFile)
        await #expect(throws: ProfileStoreError.backupUnavailable) { try await store.restoreFromValidatedBackup(clearing: checkStore) }
        #expect(await CheckStore(paths: files.paths).load() == .ready(own + [vpn]))

        try backup.write(to: files.paths.profilesBackupFile)
        // A newer version's preferences refuse the restore, after the checks.
        try Data(#"{"schemaVersion":2}"#.utf8).write(to: files.paths.localPreferencesFile)
        await #expect(throws: LocalPreferencesError.newerVersion) { try await store.restoreFromValidatedBackup(clearing: checkStore) }
        #expect(await store.state != .ready)
        #expect(await CheckStore(paths: files.paths).load() == .ready(own))
        // Checks can be saved again.
        try await checkStore.save([vpn])
    }
}

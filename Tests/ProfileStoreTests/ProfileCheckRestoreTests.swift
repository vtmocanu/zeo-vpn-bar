import Foundation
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

    @Test("a checks file that cannot be cleared refuses the restore, and nothing changes", arguments: [
        ("not json", CheckClearingError.unreadable), (#"{"schemaVersion":5}"#, .newerVersion),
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

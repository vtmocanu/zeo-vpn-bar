import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D7: profile store and cleanup record recovery.
@Suite("Recovery", .timeLimit(.minutes(1)))
@MainActor
struct RecoveryTests {
    private static let corruptProfiles = Data("{\"profiles\": [".utf8)
    private static let corruptManifest = Data("{\"entries\": [".utf8)

    private static func profilesFile(_ directory: URL) -> URL { directory.appendingPathComponent("profiles.json") }
    private static func manifestFile(_ directory: URL) -> URL { directory.appendingPathComponent("cleanup-manifest.json") }

    /// A harness whose manifest is corrupt, with profile A tombstoned in its
    /// backup and profile B live.
    private static func manifestRecoveryHarness() async throws -> (UIHarness, VPNProfile, VPNProfile) {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b], beforeLoad: { directory in
            try await Self.tombstone(a.id, keepingItInTheCatalog: true, directory)
            try Self.corruptManifest.write(to: Self.manifestFile(directory))
        })
        return (h, a, b)
    }

    /// Records a deletion entry for `id` on disk and copies the manifest to
    /// its backup, so a later restore has a validated backup.
    private static func tombstone(_ id: ProfileID, keepingItInTheCatalog: Bool, _ directory: URL) async throws {
        let catalog = try Data(contentsOf: profilesFile(directory))
        let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: directory.deletingLastPathComponent()))
        try await store.load()
        try await store.deleteProfile(id: id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
        try Data(contentsOf: manifestFile(directory))
            .write(to: directory.appendingPathComponent("cleanup-manifest.backup.json"))
        if keepingItInTheCatalog {
            // As if the app stopped between the manifest and catalog writes.
            try catalog.write(to: Self.profilesFile(directory))
        }
    }

    // MARK: Cleanup records

    @Test("while the cleanup records need recovery, no create, edit, delete, or connect is reachable")
    func manifestRecoveryBlocksEveryMutation() async throws {
        let (h, a, b) = try await Self.manifestRecoveryHarness()
        #expect(h.model.manifestInRecovery)
        #expect(h.model.profileEditingBlock == .cleanupRecordsNeedRecovery)
        let profilesBefore = try Data(contentsOf: Self.profilesFile(h.storeDirectory))

        let create = ProfileEditor(model: h.model, mode: .create)
        create.draft = ProfileDraft(displayName: "New", backend: .openConnect, endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(!(await create.save()))
        #expect(create.formMessage == .profileEditingBlocked(.cleanupRecordsNeedRecovery))

        for profile in [a, b] {
            let edit = ProfileEditor(model: h.model, mode: .edit(profile.id))
            edit.draft.displayName = "Renamed"
            #expect(!(await edit.save()))
            #expect(await h.model.save(edit.draft, mode: .edit(profile.id)) == .failed(.profileEditingBlocked(.cleanupRecordsNeedRecovery)))
            await h.model.deleteProfile(profile.id)
            #expect(h.model.connectControl(for: profile) == .unavailable(.cleanupRecordsNeedRecovery))
            await h.model.connect(profile.id)
        }

        #expect(try Data(contentsOf: Self.profilesFile(h.storeDirectory)) == profilesBefore)
        #expect(try Data(contentsOf: Self.manifestFile(h.storeDirectory)) == Self.corruptManifest)
        #expect(h.helper.calls.isEmpty)
        #expect(h.model.runtimeStates.values.allSatisfy { $0 == .disconnected })
    }

    @Test("restoring the cleanup records resumes the pending deletion and offers removing the retained copy")
    func restoreCleanupRecords() async throws {
        let (h, a, b) = try await Self.manifestRecoveryHarness()

        await h.model.restoreCleanupRecords()

        #expect(!h.model.manifestInRecovery)
        #expect(h.model.profiles.map(\.id) == [b.id])
        #expect(try await h.model.profileStore.cleanupEntries().isEmpty)
        #expect(!h.model.pendingDeletions.contains { $0.id == a.id })
        #expect(h.model.retainedManifestCopy)

        await h.model.removeRetainedManifestCopy()
        #expect(!h.model.retainedManifestCopy)
        #expect(h.model.notice == .retainedCopyRemoved)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: h.storeDirectory.path)
            .filter { $0.hasPrefix("cleanup-manifest.corrupt-") }
        #expect(leftovers.isEmpty)
    }

    @Test("discarding the cleanup records empties them and lifts the block")
    func discardCleanupRecords() async throws {
        let (h, a, _) = try await Self.manifestRecoveryHarness()

        await h.model.discardCleanupRecords()

        #expect(!h.model.manifestInRecovery)
        #expect(h.model.profileEditingBlock == nil)
        // With the tombstone lost, A is a live profile again.
        #expect(h.model.profiles.contains { $0.id == a.id })
        #expect(h.model.pendingDeletions.isEmpty)
    }

    // MARK: Profile store

    @Test("a corrupt store enters recovery, keeps its bytes, and restore waits for the cleanup records")
    func profileRecoveryWaitsForManifest() async throws {
        let doomed = try UIFixtures.profile("Doomed")
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA), doomed], beforeLoad: { directory in
            try await Self.tombstone(doomed.id, keepingItInTheCatalog: false, directory)
            try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
                .write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Self.corruptProfiles.write(to: Self.profilesFile(directory))
            try Self.corruptManifest.write(to: Self.manifestFile(directory))
        })
        guard case .recovery(let report) = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(report.backupAvailable)
        #expect(h.model.manifestInRecovery)
        #expect(!h.model.canRestoreProfiles)

        await h.model.restoreProfilesFromBackup()
        #expect(try Data(contentsOf: Self.profilesFile(h.storeDirectory)) == Self.corruptProfiles)

        await h.model.restoreCleanupRecords()
        #expect(h.model.canRestoreProfiles)
        await h.model.restoreProfilesFromBackup()
        #expect(h.model.storeStatus == .ready)
        #expect(h.model.profiles.map(\.displayName) == [UIFixtures.nameA])
        #expect(h.model.retainedProfilesCopy)

        await h.model.removeRetainedProfilesCopy()
        #expect(!h.model.retainedProfilesCopy)
        let leftovers = try FileManager.default.contentsOfDirectory(atPath: h.storeDirectory.path)
            .filter { $0.hasPrefix("profiles.corrupt-") }
        #expect(leftovers.isEmpty)
        #expect(try await h.model.profileStore.profiles().map(\.displayName) == [UIFixtures.nameA])
    }

    @Test("a restore that found no damaged file to keep offers no removal")
    func restoreWithoutRetainedCopy() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)], beforeLoad: { directory in
            try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
                .write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Self.corruptProfiles.write(to: Self.profilesFile(directory))
        })
        #expect(h.model.canRestoreProfiles)
        try FileManager.default.removeItem(at: Self.profilesFile(h.storeDirectory))

        await h.model.restoreProfilesFromBackup()

        #expect(h.model.storeStatus == .ready)
        #expect(!h.model.retainedProfilesCopy)
    }

    @Test("a restore turns automatic reconnect off, and a newer settings file refuses the restore", arguments: [1, 2])
    func restoreClearsAutomaticReconnect(settingsVersion: Int) async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let settings = Data(
            #"{"profiles":{"\#(a.id.rawValue)":{"automatic":{"reconnectAutomatically":true}}},"schemaVersion":\#(settingsVersion)}"#.utf8
        )
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
                .write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Self.corruptProfiles.write(to: Self.profilesFile(directory))
            try settings.write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        #expect(h.model.canRestoreProfiles)
        await h.model.restoreProfilesFromBackup()

        #expect(h.model.localPreferences?.reconnectAutomatically(a.id) == false)
        if settingsVersion == 1 {
            #expect(h.model.storeStatus == .ready)
            #expect(h.model.profiles.map(\.id) == [a.id])
        } else {
            #expect(h.model.storeMessage == .localPreferences(.newerVersion))
            #expect(h.model.canRestoreProfiles)
            #expect(try Data(contentsOf: Self.profilesFile(h.storeDirectory)) == Self.corruptProfiles)
        }
    }

    @Test("without a backup, recovery offers export only and nothing replaces the damaged file")
    func noBackupNoEmptyStore() async throws {
        let h = try await UIHarness.make(beforeLoad: { directory in
            try Self.corruptProfiles.write(to: Self.profilesFile(directory))
        })
        guard case .recovery(let report) = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(!report.backupAvailable)
        #expect(!h.model.canRestoreProfiles)

        await h.model.restoreProfilesFromBackup()
        // Even with the flag forced on, removal is refused while in recovery,
        // where the store call would delete the damaged primary itself.
        h.model.retainedProfilesCopy = true
        await h.model.removeRetainedProfilesCopy()
        #expect(try Data(contentsOf: Self.profilesFile(h.storeDirectory)) == Self.corruptProfiles)

        let export = h.base.appendingPathComponent("diagnostic.json")
        await h.model.exportDiagnostic(to: export)
        let exported = try Data(contentsOf: export)
        #expect(exported.range(of: Self.corruptProfiles) == nil)
        #expect(try JSONSerialization.jsonObject(with: exported) is [String: Any])
    }

    @Test("a store from a newer version shows update-required and offers no restore")
    func newerVersion() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)], beforeLoad: { directory in
            try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
                .write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Data("{\"profiles\":[],\"schemaVersion\":7}".utf8).write(to: Self.profilesFile(directory))
        })
        #expect(h.model.newerStoreVersion == 7)
        #expect(!h.model.canRestoreProfiles)
        await h.model.restoreProfilesFromBackup()
        #expect(try Data(contentsOf: Self.profilesFile(h.storeDirectory)) == Data("{\"profiles\":[],\"schemaVersion\":7}".utf8))
    }
}

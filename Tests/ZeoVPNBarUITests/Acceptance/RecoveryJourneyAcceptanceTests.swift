import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD journey "Recover corrupt profile storage"; brief D7 (U6–U8, U11), M6
/// constraint 1, A3 R1b-5. Driven through the model's recovery actions.
@Suite("Acceptance: recovery journeys", .timeLimit(.minutes(1)))
@MainActor
struct RecoveryJourneyAcceptanceTests {
    static let corruptProfiles = Data("{\"acc-sentinel\":\"corrupt-profiles-4b77\",".utf8)
    static let corruptManifest = Data("{\"acc-sentinel\":\"corrupt-manifest-0d21\",".utf8)

    private func url(_ paths: ProfileStorePaths, _ name: String) -> URL {
        AccFixtures.storeDirectory(paths).appendingPathComponent(name)
    }

    @Test("a corrupt profile store blocks every profile action, reaches no coordinator path from Connect, exports only metadata, and restores from backup")
    func corruptProfileStore() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        try Self.corruptProfiles.write(to: url(paths, "profiles.json"))
        let rig = AccRig.make(paths: paths)
        await rig.model.start()

        guard case .recovery(let report) = rig.model.storeStatus else {
            Issue.record("not in recovery: \(rig.model.storeStatus)")
            return
        }
        #expect(report.backupAvailable)
        #expect(rig.model.profiles.isEmpty)
        #expect(rig.model.canRestoreProfiles)
        #expect(rig.model.profileEditingBlock == .storeUnavailable)

        // Every profile action a view could still hold an ID for.
        let editor = ProfileEditor(model: rig.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile New", endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .profileEditingBlocked(.storeUnavailable))
        #expect(await rig.model.save(ProfileDraft(profile), mode: .edit(profile.id)) == .failed(.profileEditingBlocked(.storeUnavailable)))
        await rig.model.connect(profile.id)
        await rig.model.replaceSavedCredential(profile.id)
        await rig.model.deleteProfile(profile.id)
        #expect(rig.model.profileMessages[profile.id] == .profileEditingBlocked(.storeUnavailable))
        #expect(rig.model.runtimeStates.isEmpty)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.backend.secretOperations.isEmpty)
        #expect(try Data(contentsOf: url(paths, "profiles.json")) == Self.corruptProfiles)

        // The diagnostic is the store's own report: no corrupt bytes.
        let export = paths.baseDirectory.appendingPathComponent("diagnostic.json")
        await rig.model.exportDiagnostic(to: export)
        let exported = try Data(contentsOf: export)
        #expect(!exported.isEmpty)
        #expect(String(decoding: exported, as: UTF8.self).contains("corrupt-profiles-4b77") == false)

        await rig.model.restoreProfilesFromBackup()
        #expect(rig.model.storeStatus == .ready)
        #expect(rig.model.profiles.map(\.id) == [profile.id])
        #expect(rig.model.retainedProfilesCopy)
        #expect(rig.model.connectControl(for: profile) == .connect)
        await rig.model.removeRetainedProfilesCopy()
        #expect(rig.model.notice == .retainedCopyRemoved)
        #expect(!rig.model.retainedProfilesCopy)
    }

    @Test("no validated backup: Restore is not offered and nothing replaces the damaged file (R1b-5 store)")
    func noBackupOffersExportOnly() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile("Profile QQ")])
        for name in ["profiles.json", "profiles.backup.json"] {
            let text = try String(contentsOf: url(paths, name), encoding: .utf8)
            try Data(text.replacingOccurrences(of: "Profile QQ", with: "Profile Q\u{2028}Q").utf8).write(to: url(paths, name))
        }
        let damaged = try Data(contentsOf: url(paths, "profiles.json"))
        let rig = AccRig.make(paths: paths)
        await rig.model.start()

        guard case .recovery(let report) = rig.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(report.reason == .validationFailed(.invalidDisplayName))
        #expect(!report.backupAvailable)
        #expect(!rig.model.canRestoreProfiles)
        #expect(rig.model.newerStoreVersion == nil)
        #expect(!UIText.recoveryReason(report.reason).lowercased().contains("restor"))
        await rig.model.restoreProfilesFromBackup()
        await rig.model.removeRetainedProfilesCopy()
        #expect(try Data(contentsOf: url(paths, "profiles.json")) == damaged)
        #expect(rig.model.storeMessage == nil)
    }

    @Test("a store from a newer version offers no Restore even with a backup, and is never changed")
    func newerVersion() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile()])
        let text = try String(contentsOf: url(paths, "profiles.json"), encoding: .utf8)
        let marker = "\"schemaVersion\":\(VPNProfileContract.schemaVersion)"
        #expect(text.contains(marker))
        let future = Data(text.replacingOccurrences(of: marker, with: "\"schemaVersion\":99").utf8)
        try future.write(to: url(paths, "profiles.json"))
        let rig = AccRig.make(paths: paths)
        await rig.model.start()

        #expect(rig.model.newerStoreVersion == 99)
        guard case .recovery(let report) = rig.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(report.backupAvailable)
        #expect(!rig.model.canRestoreProfiles)
        await rig.model.restoreProfilesFromBackup()
        #expect(try Data(contentsOf: url(paths, "profiles.json")) == future)
    }

    @Test("with both files damaged, profile Restore waits for the cleanup records; then both recover")
    func bothDamaged() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        let keeper = try AccFixtures.profile("Profile A")
        try await AccFixtures.seed(paths, profiles: [keeper, doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        await first.model.deleteProfile(doomed.id)
        #expect(first.model.pendingDeletions.map(\.id) == [doomed.id])
        try Self.corruptProfiles.write(to: url(paths, "profiles.json"))
        try Self.corruptManifest.write(to: url(paths, "cleanup-manifest.json"))

        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()
        #expect(rig.model.manifestInRecovery)
        guard case .recovery = rig.model.storeStatus else {
            Issue.record("profiles not in recovery")
            return
        }
        #expect(!rig.model.canRestoreProfiles)
        await rig.model.restoreProfilesFromBackup()
        #expect(try Data(contentsOf: url(paths, "profiles.json")) == Self.corruptProfiles)

        await rig.model.restoreCleanupRecords()
        #expect(!rig.model.manifestInRecovery)
        #expect(rig.model.canRestoreProfiles)
        await rig.model.restoreProfilesFromBackup()
        #expect(rig.model.storeStatus == .ready)
        #expect(rig.model.profiles.map(\.id) == [keeper.id])
        #expect(rig.model.pendingDeletions.map(\.id) == [doomed.id])
        // Cleanup resumed once both were readable.
        #expect(rig.helper.count(.recover(doomed.id)) >= 1)
    }

    /// M6 constraint 1 and D7: with the cleanup records unreadable, a profile
    /// whose deletion was recorded but not finished (tombstone written, catalog
    /// not yet updated) is listed again. Nothing may change it; after restore
    /// it is hidden and its cleanup finishes.
    @Test("a crash-window profile listed during cleanup-record recovery cannot be edited, deleted, or connected, and is cleaned up after restore")
    func crashWindowProfileDuringManifestRecovery() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let beforeDelete = try Data(contentsOf: url(paths, "profiles.json"))
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        await first.model.deleteProfile(doomed.id)
        #expect(first.model.pendingDeletions.map(\.id) == [doomed.id])
        // Crash window: the catalog still lists the tombstoned profile.
        try beforeDelete.write(to: url(paths, "profiles.json"))
        try Self.corruptManifest.write(to: url(paths, "cleanup-manifest.json"))

        let helper = AccHelper(createsSucceed: true, releaseReply: .alreadyAbsent)
        let rig = AccRig.make(paths: paths, helper: helper)
        await rig.model.start()
        #expect(rig.model.manifestInRecovery)
        #expect(rig.model.profiles.map(\.id) == [doomed.id])
        #expect(rig.model.profileEditingBlock == .cleanupRecordsNeedRecovery)
        #expect(rig.model.connectControl(for: doomed) == .unavailable(.cleanupRecordsNeedRecovery))
        #expect(rig.model.pendingDeletions.isEmpty)

        let listed = try Data(contentsOf: url(paths, "profiles.json"))
        let editor = ProfileEditor(model: rig.model, mode: .edit(doomed.id))
        editor.draft.displayName = "Profile Resurrected"
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .profileEditingBlocked(.cleanupRecordsNeedRecovery))
        let creator = ProfileEditor(model: rig.model, mode: .create)
        creator.draft = ProfileDraft(displayName: "Profile C", endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(await creator.save() == false)
        await rig.model.deleteProfile(doomed.id)
        #expect(rig.model.profileMessages[doomed.id] == .profileEditingBlocked(.cleanupRecordsNeedRecovery))
        await rig.model.connect(doomed.id)
        #expect(helper.calls.isEmpty)
        #expect(rig.backend.secretOperations.isEmpty)
        #expect(try Data(contentsOf: url(paths, "profiles.json")) == listed)

        await rig.model.restoreCleanupRecords()
        #expect(!rig.model.manifestInRecovery)
        #expect(rig.model.retainedManifestCopy)
        #expect(rig.model.profiles.isEmpty)
        #expect(rig.model.pendingDeletions.isEmpty)
        #expect(helper.count(.recover(doomed.id)) == 1)
        #expect(try await rig.model.profileStore.cleanupEntries().isEmpty)
        let fresh = ProfileStore(paths: paths)
        try await fresh.load()
        #expect(try await fresh.profiles().isEmpty)
    }

    @Test("discarding the cleanup records loses the pending deletion and lease records, and unblocks editing")
    func discardCleanupRecords() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        let keeper = try AccFixtures.profile("Profile A")
        try await AccFixtures.seed(paths, profiles: [keeper, doomed], intents: [(doomed.id, AccFixtures.newOperation()), (keeper.id, AccFixtures.newOperation())])
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        await first.model.deleteProfile(doomed.id)
        try Self.corruptManifest.write(to: url(paths, "cleanup-manifest.json"))

        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()
        #expect(rig.model.manifestInRecovery)
        await rig.model.discardCleanupRecords()
        #expect(!rig.model.manifestInRecovery)
        #expect(!rig.model.retainedManifestCopy)
        #expect(rig.model.profileEditingBlock == nil)
        #expect(rig.model.pendingDeletions.isEmpty)
        #expect(rig.model.profilesWithLeaseRecords.isEmpty)
        #expect(try await rig.model.profileStore.leaseIntents().isEmpty)
        #expect(rig.model.profiles.map(\.id) == [keeper.id])
    }
}

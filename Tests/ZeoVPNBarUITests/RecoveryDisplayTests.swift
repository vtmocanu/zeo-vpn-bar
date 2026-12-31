import Foundation
import ProfileStore
import Testing
@testable import ZeoVPNBarUI

/// PRD #51: one block per storage problem, with today's actions.
@Suite("Storage recovery display", .timeLimit(.minutes(1)))
@MainActor
struct RecoveryDisplayTests {
    private static func profiles(
        newer: Int? = nil, backup: Bool = false, canRestore: Bool = false, cleanup: Bool = false
    ) -> RecoveryBlock {
        .profiles(reason: "The file is not valid.", newerVersion: newer, backupAvailable: backup,
                  canRestore: canRestore, cleanupInRecovery: cleanup)
    }

    @Test("an unreadable store offers only Try Again, with its reason")
    func unreadable() {
        let block = RecoveryBlock.unreadable("Reason.")
        #expect(block.actions == [.tryAgain])
        #expect(block.body == ["Nothing was changed.", "Reason."])
    }

    @Test("Restore is offered only when the model allows it; otherwise the block says why")
    func damagedProfiles() {
        let restorable = Self.profiles(backup: true, canRestore: true)
        #expect(restorable.actions == [.restoreProfiles, .exportDiagnostic])
        #expect(restorable.body[0] == "The file is not valid. It has not been changed.")
        #expect(restorable.body[1].hasPrefix("A valid backup is available."))
        #expect(restorable.body.last == RecoveryBlock.restoreRemoves)
        #expect(RecoveryBlock.restoreRemoves.contains("the checks of every VPN, also of a VPN that needs a newer version"))
        let none = Self.profiles()
        #expect(!none.body.contains(RecoveryBlock.restoreRemoves))
        #expect(none.actions == [.exportDiagnostic])
        #expect(none.body[1].hasPrefix("No valid backup is available"))
        let blocked = Self.profiles(backup: true, cleanup: true)
        #expect(blocked.actions == [.exportDiagnostic])
        #expect(blocked.body[1].contains("once the cleanup records are recovered"))
        // Without a backup, recovering the cleanup records would not help.
        #expect(Self.profiles(cleanup: true).body[1].hasPrefix("No valid backup is available"))
    }

    @Test("a newer file names its format and never offers a restore, even with a backup")
    func newerVersion() {
        let block = Self.profiles(newer: 9, backup: true)
        #expect(block.actions == [.exportDiagnostic])
        #expect(block.body.count == 1)
        #expect(block.body[0].contains("format 9") && block.body[0].contains("has not been changed"))
    }

    @Test("damaged cleanup records offer Restore and Discard, and say what a discard loses")
    func cleanupRecords() throws {
        let block = RecoveryBlock.cleanupRecords
        #expect(block.actions == [.restoreCleanupRecords, .discardCleanupRecords])
        #expect(try #require(block.note).contains("pending deletions"))
        #expect(!RecoveryBlock.Action.discardCleanupRecords.repairs)
    }

    @Test("a retained copy offers one button per kept file, and nothing without one")
    func retainedCopy() {
        #expect(RecoveryBlock.retainedCopy(profiles: false, cleanupRecords: false) == nil)
        #expect(RecoveryBlock.retainedCopy(profiles: true, cleanupRecords: false)?.actions == [.removeProfilesCopy])
        #expect(RecoveryBlock.retainedCopy(profiles: false, cleanupRecords: true)?.actions == [.removeCleanupRecordsCopy])
        #expect(RecoveryBlock.retainedCopy(profiles: true, cleanupRecords: true)?.actions == [.removeProfilesCopy, .removeCleanupRecordsCopy])
    }

    @Test("both files damaged: a valid backup is offered only once the cleanup records are recovered")
    func bothDamaged() async throws {
        let h = try await UIHarness.make(profiles: [UIFixtures.profile("Work VPN")], beforeLoad: { directory in
            let file = directory.appendingPathComponent("profiles.json")
            try Data(contentsOf: file).write(to: directory.appendingPathComponent("profiles.backup.json"))
            for name in ["profiles.json", "cleanup-manifest.json"] {
                try Data("{".utf8).write(to: directory.appendingPathComponent(name))
            }
        })
        guard case .recovery(let before) = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(before.backupAvailable)
        #expect(h.model.manifestInRecovery)
        #expect(!h.model.canRestoreProfiles)
        await h.model.discardCleanupRecords()
        #expect(!h.model.manifestInRecovery)
        // Independent problems: the profiles still need their own recovery.
        guard case .recovery = h.model.storeStatus else {
            Issue.record("the profile list's problem went away with the cleanup records")
            return
        }
        #expect(h.model.canRestoreProfiles)
        await h.model.restoreProfilesFromBackup()
        #expect(h.model.storeStatus == .ready)
        #expect(h.model.profiles.map(\.displayName) == ["Work VPN"])
    }
}

@Test("profiles that would not fit their file: the text says that nothing was saved, and what to do")
func profilesTooLargeText() {
    let text = UIMessage.profileStore(.profilesTooLarge).text
    #expect(text.hasPrefix("Nothing was saved") && text.contains("Remove routes, names or servers") && text.contains("delete a VPN"))
    #expect(UIMessage.runtime(.profileStore(.profilesTooLarge)).text == text)
    let full = UIMessage.runtime(.profileStore(.cleanupRecordsFull)).text
    #expect(full.hasPrefix("Nothing was changed") && full.contains("Quit Zeo and open it again"))
}

@Suite("A restore that failed after the VPNs' checks were removed")
struct RestoreAfterClearingTextTests {
    @Test(arguments: [
        UIMessage.localPreferences(.newerVersion), .localPreferences(.tooLarge), .checksNotCleared(.notConfirmed),
        .profileStore(.writeOutcomeUnknown), .unexpected,
    ])
    func saysWhatChanged(_ reason: UIMessage) {
        let text = UIMessage.checksWereCleared(reason).text
        #expect(!text.contains("Nothing was changed") && !text.contains("could not be changed"))
        #expect(text.hasSuffix(" The checks of your VPNs were removed and do not come back."))
    }

    @Test func anUnconfirmedClearingLeavesItOpen() {
        #expect(UIMessage.checksNotCleared(.notConfirmed).text
            == "The profiles were not restored, because Zeo could not confirm that the checks of your VPNs were removed. Restore again.")
    }
}

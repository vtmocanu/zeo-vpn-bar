/// One storage problem as a block: what is wrong, what it means, and the
/// actions the app has for it. Independent problems are separate blocks.
struct RecoveryBlock: Equatable, Sendable {
    enum Action: Equatable, Sendable {
        case tryAgain
        case restoreProfiles
        case exportDiagnostic
        case restoreCleanupRecords
        case discardCleanupRecords
        case removeProfilesCopy
        case removeCleanupRecordsCopy

        var title: String {
            switch self {
            case .tryAgain: return "Try Again"
            case .restoreProfiles: return "Restore from Backup"
            case .exportDiagnostic: return "Export Diagnostic…"
            case .restoreCleanupRecords: return "Restore Cleanup Records"
            case .discardCleanupRecords: return "Discard…"
            case .removeProfilesCopy: return "Remove Retained Profiles Copy"
            case .removeCleanupRecordsCopy: return "Remove Retained Cleanup Records Copy"
            }
        }

        /// The step that repairs the problem, drawn as the main button.
        var repairs: Bool { self == .restoreProfiles || self == .restoreCleanupRecords || self == .tryAgain }
    }

    let title: String
    let body: [String]
    /// Below the buttons.
    var note: String?
    let actions: [Action]

    /// The store could not be opened at all.
    static func unreadable(_ message: String) -> Self {
        Self(title: "Profiles could not be read", body: ["Nothing was changed.", message], actions: [.tryAgain])
    }

    /// `canRestore` is the model's own rule, so the block and the action agree.
    static func profiles(
        reason: String, newerVersion: Int?, backupAvailable: Bool, canRestore: Bool, cleanupInRecovery: Bool
    ) -> Self {
        if let newerVersion {
            return Self(
                title: "Your profiles were saved by a newer version",
                body: ["They use format \(newerVersion), which this version of Zeo VPN Bar cannot open. Update the app to use them. The file has not been changed."],
                actions: [.exportDiagnostic]
            )
        }
        let next: String
        if canRestore {
            next = "A valid backup is available. Restoring it keeps a copy of the damaged file."
        } else if backupAvailable, cleanupInRecovery {
            next = "Restoring from backup is available once the cleanup records are recovered."
        } else {
            next = "No valid backup is available to restore. Export a diagnostic to get help."
        }
        return Self(title: "The profile list is damaged", body: [reason + " It has not been changed.", next] + (canRestore ? [restoreRemoves] : []),
                    actions: canRestore ? [.restoreProfiles, .exportDiagnostic] : [.exportDiagnostic])
    }

    /// Shown above the button, which asks nothing more.
    static let restoreRemoves = "The restore first removes the checks of every VPN, also of a VPN that needs a newer version of Zeo, "
        + "and turns off automatic reconnect for all of them. Both stay that way also if the restore then fails. The checks of this Mac stay."

    static let cleanupRecords = Self(
        title: "Cleanup records are damaged",
        body: ["These records track deletions in progress and what the helper holds. Profiles cannot be changed, deleted, or connected until they are restored or discarded, and a listed profile may already be pending deletion. The damaged file has not been changed."],
        note: "Discarding loses pending deletions and helper lease records. Saved credentials of deleted profiles may stay in the Keychain, and helper leases may stay until the helper is removed.",
        actions: [.restoreCleanupRecords, .discardCleanupRecords]
    )

    /// Nil when no copy is kept.
    static func retainedCopy(profiles: Bool, cleanupRecords: Bool) -> Self? {
        guard profiles || cleanupRecords else { return nil }
        return Self(
            title: "A copy of the damaged file is kept",
            body: ["It was kept when the file was restored. You can remove it here only until you quit the app."],
            actions: (profiles ? [.removeProfilesCopy] : []) + (cleanupRecords ? [.removeCleanupRecordsCopy] : [])
        )
    }
}

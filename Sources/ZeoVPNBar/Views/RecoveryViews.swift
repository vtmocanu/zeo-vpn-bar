import AppKit
import ProfileStore
import SwiftUI

/// Shown instead of the profile list while the profile store needs
/// recovery. The damaged file is never replaced with an empty store here.
struct RecoveryView: View {
    let model: AppModel
    let report: RecoveryReport

    var body: some View {
        RecoveryPage(introduction: "Profiles cannot be edited or connected until this is resolved.") {
            RecoveryBlockView(block: .profiles(
                reason: UIText.recoveryReason(report.reason), newerVersion: model.newerStoreVersion,
                backupAvailable: report.backupAvailable, canRestore: model.canRestoreProfiles,
                cleanupInRecovery: model.manifestInRecovery
            )) { action in
                switch action {
                case .restoreProfiles: Task { await model.restoreProfilesFromBackup() }
                case .exportDiagnostic: export()
                default: break
                }
            }
            if model.manifestInRecovery {
                CleanupRecordsBanner(model: model)
            }
            if let message = model.storeMessage {
                Text(verbatim: message.text)
                    .foregroundStyle(StatusColor.bad)
            }
        }
    }

    private func export() {
        guard let url = model.dependencies.systemActions.reportDestination(suggestedName: "zeo-vpn-bar-diagnostic.json") else { return }
        Task { await model.exportDiagnostic(to: url) }
    }
}

/// A deleted profile whose cleanup is not finished.
struct PendingDeletionView: View {
    let model: AppModel
    let row: PendingDeletion
    @State private var confirmingRetryAnyway = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: row.title)
                .font(.title.bold())
                .accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 10) {
                Text("This profile was deleted, but its cleanup is not finished.")
                outcome(.done, "Removed from your profiles")
                ForEach(Array(row.steps.enumerated()), id: \.offset) { _, step in
                    outcome(step.outcome, step.text)
                }
                if let rest = row.rest { Text(verbatim: rest) }
            }
            .pageCard()
            if let message = model.profileMessages[row.id] {
                Text(verbatim: message.text)
                    .foregroundStyle(StatusColor.bad)
            }
            HStack {
                Button("Retry Cleanup") { Task { await model.retryCleanup(row.id) } }
                if row.hasPermanentFailure {
                    Button("Retry Anyway…") { confirmingRetryAnyway = true }
                }
            }
        }
        .confirmationDialog("Retry steps that failed permanently?", isPresented: $confirmingRetryAnyway) {
            Button("Retry Anyway") { Task { await model.retryCleanup(row.id, includingPermanentFailures: true) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("These steps failed in a way that retrying is not expected to fix. Each is tried once more.")
        }
    }

    /// The text says the outcome too, so the symbol is hidden from VoiceOver.
    private func outcome(_ outcome: PendingCleanupStep.Outcome, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Group {
                switch outcome {
                case .done: Image(systemName: "checkmark.circle.fill").foregroundStyle(StatusColor.good)
                case .pending: Image(systemName: "clock").foregroundStyle(StatusColor.quiet)
                case .failed: Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(StatusColor.warning)
                }
            }
            .frame(width: 18)
            .accessibilityHidden(true)
            Text(verbatim: text)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

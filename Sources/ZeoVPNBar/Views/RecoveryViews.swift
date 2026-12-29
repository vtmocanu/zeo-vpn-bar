import AppKit
import ProfileStore
import SwiftUI

/// Shown instead of the profile list while the profile store needs
/// recovery. The damaged file is never replaced with an empty store here.
struct RecoveryView: View {
    let model: AppModel
    let report: RecoveryReport

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let version = model.newerStoreVersion {
                Text(verbatim: "Your profiles were saved by a newer version of Zeo VPN Bar (format \(version)). Update the app to use them. The file has not been changed.")
            } else {
                Text("Profile storage could not be read. The file has not been changed, and profiles cannot be edited meanwhile.")
                Text(verbatim: UIText.recoveryReason(report.reason))
                    .foregroundStyle(.secondary)
                if !report.backupAvailable {
                    Text("No valid backup is available to restore. Export a diagnostic to get help.")
                        .foregroundStyle(.secondary)
                }
            }
            if model.manifestInRecovery {
                CleanupRecordsBanner(model: model)
            }
            HStack {
                if model.canRestoreProfiles {
                    Button("Restore from Backup") { Task { await model.restoreProfilesFromBackup() } }
                }
                Button("Export Diagnostic…") { export() }
            }
            if report.backupAvailable, model.newerStoreVersion == nil, model.manifestInRecovery {
                Text("Restoring from backup is available once the cleanup records are recovered.")
                    .foregroundStyle(.secondary)
            }
            if let message = model.storeMessage {
                Text(verbatim: message.text)
                    .foregroundStyle(.red)
            }
        }
        .padding()
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "zeo-vpn-bar-diagnostic.json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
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
            }
            .pageCard()
            if let message = model.profileMessages[row.id] {
                Text(verbatim: message.text)
                    .foregroundStyle(.red)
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
                case .pending: Image(systemName: "clock").foregroundStyle(.secondary)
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

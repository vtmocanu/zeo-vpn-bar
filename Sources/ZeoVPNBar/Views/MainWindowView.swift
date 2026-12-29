import AppKit
import SwiftUI
import VPNCore

/// The main window. A profile store in recovery replaces the whole content.
struct MainWindowView: View {
    let model: AppModel

    var body: some View {
        Group {
            switch model.storeStatus {
            case .loading:
                ProgressView()
            case .unreadable(let message):
                UnreadableStoreView(model: model, message: message)
            case .recovery(let report):
                RecoveryView(model: model, report: report)
            case .ready:
                ProfilesView(model: model)
            }
        }
        .frame(minWidth: 680, minHeight: 440)
    }
}

enum SidebarItem: Hashable {
    case profile(ProfileID)
    case pendingDeletion(ProfileID)
}

/// Profiles and pending deletions, with the selected item's detail.
struct ProfilesView: View {
    let model: AppModel
    @State private var selection: SidebarItem?
    @State private var editor: ProfileEditor?

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section("Profiles") {
                    ForEach(model.profiles) { profile in
                        Text(verbatim: sidebarName(profile))
                            .tag(SidebarItem.profile(profile.id))
                    }
                }
                if !model.pendingDeletions.isEmpty {
                    Section("Pending deletion") {
                        ForEach(model.pendingDeletions) { row in
                            Text(verbatim: row.title)
                                .tag(SidebarItem.pendingDeletion(row.id))
                        }
                    }
                }
            }
            .toolbar {
                Button("New Profile") {
                    editor = ProfileEditor(model: model, mode: .create)
                }
                .disabled(model.profileEditingBlock != nil)
            }
        } detail: {
            VStack(alignment: .leading, spacing: 12) {
                StatusBanners(model: model)
                detail
                Spacer(minLength: 0)
            }
            .padding()
        }
        .sheet(item: $editor) { editor in
            ProfileEditorView(editor: editor) { selection = .profile($0) }
        }
        .modifier(WindowRequestConsumer(model: model, editorIsOpen: editor != nil) { request in
            switch request {
            case .profile(let id): selection = .profile(id)
            case .newProfile: editor = ProfileEditor(model: model, mode: .create)
            }
        })
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .profile(let id):
            if let profile = model.profiles.first(where: { $0.id == id }) {
                // A question about one profile, such as Delete, must close with
                // it and never carry over to the next one selected.
                ProfileDetailView(model: model, profile: profile) { editor = ProfileEditor(model: model, mode: .edit(id)) }
                    .id(id)
            } else {
                Text("Select a profile.")
            }
        case .pendingDeletion(let id):
            if let row = model.pendingDeletions.first(where: { $0.id == id }) {
                PendingDeletionView(model: model, row: row)
                    .id(id)
            } else {
                Text("Select a profile.")
            }
        case nil:
            Text(model.profiles.isEmpty ? "Create a profile to get started." : "Select a profile.")
        }
    }

    /// Without readable cleanup records, a listed profile may already be
    /// pending deletion.
    private func sidebarName(_ profile: VPNProfile) -> String {
        let name = DisplayText.sanitize(profile.displayName)
        return model.manifestInRecovery ? name + " (may be pending deletion)" : name
    }
}

/// Helper status, cleanup-record recovery, retained copies, and notices.
struct StatusBanners: View {
    let model: AppModel

    var body: some View {
        HelperBanner(model: model)
        if model.manifestInRecovery {
            CleanupRecordsBanner(model: model)
        }
        if model.retainedProfilesCopy || model.retainedManifestCopy {
            RetainedCopyBanner(model: model)
        }
        if let message = model.cleanupResumeMessage {
            Text(verbatim: message.text)
                .foregroundStyle(.red)
        }
        if let message = model.storeMessage {
            Text(verbatim: message.text)
                .foregroundStyle(.red)
        }
        ForEach(model.identityCleanupFailures.keys.sorted { $0.rawValue < $1.rawValue }, id: \.self) { identity in
            if let message = model.identityCleanupFailures[identity] {
                HStack {
                    Text(verbatim: "Client certificate copy cleanup failed (" + String(identity.rawValue.prefix(8)) + "). " + message.text)
                        .foregroundStyle(.red)
                    Button("Retry Certificate Cleanup") { Task { await model.discardClientIdentity(identity) } }
                }
            }
        }
        if let notice = model.notice {
            HStack {
                Text(verbatim: UIText.notice(notice))
                Button("Dismiss") { model.notice = nil }
            }
        }
    }
}

struct HelperBanner: View {
    let model: AppModel
    @State private var explainingInstall = false
    @State private var confirmingRemoval = false
    @State private var confirmingRemoveAnyway = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: model.helperStatus.summary)
            if case .notInstalled = model.helperStatus, !model.profilesWithLeaseRecords.isEmpty {
                Text("Helper lease records remain for some profiles. Their cleanup finishes when the helper is reinstalled.")
                    .foregroundStyle(.secondary)
            }
            HStack {
                ForEach(model.helperStatus.actions, id: \.title) { action in
                    Button(action.title) { choose(action) }
                }
            }
            if let message = model.helperMessage {
                Text(verbatim: message.text)
                    .foregroundStyle(.red)
            }
        }
        .alert("Install the privileged helper?", isPresented: $explainingInstall) {
            Button("Install") { Task { await model.performHelperAction(.installHelper) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Connecting needs a helper that runs with administrator privileges to manage network resources for each profile. macOS asks you to approve it in System Settings.")
        }
        .confirmationDialog("Remove the privileged helper?", isPresented: $confirmingRemoval) {
            Button("Remove Helper", role: .destructive) { Task { await model.performHelperAction(.removeHelper) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The helper stops accepting new leases, cleans up every helper lease, and is then removed. Connecting stops working until it is installed again.")
        }
        .confirmationDialog("Remove the helper anyway?", isPresented: $confirmingRemoveAnyway) {
            Button("Remove Anyway", role: .destructive) { Task { await model.performHelperAction(.removeAnyway) } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text(verbatim: UIText.removeAnywayWarning(model.helperRemovalIncompleteNames()))
        }
    }

    private func choose(_ action: HelperAction) {
        switch action {
        case .installHelper:
            explainingInstall = true
        case .removeHelper:
            // Refuse before confirming; the model checks again when it runs.
            let blocking = model.profilesBlockingHelperRemoval()
            if blocking.isEmpty {
                confirmingRemoval = true
            } else {
                model.helperMessage = .helperRemovalBlocked(profiles: blocking)
            }
        case .removeAnyway:
            confirmingRemoveAnyway = true
        case .openSystemSettings, .checkAgain, .resumeHelper, .retryRemoval:
            Task { await model.performHelperAction(action) }
        }
    }
}

struct CleanupRecordsBanner: View {
    let model: AppModel
    @State private var confirmingDiscard = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Cleanup records are damaged. Profiles cannot be changed, deleted, or connected until they are restored or discarded. The damaged file has not been changed.")
            HStack {
                Button("Restore Cleanup Records") { Task { await model.restoreCleanupRecords() } }
                Button("Discard…", role: .destructive) { confirmingDiscard = true }
            }
        }
        .confirmationDialog("Discard the cleanup records?", isPresented: $confirmingDiscard) {
            Button("Discard Cleanup Records", role: .destructive) { Task { await model.discardCleanupRecords() } }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Pending profile deletions and helper lease records in them are lost. Saved credentials of deleted profiles may stay in the Keychain, and helper leases may stay until the helper is removed.")
        }
    }
}

struct RetainedCopyBanner: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("A copy of the damaged file was kept when it was restored.")
            HStack {
                if model.retainedProfilesCopy {
                    Button("Remove Retained Profiles Copy") { Task { await model.removeRetainedProfilesCopy() } }
                }
                if model.retainedManifestCopy {
                    Button("Remove Retained Cleanup Records Copy") { Task { await model.removeRetainedManifestCopy() } }
                }
            }
        }
    }
}

struct UnreadableStoreView: View {
    let model: AppModel
    let message: UIMessage

    var body: some View {
        VStack(spacing: 12) {
            Text("Profiles could not be read. Nothing was changed.")
            Text(verbatim: message.text)
            Button("Try Again") { Task { await model.loadStores() } }
        }
        .padding()
    }
}

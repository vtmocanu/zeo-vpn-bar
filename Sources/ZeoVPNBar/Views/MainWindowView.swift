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

/// Profiles and pending deletions, with the selected item's detail.
struct ProfilesView: View {
    let model: AppModel
    @State private var selection: SidebarItem?
    @State private var editor: ProfileEditor?

    /// `editor` is an editor that is open from the start.
    init(model: AppModel, editor: ProfileEditor? = nil) {
        self.model = model
        _editor = State(initialValue: editor)
    }

    var body: some View {
        // A container of its own: the sheet below belongs to it, so an open
        // editor survives when the first saved profile replaces the setup page.
        VStack(spacing: 0) {
            if model.showsSetup {
                SetupView(model: model) { editor = ProfileEditor(model: model, mode: .create, preset: $0) }
            } else {
                profileList
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onChange(of: model.settledSidebar) { _, lists in
            // The lists as published: the model's own may be newer by now.
            if let lists {
                selection = SidebarItem.settled(selection, profiles: lists.profiles, pending: lists.pending)
            }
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

    private var profileList: some View {
        NavigationSplitView {
            List(selection: Binding(
                get: { selection },
                set: { selection = SidebarItem.chosen($0, over: selection, profiles: model.profiles.map(\.id)) }
            )) {
                Section("Profiles") {
                    ForEach(model.profiles) { profile in
                        sidebarRow(profile)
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
            // Below the list, so it stays in view with any number of profiles.
            .safeAreaInset(edge: .bottom, spacing: 0) { newProfile }
            .navigationSplitViewColumnWidth(min: 190, ideal: 230, max: 340)
        } detail: {
            VStack(alignment: .leading, spacing: 12) {
                StatusBanners(model: model)
                detail
                Spacer(minLength: 0)
            }
            .padding()
        }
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

    private func sidebarRow(_ profile: VPNProfile) -> some View {
        SidebarRowView(
            name: DisplayText.sanitize(profile.displayName),
            status: ProfileStatusDisplay(
                model.runtimeStates[profile.id] ?? .disconnected, details: model.connectionDetails[profile.id],
                reconnect: model.shownReconnect(profile.id)
            ),
            mayBePendingDeletion: model.manifestInRecovery
        )
    }

    private var newProfile: some View {
        Button {
            editor = ProfileEditor(model: model, mode: .create)
        } label: {
            Label("New Profile", systemImage: "plus")
                .frame(maxWidth: .infinity)
        }
        .accessibilityLabel("New Profile")
        .disabled(model.profileEditingBlock != nil)
        .controlSize(.large)
        .padding(10)
        .background(.bar)
    }
}

/// Helper status, cleanup-record recovery, retained copies, and notices.
struct StatusBanners: View {
    let model: AppModel
    /// The setup page shows the helper in its first step instead.
    var includesHelper = true

    var body: some View {
        if includesHelper { HelperBanner(model: model) }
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

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: model.helperStatus.summary)
            HelperControls(model: model, actions: model.helperStatus.actions)
        }
    }
}

/// What the helper's status offers, with the questions that come first, the
/// notice on leases that remain, and the last action's error.
struct HelperControls: View {
    let model: AppModel
    let actions: [HelperAction]
    @State private var explainingInstall = false
    @State private var confirmingRemoval = false
    @State private var confirmingRemoveAnyway = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if case .notInstalled = model.helperStatus, !model.profilesWithLeaseRecords.isEmpty {
                Text("Helper lease records remain for some profiles. Their cleanup finishes when the helper is reinstalled.")
                    .foregroundStyle(.secondary)
            }
            if !actions.isEmpty {
                HStack {
                    ForEach(actions, id: \.title) { action in
                        Button(action.title) { choose(action) }
                    }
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

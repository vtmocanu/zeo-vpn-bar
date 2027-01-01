import AppKit
import SwiftUI
import VPNCore

/// The main window. A profile store in recovery replaces the whole content.
struct MainWindowView: View {
    let model: AppModel
    @State private var showsChecks = false

    var body: some View {
        VStack(spacing: 0) {
            switch model.storeStatus {
            case .loading:
                ProgressView()
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            case .unreadable(let message):
                aboveChecks(UnreadableStoreView(model: model, message: message))
            case .recovery(let report):
                aboveChecks(RecoveryView(model: model, report: report))
            case .ready:
                ProfilesView(model: model)
            }
        }
        .modifier(QuitQuestionBar(model: model))
        .frame(minWidth: 680, minHeight: 440)
        .modifier(ChecksSheet(app: model, isOpen: $showsChecks))
    }

    /// The page scrolls, so its length must not set the window's height.
    @ViewBuilder
    private func aboveChecks(_ page: some View) -> some View {
        page.frame(minHeight: 0, idealHeight: 380, maxHeight: .infinity)
        ChecksBar(model: model.checks, isOpen: $showsChecks)
            .onChange(of: model.windowRequest, initial: true) {
                if model.takeChecksRequest() { showsChecks = true }
            }
    }
}

/// Profiles and pending deletions, with the selected item's detail.
struct ProfilesView: View {
    let model: AppModel
    @State private var selection: SidebarItem?
    @State private var editor: ProfileEditor?
    @State private var checkForm: CheckFormRequest?
    /// The checks as a sheet, while the setup page has no sidebar for them.
    @State private var showsChecks = false
    @State private var openVPNRequest: OpenVPNImportRequest?
    @State private var openVPNImport: OpenVPNImportModel?

    /// `editor` is an editor that is open from the start.
    init(model: AppModel, editor: ProfileEditor? = nil, selection: SidebarItem? = nil) {
        self.model = model
        _editor = State(initialValue: editor)
        _selection = State(initialValue: selection)
    }

    var body: some View {
        // A container of its own: the sheet below belongs to it, so an open
        // editor survives when the first saved profile replaces the setup page.
        VStack(spacing: 0) {
            if model.showsSetup {
                SetupView(
                    model: model, add: { editor = ProfileEditor(model: model, mode: .create, preset: $0) },
                    importOpenVPN: { importOpenVPN(.init()) })
                ChecksBar(model: model.checks, isOpen: $showsChecks)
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
            ProfileEditorView(editor: editor, tab: editor.opensAt) { selection = .profile($0) }
                .modifier(QuitQuestionSheet(model: model))
        }
        // Here and not on the page, so that an open form outlives the page.
        .sheet(item: $checkForm) { request in
            if let checks = model.checks {
                CheckFormView(model: checks, request: request)
                    .modifier(QuitQuestionSheet(model: model))
            }
        }
        .modifier(ChecksSheet(app: model, isOpen: $showsChecks))
        .modifier(OpenVPNImportSheet(model: model, request: $openVPNRequest, sheet: $openVPNImport) { selection = .profile($0) })
        .modifier(WindowRequestConsumer(
            model: model, editorIsOpen: editor != nil || checkForm != nil || showsChecks || openVPNRequest != nil || openVPNImport != nil
        ) { request in
            switch request {
            case .profile(let id): selection = .profile(id)
            case .newProfile: editor = ProfileEditor(model: model, mode: .create)
            case .checks: if model.showsSetup { showsChecks = true } else { selection = .checks }
            }
        })
        // The sheet is the page that was asked for.
        .onChange(of: model.windowRequest) {
            if showsChecks { _ = model.takeChecksRequest() }
        }
    }

    private func importOpenVPN(_ request: OpenVPNImportRequest) {
        switch model.dependencies.systemActions.certificateFile() {
        case .dialog: openVPNRequest = request
        case .file(let url): openVPNImport = model.openVPNImport(of: url, request)
        case .none: break
        }
    }

    private var profileList: some View {
        NavigationSplitView {
            List(selection: Binding(
                get: { selection },
                set: { selection = SidebarItem.chosen($0, over: selection, profiles: model.listedIDs) }
            )) {
                Section("Profiles") {
                    ForEach(model.profiles) { profile in
                        sidebarRow(profile)
                            .tag(SidebarItem.profile(profile.id))
                    }
                }
                if !model.newerProfiles.isEmpty {
                    Section("Needs a newer version") {
                        ForEach(model.newerProfiles) { profile in
                            Text(verbatim: DisplayText.sanitize(profile.displayName))
                                .foregroundStyle(.secondary)
                                .tag(SidebarItem.newerProfile(profile.id))
                        }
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
                Section("This Mac") {
                    HelperSidebarRow(display: HelperPageDisplay(model: model))
                        .tag(SidebarItem.helper)
                    if let checks = model.checks {
                        ChecksSidebarRow(display: ChecksSidebarDisplay(checks))
                            .tag(SidebarItem.checks)
                    }
                    Text("Settings")
                        .fontWeight(.medium)
                        .padding(.vertical, 3)
                        .tag(SidebarItem.settings)
                }
            }
            // Below the list, so it stays in view with any number of profiles.
            .safeAreaInset(edge: .bottom, spacing: 0) { newProfile }
            .navigationSplitViewColumnWidth(min: 190, ideal: 230, max: 340)
        } detail: {
            page
        }
    }

    /// One scroll area for the blocks and the page below them, so that every
    /// warning and button can be reached in the smallest window. It also keeps
    /// the full-height texts from setting the window's height.
    private var page: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                StatusBanners(model: model)
                if case .profile? = selection, let notice = HelperPageDisplay(model: model).profileNotice {
                    HelperNotice(text: notice) { selection = .helper }
                }
                detail
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // Another page starts at its top, and an open question closes with
        // the page it was asked on.
        .id(selection)
    }

    @ViewBuilder
    private var detail: some View {
        switch selection {
        case .profile(let id):
            if let profile = model.profiles.first(where: { $0.id == id }) {
                // A question about one profile, such as Delete, must close with
                // it and never carry over to the next one selected.
                ProfileDetailView(
                    model: model, profile: profile, onEdit: { if let opened = model.editor(for: id) { editor = opened } },
                    onImport: { importOpenVPN(.init(replacing: id)) },
                    onAddName: LeftOutRoutesDisplay.isAvailable ? { name in
                        // Never in place of an editor that is open.
                        if editor == nil, let opened = model.editor(for: id, adding: name) { editor = opened }
                    } : nil)
                    .id(id)
            } else {
                Text("Select a profile.")
            }
        case .newerProfile(let id):
            if let profile = model.newerProfiles.first(where: { $0.id == id }) {
                NewerProfileView(name: DisplayText.sanitize(profile.displayName), message: model.profileMessages[id]?.text,
                                 canDelete: model.profileEditingBlock == nil) { Task { await model.deleteProfile(id) } }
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
        case .helper:
            HelperPageView(model: model)
        case .checks:
            if let checks = model.checks {
                ChecksPageView(
                    model: checks, vpns: model.profiles.map { .init(id: $0.id, name: DisplayText.sanitize($0.displayName)) },
                    newerVPNs: Set(model.newerProfiles.map(\.id))
                ) {
                    checkForm = $0
                }
            }
        case .settings:
            SettingsPageView(model: model)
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
        VStack(spacing: 6) {
            newProfileButton
            if model.importsOpenVPN {
                Button("Import OpenVPN File…") { importOpenVPN(.init()) }
                    .buttonStyle(.link)
                    .disabled(model.profileEditingBlock != nil)
            }
        }
        .padding(10)
        .background(.bar)
    }

    private var newProfileButton: some View {
        Button {
            editor = ProfileEditor(model: model, mode: .create)
        } label: {
            Label("New Profile", systemImage: "plus")
                .frame(maxWidth: .infinity)
        }
        .accessibilityLabel("New Profile")
        .disabled(model.profileEditingBlock != nil)
        .controlSize(.large)
    }
}

/// Cleanup-record recovery, retained copies, and notices.
struct StatusBanners: View {
    let model: AppModel

    var body: some View {
        if model.manifestInRecovery {
            CleanupRecordsBanner(model: model)
        }
        if model.retainedProfilesCopy || model.retainedManifestCopy {
            RetainedCopyBanner(model: model)
        }
        if let message = model.cleanupResumeMessage {
            Text(verbatim: message.text)
                .foregroundStyle(StatusColor.bad)
        }
        if let message = model.storeMessage {
            Text(verbatim: message.text)
                .foregroundStyle(StatusColor.bad)
        }
        ForEach(model.identityCleanupFailures.keys.sorted { $0.rawValue < $1.rawValue }, id: \.self) { identity in
            if let message = model.identityCleanupFailures[identity] {
                HStack {
                    Text(verbatim: "Client certificate copy cleanup failed (" + String(identity.rawValue.prefix(8)) + "). " + message.text)
                        .foregroundStyle(StatusColor.bad)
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

/// What the helper's status offers, with the questions that come first, the
/// notice on leases that remain, and the last action's error.
struct HelperControls: View {
    let model: AppModel
    let actions: [HelperAction]
    /// The next step, drawn as the main button.
    var leading: HelperAction?
    /// Draws the removal actions in red.
    var marksRemoval = false
    @State private var explainingInstall = false
    @State private var confirmingRemoval = false
    @State private var confirmingRemoveAnyway = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if case .notInstalled = model.helperStatus, !model.profilesWithLeaseRecords.isEmpty {
                Text("Helper lease records remain for some profiles. Their cleanup finishes when the helper is reinstalled.")
                    .foregroundStyle(StatusColor.quiet)
            }
            if !actions.isEmpty {
                HStack {
                    ForEach(actions, id: \.title) { button($0) }
                }
            }
            if let message = model.helperMessage {
                Text(verbatim: message.text)
                    .foregroundStyle(StatusColor.bad)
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

    @ViewBuilder
    private func button(_ action: HelperAction) -> some View {
        if action == leading {
            Button(action.title) { choose(action) }
                .buttonStyle(.borderedProminent)
        } else if marksRemoval, action == .removeHelper || action == .removeAnyway {
            Button(role: .destructive) { choose(action) } label: {
                Text(verbatim: action.title).foregroundStyle(StatusColor.bad)
            }
        } else {
            Button(action.title) { choose(action) }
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

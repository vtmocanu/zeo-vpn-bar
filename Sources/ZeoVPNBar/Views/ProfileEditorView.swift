import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime

extension ProfileEditor: Identifiable {}

/// The editor's tabs. A new tab is one case here and one view in
/// ``ProfileEditorView``.
enum ProfileEditorTab: CaseIterable, Hashable {
    case general
    case signInAndTrust
    case routes
    case checks

    var title: String {
        switch self {
        case .general: "General"
        case .signInAndTrust: "Sign-in and trust"
        case .routes: "Routes and DNS"
        case .checks: "Checks"
        }
    }

    /// The tab that shows `field`.
    init(showing field: ProfileField) {
        switch field {
        case .displayName, .menuBarLabel, .endpointCount, .host, .port, .duplicate, .username, .gpEntry: self = .general
        case .authGroup, .serverPinCount, .serverPin, .clientIdentity: self = .signInAndTrust
        case .leftOutRoutes, .newRoute, .newName, .newServer: self = .routes
        }
    }
}

/// It is as wide selected as not, and marked as not, so no tab moves when one
/// changes.
struct EditorTabLabel: View {
    let title: String
    let isSelected: Bool
    /// The tab has fields to fix.
    let isMarked: Bool

    var body: some View {
        ZStack {
            Text(verbatim: title).fontWeight(.semibold).hidden()
            Text(verbatim: title)
                .fontWeight(isSelected ? .semibold : .regular)
                .foregroundStyle(isSelected ? AnyShapeStyle(.tint) : AnyShapeStyle(.primary))
        }
        .overlay(alignment: .trailing) {
            if isMarked { Circle().fill(.red).frame(width: 6, height: 6).offset(x: 11) }
        }
        .padding(.vertical, 8)
        .overlay(alignment: .bottom) {
            if isSelected { Rectangle().fill(.tint).frame(height: 2) }
        }
    }
}

/// Create or edit a profile. Errors show next to their field and the draft is
/// kept until a save succeeds.
struct ProfileEditorView: View {
    @Bindable var editor: ProfileEditor
    @State private var tab: ProfileEditorTab
    /// The typed certificate passphrase. It stays here until one import or
    /// save takes it; the editor never stores it.
    @State private var certificatePassphrase = ""
    @FocusState private var certificatePassphraseFocused: Bool
    /// The tab that has the keyboard, if one has it.
    @FocusState private var focusedTab: ProfileEditorTab?
    @FocusState private var nameFocused: Bool
    /// Called with the saved profile when Save and connect succeeds.
    private let onSaveAndConnect: (ProfileID) -> Void
    @Environment(\.dismiss) private var dismiss
    @Environment(QuitSheet.self) private var quitSheet: QuitSheet?

    init(editor: ProfileEditor, tab: ProfileEditorTab = .general,
         onSaveAndConnect: @escaping (ProfileID) -> Void = { _ in }) {
        self.editor = editor
        _tab = State(initialValue: tab)
        self.onSaveAndConnect = onSaveAndConnect
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            // Every tab stays mounted: leaving Sign-in and trust must not
            // cancel a certificate import that waits for its passphrase.
            ZStack {
                ForEach(editor.tabs, id: \.self) { item in
                    ScrollViewReader { scroll in
                        ScrollView {
                            content(of: item)
                                .padding(.horizontal, 28)
                                .padding(.vertical, 22)
                        }
                        // Many routes can stand above the names.
                        .onAppear { if item == .routes, editor.opensAtNames { scroll.scrollTo(Self.names, anchor: .top) } }
                    }
                    .opacity(item == tab ? 1 : 0)
                    // Nothing changes under a running import or save.
                    .disabled(item != tab || editor.saving || editor.importing)
                    .allowsHitTesting(item == tab)
                    .accessibilityHidden(item != tab)
                }
            }
            Divider()
            footer
        }
        .frame(minWidth: 620, idealWidth: 720, minHeight: 480, idealHeight: 680)
        .interactiveDismissDisabled(editor.saving)
        .sheet(item: Binding(get: { editor.serverKeyQuestion }, set: { if $0 == nil { editor.answerServerKeyQuestion(false) } })) { question in
            ServerKeyQuestionView(question: question) { editor.answerServerKeyQuestion($0) }
                .interactiveDismissDisabled()
        }
        // Without it, the first tab has the keyboard when the editor opens.
        .defaultFocus($nameFocused, true)
        .onChange(of: editor.hasUnsavedChanges || !certificatePassphrase.isEmpty, initial: true) { _, unsaved in
            quitSheet?.hasUnsavedChanges = unsaved
        }
        .onChange(of: editor.pendingCertificateFile) { _, file in
            if file != nil { certificatePassphraseFocused = true }
        }
        .onChange(of: editor.importing) { _, importing in
            if !importing, editor.pendingCertificateFile != nil { certificatePassphraseFocused = true }
        }
        .onDisappear {
            SecretEntry.clear(&certificatePassphrase)
            Task { await editor.discard() }
        }
    }

    // MARK: Header

    private var header: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: editor.title)
                    .font(.title2.bold())
                    .accessibilityAddTraits(.isHeader)
                Text(verbatim: subtitle)
                    .foregroundStyle(StatusColor.quiet)
            }
            HStack(spacing: 22) {
                ForEach(editor.tabs, id: \.self) { item in tabButton(item) }
            }
            .onKeyPress(keys: [.leftArrow, .rightArrow]) { press in
                guard let focusedTab, let next = Self.tab(beside: focusedTab, in: editor.tabs, forward: press.key == .rightArrow) else { return .ignored }
                tab = next
                self.focusedTab = next
                return .handled
            }
            .accessibilityElement(children: .contain)
            .accessibilityAddTraits(.isTabBar)
        }
        .padding(.horizontal, 28)
        .padding(.top, 22)
    }

    private var subtitle: String {
        let type = switch editor.draft.backend {
        case .openConnect: editor.draft.openConnect?.engineProtocol.editorTitle ?? UIText.backend(.openConnect)
        case .openVPN: UIText.backend(.openVPN)
        }
        return editor.mode == .create ? type : type + " · the engine cannot change after a profile is created"
    }

    /// Nil at either end.
    static func tab(beside tab: ProfileEditorTab, in tabs: [ProfileEditorTab], forward: Bool) -> ProfileEditorTab? {
        guard let index = tabs.firstIndex(of: tab) else { return nil }
        let next = forward ? index + 1 : index - 1
        return tabs.indices.contains(next) ? tabs[next] : nil
    }

    private func tabButton(_ item: ProfileEditorTab) -> some View {
        let selected = item == tab
        let marked = hasErrors(item)
        return Button { tab = item } label: {
            EditorTabLabel(title: item.title, isSelected: selected, isMarked: marked)
            .contentShape(Rectangle())
            .contentShape(.focusEffect, RoundedRectangle(cornerRadius: 5).inset(by: -4))
        }
        .buttonStyle(.plain)
        .focused($focusedTab, equals: item)
        .accessibilityLabel(Text(verbatim: item.title))
        .accessibilityValue(Text(verbatim: marked ? "Has fields to fix" : ""))
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func hasErrors(_ item: ProfileEditorTab) -> Bool {
        editor.fieldErrors.keys.contains { ProfileEditorTab(showing: $0) == item }
    }

    // MARK: Tabs

    private static let names = "names"

    @ViewBuilder
    private func content(of item: ProfileEditorTab) -> some View {
        switch item {
        case .general: general
        case .signInAndTrust: signInAndTrust
        case .routes:
            VStack(alignment: .leading, spacing: 22) {
                LeftOutRoutesSection(editor: editor)
                AddedNamesSection(editor: editor).id(Self.names)
                OwnServersSection(editor: editor)
            }
        case .checks: EditorChecksTab(editor: editor)
        }
    }

    private var general: some View {
        VStack(alignment: .leading, spacing: 22) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top, spacing: 16) {
                    EditorGroup(title: "Name") {
                        TextField("Name", text: $editor.typedName)
                            .focused($nameFocused)
                            .accessibilityLabel("Name")
                            .markedInvalid(editor.fieldErrors[.displayName])
                        FieldErrorText(error: editor.fieldErrors[.displayName])
                    }
                    EditorGroup(title: "Menu bar letter") { menuBarLetter }
                        .frame(width: 150)
                }
                FieldErrorText(error: editor.fieldErrors[.menuBarLabel])
                EditorNote("1 or 2 characters. Shown next to the shield while this VPN is connected.")
            }
            if editor.mode == .create {
                Picker("Engine", selection: $editor.draft.backend) {
                    // With the import, an OpenVPN profile comes only from a file.
                    ForEach(VPNBackend.allCases.filter { $0 != .openVPN || !editor.importsOpenVPN }, id: \.self) { backend in
                        Text(verbatim: UIText.backend(backend)).tag(backend)
                    }
                }
                .fixedSize()
                .disabled(editor.typeIsLocked)
            }
            switch editor.draft.backend {
            case .openConnect: OpenConnectSettingsSection(editor: editor)
            case .openVPN: EmptyView()
            }
            if editor.draft.backend == .openVPN, editor.importsOpenVPN {
                OpenVPNServersNote(editor: editor)
                if let display = editor.openVPNImport, display.asksForUsername { OpenVPNUsernameNote(username: display.username) }
            } else {
                ServerListSection(editor: editor)
            }
            if editor.draft.backend == .openConnect { OpenConnectUsernameSection(editor: editor) }
            EditorGroup(title: "If the connection drops") {
                Toggle("Start a new connection automatically if this one ends", isOn: $editor.reconnectAutomatically)
                EditorNote(Self.reconnectNote)
            }
            if editor.offersConnectAtLogin {
                EditorGroup(title: "At login") {
                    Toggle("Connect when I log in to this Mac", isOn: $editor.connectAtLogin)
                        .disabled(!editor.canChangeConnectAtLogin)
                    EditorNote(editor.canChangeConnectAtLogin ? Self.loginNote : Self.loginItemNote)
                }
            }
        }
    }

    /// The default is the placeholder: filled in, it would be stored by the
    /// next save and then kept from every other profile.
    private var menuBarLetter: some View {
        HStack(spacing: 10) {
            TextField(text: $editor.typedMenuBarLabel, prompt: Text(verbatim: editor.defaultMenuBarLabel ?? "")) {
                Text("Menu bar letter")
            }
            .multilineTextAlignment(.center)
            .accessibilityLabel("Menu bar letter")
            .markedInvalid(editor.fieldErrors[.menuBarLabel])
            .frame(width: 56)
            if let label = editor.menuBarLabelPreview {
                Image(nsImage: MenuBarIcon.badge(label)).accessibilityHidden(true)
            }
        }
    }

    static let loginItemNote = "Turn on \"Open Zeo VPN Bar when I log in\" in Settings first."
    static let loginNote: String = {
        let start = "Starts once the helper is ready, one VPN after the other. "
        #if ZEOVPN_ROUTE_SLICE
        return start + "It can ask for your password or send a sign-in request to your phone, and it changes routes and DNS without anyone at the Mac."
        #else
        return start + "It can ask for your password or send a sign-in request to your phone."
        #endif
    }()

    /// The numbers come from the policy, so the note cannot drift from it.
    static let reconnectNote = "When the network fails and the connection ends: up to \(ReconnectPolicy.maximumTries) tries with a growing pause, and a Cancel in the menu bar. "
        + "Each try can make a sign-in attempt, which can send a request to your phone; at most \(ReconnectPolicy.maximumSignInAttemptsPerHour) automatic sign-in attempts are made in an hour. "
        + "It stops and tells you when anything needs you or cleanup is still owed. "
        + "Brief drops are already recovered by the VPN engine, with or without this."

    @ViewBuilder
    private var signInAndTrust: some View {
        if editor.draft.backend == .openConnect {
            OpenConnectTrustSection(editor: editor) {
                ClientIdentityImportView(editor: editor, clearPassphrase: { SecretEntry.clear(&certificatePassphrase) },
                                         importFile: importCertificate) {
                    SecureField(text: $certificatePassphrase) { Text("Certificate passphrase") }
                        .textFieldStyle(.roundedBorder)
                        .focused($certificatePassphraseFocused)
                        .onSubmit(importCertificate)
                }
            }
        } else if let display = editor.openVPNImport {
            OpenVPNCertificateNote(display: display)
        } else {
            EditorNote(editor.draft.backend == .openVPN && editor.importsOpenVPN
                ? "The details of this import are not available now." : "This engine has no sign-in or trust settings.")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    // MARK: Footer

    /// When changes count. The Routes and DNS tab always says it, and in its
    /// own words, which must not need scrolling.
    static func appliesNote(on tab: ProfileEditorTab, of editor: ProfileEditor) -> String? {
        if tab == .routes, let note = LeftOutRoutesDisplay.applies(whileConnected: editor.routesNeedNewConnection) { return note }
        return editor.appliesOnNextConnect
            ? "A connection is in progress. Other changes apply the next time it connects; disconnect before changing the client certificate." : nil
    }

    private var footer: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 6) {
                if let summary = editor.fieldErrorSummary {
                    Text(verbatim: summary)
                        .fontWeight(.medium)
                        .foregroundStyle(StatusColor.bad)
                }
                if let message = editor.formMessage {
                    Text(verbatim: message.text)
                        .foregroundStyle(StatusColor.bad)
                }
                if editor.isLookingAtServer {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Looking at the server's key…")
                    }
                }
                if editor.needsConfiguration {
                    OpenConnectIncompleteNotice(editor: editor) { tab = .signInAndTrust }
                }
                if let note = Self.appliesNote(on: tab, of: editor) { EditorNote(note) }
            }
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button("Cancel", role: .cancel) {
                // During a look it ends only the look, and the editor stays.
                if editor.isLookingAtServer { editor.cancelServerKeyLook() } else { Task { await editor.discard(); dismiss() } }
            }
            .disabled(editor.saving && !editor.isLookingAtServer)
            Button("Save") {
                Task {
                    if await editor.save(passphrase: takeCertificatePassphrase) { dismiss() } else { showMarkedTab() }
                }
            }
            .disabled(editor.saving || editor.importing)
            .keyboardShortcut(editor.returnAction(on: tab) == .save ? .defaultAction : nil)
            if editor.offersSaveAndConnect {
                Button("Save and connect") {
                    Task {
                        if let saved = await editor.saveAndConnect(passphrase: takeCertificatePassphrase) {
                            onSaveAndConnect(saved.profileID)
                            dismiss()
                        } else {
                            showMarkedTab()
                        }
                    }
                }
                .disabled(editor.saving || editor.importing)
                .keyboardShortcut(editor.returnAction(on: tab) == .saveAndConnect ? .defaultAction : nil)
            }
        }
        .padding(.horizontal, 28)
        .padding(.vertical, 14)
    }

    /// Return can arrive as both a submit and the default button. The editor
    /// claims the import at once, so the second call does nothing.
    private func importCertificate() { editor.importPendingCertificate(passphrase: takeCertificatePassphrase) }

    private func takeCertificatePassphrase() -> SecretBytes? {
        SecretEntry.take(&certificatePassphrase, maximumBytes: ClientIdentityContract.maximumPassphraseBytes)
    }

    /// After a refused save, shows a tab with a marked field, or the
    /// certificate whose import failed.
    private func showMarkedTab() {
        if editor.fieldErrors.isEmpty, editor.pendingCertificateFile != nil { tab = .signInAndTrust }
        guard !hasErrors(tab), let marked = editor.tabs.first(where: hasErrors) else { return }
        tab = marked
    }
}

/// The servers of an imported profile change only with its file.
struct OpenVPNServersNote: View {
    let editor: ProfileEditor

    /// With UDP or TCP only while the import has the servers of the profile.
    static func lines(_ editor: ProfileEditor) -> [String] {
        if let display = editor.openVPNImport, display.problem == nil { return display.servers }
        return editor.draft.endpoints.map { "\($0.host), port \($0.port)" }
    }

    /// Says where the servers come from only when that is known.
    static func note(_ editor: ProfileEditor) -> String {
        let change = "To change them, use Import New File on the profile's page."
        guard let display = editor.openVPNImport, display.problem == nil else { return change }
        return "They come from the imported file. " + change
    }

    var body: some View {
        let lines = Self.lines(editor)
        EditorGroup(title: "Servers") {
            ForEach(lines.indices, id: \.self) { Text(verbatim: lines[$0]) }
            if let problem = editor.openVPNImport?.problem { CertificateWarningView(warning: problem) }
            EditorNote(Self.note(editor))
            if let old = editor.openVPNImport?.oldSettings { CertificateWarningView(warning: old) }
        }
    }
}

struct OpenVPNUsernameNote: View {
    let username: String?

    var body: some View {
        EditorGroup(title: "Username") {
            Text(verbatim: username.map(DisplayText.sanitize) ?? "No username yet")
            EditorNote("To change it, use the field on the profile's page. The password is asked when you connect.")
        }
    }
}

struct OpenVPNCertificateNote: View {
    let display: OpenVPNProfileDisplay

    var body: some View {
        if let certificate = display.certificate {
            EditorGroup(title: "Client certificate") {
                CertificateCardText(display: certificate)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 14)
                    .editorCard()
                EditorNote("It comes from the imported file. To change it, use Import New File on the profile's page.")
            }
        } else {
            EditorNote(display.problem ?? "The imported file has no client certificate.")
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// The ordered servers. The buttons reorder by keyboard and VoiceOver;
/// dragging a row's handle does the same with the pointer.
struct ServerListSection: View {
    let editor: ProfileEditor

    var body: some View {
        EditorGroup(title: "Servers, tried in this order",
                    note: "Up to \(ProfileDraftValidator.maximumEndpoints) · drag to reorder") {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(editor.draft.endpoints.indices, id: \.self) { index in
                    row(index)
                    Divider()
                }
                Button { editor.addEndpoint() } label: { Label("Add backup server", systemImage: "plus") }
                    .buttonStyle(.borderless)
                    .disabled(editor.draft.endpoints.count >= ProfileDraftValidator.maximumEndpoints)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
            }
            .editorCard()
            FieldErrorText(error: editor.fieldErrors[.endpointCount])
            EditorNote("Each server has its own port. A backup is used only when the one before it cannot be reached.")
        }
    }

    private func row(_ index: Int) -> some View {
        let number = index + 1
        let errors = [ProfileField.host(index), .port(index), .duplicate(index)].compactMap { editor.fieldErrors[$0] }
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "line.3.horizontal")
                    .foregroundStyle(StatusColor.quiet)
                    .draggable(editor.endpointDragPayload(row: index))
                    .accessibilityHidden(true)
                Text(verbatim: index == 0 ? "First" : "Backup")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(index == 0 ? AnyShapeStyle(.green.opacity(0.2)) : AnyShapeStyle(.quaternary), in: Capsule())
                TextField("Host", text: host(index))
                    .markedInvalid(editor.fieldErrors[.host(index)] ?? editor.fieldErrors[.duplicate(index)])
                    .fontDesign(.monospaced)
                    .accessibilityLabel(Text(verbatim: "Server \(number) host"))
                TextField("Port", text: port(index))
                    .markedInvalid(editor.fieldErrors[.port(index)])
                    .fontDesign(.monospaced)
                    .frame(width: 72)
                    .accessibilityLabel(Text(verbatim: "Server \(number) port"))
                iconButton("chevron.up", "Move server \(number) up") { editor.moveEndpoint(from: index, to: index - 1) }
                    .disabled(index == 0)
                iconButton("chevron.down", "Move server \(number) down") { editor.moveEndpoint(from: index, to: index + 1) }
                    .disabled(index == editor.draft.endpoints.count - 1)
                iconButton("xmark", "Remove server \(number)") { editor.removeEndpoint(at: index) }
            }
            ForEach(Array(errors.enumerated()), id: \.offset) { _, error in FieldErrorText(error: error) }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(errors.isEmpty ? Color.clear : Color.red.opacity(0.06))
        .contentShape(Rectangle())
        .dropDestination(for: String.self) { payloads, _ in
            payloads.first.map { editor.dropEndpoint($0, onto: index) } ?? false
        }
    }

    private func iconButton(_ symbol: String, _ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { Image(systemName: symbol).frame(width: 18, height: 22) }
            .buttonStyle(.borderless)
            .accessibilityLabel(Text(verbatim: label))
            .help(Text(verbatim: label))
    }

    // A row can be removed while its text field still holds a binding.
    private func host(_ index: Int) -> Binding<String> {
        Binding(get: { editor.draft.endpoints.indices.contains(index) ? editor.draft.endpoints[index].host : "" }, set: { value in
            guard editor.draft.endpoints.indices.contains(index) else { return }
            editor.edit(.host(index)) { $0.endpoints[index].host = value }
        })
    }

    private func port(_ index: Int) -> Binding<String> {
        Binding(get: { editor.draft.endpoints.indices.contains(index) ? editor.draft.endpoints[index].port : "" }, set: { value in
            guard editor.draft.endpoints.indices.contains(index) else { return }
            editor.edit(.port(index)) { $0.endpoints[index].port = value }
        })
    }
}

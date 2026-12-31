import OpenVPNImport
import ProfileStore
import SwiftUI
import UniformTypeIdentifiers
import VPNCore

/// The window after an OpenVPN file was chosen: what is missing, why it was
/// refused, or what will be saved.
struct OpenVPNImportView: View {
    @Bindable var model: OpenVPNImportModel
    let systemActions: any SystemActions
    let saved: (ProfileID) -> Void
    @State private var picking: OpenVPNFile.MissingPart?
    @State private var passphrase = ""
    @FocusState private var passphraseFocused: Bool
    @Environment(\.dismiss) private var dismiss
    @Environment(QuitSheet.self) private var quitSheet: QuitSheet?

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text(verbatim: model.title)
                        .font(.title2.bold())
                        .accessibilityAddTraits(.isHeader)
                    content
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(24)
            }
            Divider()
            buttons
                .padding(.horizontal, 24)
                .padding(.vertical, 14)
        }
        .frame(minWidth: 520, idealWidth: 580, minHeight: 380, idealHeight: 520)
        .interactiveDismissDisabled(model.isSaving)
        .onDisappear {
            SecretEntry.clear(&passphrase)
            model.discard()
        }
        .onChange(of: model.locked) { _, locked in
            SecretEntry.clear(&passphrase)
            passphraseFocused = locked != nil
        }
        // After a wrong passphrase the next one can be typed at once.
        .onChange(of: model.isOpening) { _, opens in if !opens, model.locked != nil { passphraseFocused = true } }
        .onChange(of: model.hasUnsavedChanges, initial: true) { _, unsaved in quitSheet?.hasUnsavedChanges = unsaved }
        // Return closes too; a button takes one shortcut.
        .onExitCommand(perform: model.endedWithoutProfile ? { dismiss() } : nil)
        .openVPNFileDialog(isPresented: Binding(get: { picking != nil }, set: { if !$0 { picking = nil } }), types: [.item]) { [picking] url in
            if let picking { Task { await model.add(url, for: picking) } }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch model.stage {
        case .reading: ProgressView("Reading the file…")
        case .parts(let parts): missing(parts)
        case .refused(let lines, let hasMore):
            Text("Zeo cannot use this file. Nothing was saved.")
            OpenVPNList(title: "What is wrong", lines: lines)
            if hasMore { EditorNote("There is more. These are the first ones.") }
        case .review(let display): review(display)
        case .saved: Text(verbatim: model.endNote).fixedSize(horizontal: false, vertical: true)
        case .failed(let text): Text(verbatim: text).foregroundStyle(StatusColor.bad).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func missing(_ parts: [OpenVPNFile.MissingPart]) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("The file needs other files. Choose each of them; Zeo opens none by itself.")
                .fixedSize(horizontal: false, vertical: true)
            ForEach(parts, id: \.option) { part in
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(verbatim: OpenVPNImportDisplay.partName(part.option)).fontWeight(.semibold)
                            EditorNote(OpenVPNImportDisplay.fromFile(part.fileName))
                        }
                        Spacer()
                        Button("Choose…") { choose(part) }
                            .accessibilityLabel(Text(verbatim: "Choose the file for: " + OpenVPNImportDisplay.partName(part.option)))
                            .disabled(model.isOpening)
                    }
                    if let locked = model.locked, locked.part == part { passphraseEntry(locked) }
                }
                .padding(12)
                .editorCard()
            }
            if let message = model.partMessage { Text(verbatim: message).foregroundStyle(StatusColor.bad) }
        }
    }

    private func passphraseEntry(_ locked: OpenVPNImportModel.LockedFile) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            EditorNote("Passphrase of " + locked.name)
            HStack(spacing: 8) {
                SecureField(text: $passphrase) { Text("Passphrase of this file") }
                    .textFieldStyle(.roundedBorder)
                    .focused($passphraseFocused)
                    .onSubmit(unlock)
                if model.isOpening { ProgressView().controlSize(.small) }
                Button("Open", action: unlock)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityLabel(Text("Open the certificate file"))
            }
            .disabled(model.isOpening)
        }
    }

    /// Return can arrive as a submit and as the default button; the model
    /// takes one of them, and the entry is empty for the other.
    private func unlock() {
        guard !model.isOpening else { return }
        guard let secret = SecretEntry.take(&passphrase, maximumBytes: ClientIdentityContract.maximumPassphraseBytes) else {
            SecretEntry.clear(&passphrase)
            model.refuseLongPassphrase()
            return
        }
        let handoff = SecretHandoff(secret)
        Task {
            guard let secret = handoff.take() else { return }
            await model.unlock(secret)
        }
    }

    private func review(_ display: OpenVPNImportDisplay) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            if model.replacing == nil {
                EditorGroup(title: "Name") {
                    TextField("Name", text: $model.name)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Name")
                }
            }
            if model.asksForUsername {
                EditorGroup(title: "Username") {
                    TextField("Username", text: $model.username)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Username")
                    if model.usernameIsWrong {
                        Text("This username cannot be used.").foregroundStyle(StatusColor.bad)
                    } else if model.keepsUsername {
                        EditorNote("Without a new username, this VPN keeps the one it has.")
                    } else {
                        EditorNote("Zeo asks for the password when you connect.")
                    }
                }
            }
            ForEach(display.warnings, id: \.self) { CertificateWarningView(warning: $0) }
            OpenVPNList(title: display.servers.count == 1 ? "Server" : "Servers", lines: display.servers)
            OpenVPNList(title: "Sign-in", lines: display.signIn)
            if let certificate = display.certificate {
                EditorGroup(title: "Your certificate") {
                    Text(verbatim: certificate)
                        .foregroundStyle(display.certificateWarns ? AnyShapeStyle(StatusColor.warning) : AnyShapeStyle(.primary))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if !display.throughVPN.isEmpty { OpenVPNList(title: "Through this VPN", lines: display.throughVPN) }
            if !display.dnsServers.isEmpty { OpenVPNList(title: "DNS servers", lines: display.dnsServers) }
            if !display.notApplied.isEmpty { OpenVPNList(title: "Not applied", lines: display.notApplied) }
            if !display.notNeeded.isEmpty {
                EditorGroup(title: "Not needed") { EditorNote(display.notNeeded.joined(separator: ", ")) }
            }
        }
    }

    private var buttons: some View {
        HStack {
            Spacer()
            switch model.stage {
            case .saved(let id):
                Button("Done") {
                    saved(id)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
            case .review(let display):
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction).disabled(model.isSaving)
                // Saving accepts the warnings, so it then takes a click.
                Button("Save") { Task { await model.save() } }
                    .keyboardShortcut(display.warnings.isEmpty ? .defaultAction : nil)
                    .disabled(!model.canSave)
            case .reading, .parts: Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            case .refused, .failed: Button("Close") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
    }

    private func choose(_ part: OpenVPNFile.MissingPart) {
        switch systemActions.certificateFile() {
        case .dialog: picking = part
        case .file(let url): Task { await model.add(url, for: part) }
        case .none: break
        }
    }
}

struct OpenVPNList: View {
    let title: String
    let lines: [String]

    var body: some View {
        EditorGroup(title: title) {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(lines.indices, id: \.self) { index in
                    Text(verbatim: lines[index])
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }
}

/// The page's part about an imported profile.
struct OpenVPNProfileSection: View {
    let model: AppModel
    let profileID: ProfileID
    let importAgain: () -> Void

    var body: some View {
        if let status = model.openVPNStates[profileID] {
            let display = OpenVPNProfileDisplay(status, now: model.certificateNow, calendar: model.certificateCalendar())
            VStack(alignment: .leading, spacing: 10) {
                if let problem = display.problem { CertificateWarningView(warning: problem) }
                if !display.servers.isEmpty { OpenVPNList(title: "Imported servers", lines: display.servers) }
                if model.asksForOpenVPNUsername(profileID) {
                    let username = model.openVPNUsername(profileID)
                    OpenVPNUsernameField(model: model, profileID: profileID, saved: username ?? "")
                        .id([profileID.rawValue.uuidString, username ?? ""])
                }
                if let certificate = display.certificate {
                    Text(verbatim: certificate)
                        .foregroundStyle(display.certificateWarns ? AnyShapeStyle(StatusColor.warning) : AnyShapeStyle(.secondary))
                }
                if let old = display.oldSettings { CertificateWarningView(warning: old) }
                HStack {
                    if display.offersImportedServers {
                        Button("Use Imported Servers") { Task { await model.useImportedServers(profileID) } }
                    }
                    Button("Import New File…", action: importAgain)
                }
                .disabled(model.profileEditingBlock != nil)
            }
            .pageCard()
        }
    }
}

/// The name for the sign-in. Without one the profile cannot connect.
struct OpenVPNUsernameField: View {
    let model: AppModel
    let profileID: ProfileID
    let saved: String
    @State private var text: String

    init(model: AppModel, profileID: ProfileID, saved: String) {
        (self.model, self.profileID, self.saved) = (model, profileID, saved)
        _text = State(initialValue: saved)
    }

    private var canSave: Bool { text != saved && VPNUsername(rawValue: text) != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                TextField("Username", text: $text)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Username")
                    .onSubmit(save)
                Button("Save", action: save)
                    .accessibilityLabel("Save the username")
                    .disabled(!canSave)
            }
            .disabled(model.profileEditingBlock != nil)
            if saved.isEmpty { CertificateWarningView(warning: "This VPN needs a username. Enter it before you connect.") }
        }
    }

    private func save() {
        guard canSave else { return }
        Task { await model.setOpenVPNUsername(text, for: profileID) }
    }
}

/// Opens the dialog for an OpenVPN file, then the import window.
struct OpenVPNImportSheet: ViewModifier {
    let model: AppModel
    @Binding var request: OpenVPNImportRequest?
    @Binding var sheet: OpenVPNImportModel?
    let saved: (ProfileID) -> Void

    func body(content: Content) -> some View {
        content
            .openVPNFileDialog(
                isPresented: Binding(get: { request != nil }, set: { if !$0 { request = nil } }),
                types: [UTType(filenameExtension: "ovpn"), UTType(filenameExtension: "conf"), .plainText].compactMap(\.self)
            ) { [request] url in
                if let request { sheet = model.openVPNImport(of: url, request) }
            }
            .sheet(item: $sheet) {
                OpenVPNImportView(model: $0, systemActions: model.dependencies.systemActions, saved: saved)
                    .modifier(QuitQuestionSheet(model: model))
            }
    }
}

/// Nil in `replacing` means a new profile.
struct OpenVPNImportRequest: Equatable {
    var replacing: ProfileID?
}

extension AppModel {
    func openVPNImport(of url: URL, _ request: OpenVPNImportRequest) -> OpenVPNImportModel {
        let model = OpenVPNImportModel(app: self, replacing: request.replacing)
        Task { await model.open(url) }
        return model
    }
}

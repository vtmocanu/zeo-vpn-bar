import SwiftUI
import ProfileStore

/// File selection and passphrase entry belong to the OpenConnect editor.
/// The passphrase field and its text belong to ``ProfileEditorView``, whose
/// Save buttons need them too; this view only places the field.
struct ClientIdentityImportView<PassphraseField: View>: View {
    @Bindable var editor: ProfileEditor
    let clearPassphrase: () -> Void
    let importFile: () -> Void
    @ViewBuilder let passphraseField: PassphraseField
    @State private var picking = false
    /// False while another tab is showing.
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        EditorGroup(title: "Client certificate") {
            card
            CertificateDetailsPrompt(editor: editor)
            if editor.importing { ProgressView("Validating client certificate…") }
            if editor.pendingCertificateFile != nil { passphraseEntry }
            EditorNote("Import a .p12 or .pfx file. The passphrase checks the file during import and is asked again when you connect.")
            if editor.appliesOnNextConnect {
                EditorNote("Disconnect this profile before saving a different client certificate.")
            }
        }
        .certificateFileDialog(isPresented: $picking) { result in
            switch result {
            case .success(let file): choose(file)
            case .failure(let error):
                if (error as NSError).code != NSUserCancelledError { editor.pickerFailed() }
            }
        }
        .onDisappear {
            clearPassphrase()
            editor.cancelCertificateImport()
        }
    }

    private func pick() {
        switch editor.systemActions.certificateFile() {
        case .dialog: picking = true
        case .file(let file): choose(file)
        case .none: break
        }
    }

    private func choose(_ file: URL) {
        clearPassphrase()
        editor.chooseCertificateFile(file)
    }

    private var passphraseEntry: some View {
        HStack(spacing: 8) {
            passphraseField
            Button("Import") { importFile() }
                .keyboardShortcut(isEnabled && editor.returnAction(on: .signInAndTrust) == .importCertificate ? .defaultAction : nil)
            Button("Cancel Import") {
                clearPassphrase()
                editor.cancelCertificateImport()
            }
        }
        .disabled(editor.saving || editor.importing)
    }

    private var hasCertificate: Bool { editor.draft.openConnect?.clientIdentityID != nil }

    private var card: some View {
        HStack(spacing: 14) {
            Image(systemName: "person.text.rectangle")
                .font(.title2)
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            CertificateCardText(display: editor.certificateCard)
            Spacer()
            VStack(alignment: .trailing, spacing: 6) {
                if #available(macOS 15, *) {
                    Button(hasCertificate ? "Replace…" : "Import…") { pick() }
                        .accessibilityLabel(Text(verbatim: hasCertificate ? "Replace client certificate" : "Import client certificate"))
                } else {
                    Text(verbatim: UIText.clientIdentity(.importRequiresMacOS15))
                }
                if hasCertificate {
                    Button("Remove", role: .destructive) { Task { await editor.removeDraftIdentity() } }
                        .accessibilityLabel(Text("Remove client certificate"))
                }
            }
            .disabled(editor.saving || editor.importing)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .editorCard()
    }
}

/// The certificate's name, status and expiry, each read as its own element.
struct CertificateCardText: View {
    let display: CertificateCardDisplay

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            if let title = display.title {
                Text(verbatim: title)
                    .fontWeight(.semibold)
                    .lineLimit(2)
                Text(verbatim: display.status)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            } else {
                Text(verbatim: display.status)
            }
            if let expiry = display.expiry {
                Text(verbatim: expiry)
                    .font(.callout.weight(display.warns ? .medium : .regular))
                    .foregroundStyle(display.warns ? AnyShapeStyle(StatusColor.warning) : AnyShapeStyle(.secondary))
            }
            if let note = display.note { EditorNote(note) }
        }
        .fixedSize(horizontal: false, vertical: true)
    }
}

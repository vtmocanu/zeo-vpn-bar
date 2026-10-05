import SwiftUI
import UniformTypeIdentifiers
import ProfileStore

/// File selection and passphrase entry belong to the OpenConnect editor.
/// The passphrase is kept only in this view's secure control state.
struct ClientIdentityImportView: View {
    @Bindable var editor: ProfileEditor
    @State private var picking = false
    @State private var selectedFile: URL?
    @State private var passphrase = ""

    var body: some View {
        Section("Client certificate") {
            if editor.draft.openConnect?.clientIdentityID != nil {
                Text("A client certificate copy is selected.")
                Button("Remove Certificate") { Task { await editor.removeDraftIdentity() } }
                    .disabled(editor.saving || editor.importing)
            }
            if #available(macOS 15, *) {
                Button(editor.draft.openConnect?.clientIdentityID == nil ? "Import PKCS#12…" : "Replace PKCS#12…") {
                    picking = true
                }
                .disabled(editor.saving || editor.importing)
            } else {
                Text(verbatim: UIText.clientIdentity(.importRequiresMacOS15))
            }
            if editor.importing { ProgressView("Validating client certificate…") }
            if let selectedFile {
                SecureField(text: $passphrase) { Text("Certificate passphrase") }
                Text("The passphrase validates this file. It is requested again when you connect, where Remember is available.")
                    .font(.caption)
                HStack {
                    Button("Import") {
                        guard let secret = SecretEntry.take(&passphrase, maximumBytes: ClientIdentityContract.maximumPassphraseBytes) else {
                            editor.importEntryTooLong()
                            return
                        }
                        editor.importClientIdentity(from: selectedFile, passphrase: secret)
                        self.selectedFile = nil
                    }
                    Button("Cancel Import") {
                        SecretEntry.clear(&passphrase)
                        self.selectedFile = nil
                    }
                }
            }
            if editor.appliesOnNextConnect {
                Text("Disconnect this profile before saving a different client certificate.")
                    .font(.caption)
            }
        }
        .fileImporter(isPresented: $picking, allowedContentTypes: [.pkcs12]) { result in
            switch result {
            case .success(let file): selectedFile = file
            case .failure(let error):
                if (error as NSError).code != NSUserCancelledError { editor.pickerFailed() }
            }
        }
        .onDisappear {
            SecretEntry.clear(&passphrase)
            selectedFile = nil
        }
    }
}

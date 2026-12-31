import ProfileStore
import SwiftUI
import VPNCore

/// Show details on the certificate card: a button that opens a passphrase
/// entry. The typed passphrase stays in this view until one reading takes it.
struct CertificateDetailsPrompt: View {
    let editor: ProfileEditor
    @State private var passphrase = ""
    @FocusState private var focused: Bool
    /// False while another tab is showing.
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        Group {
            if editor.asksForDetails {
                HStack(spacing: 8) {
                    SecureField(text: $passphrase) { Text("Passphrase of this certificate") }
                        .textFieldStyle(.roundedBorder)
                        .focused($focused)
                        .onSubmit(show)
                    Button("Show") { show() }
                        .accessibilityLabel(Text("Show certificate details"))
                        .keyboardShortcut(isEnabled && editor.returnAction(on: .signInAndTrust) == .showCertificateDetails ? .defaultAction : nil)
                    Button("Cancel") {
                        SecretEntry.clear(&passphrase)
                        editor.cancelCertificateDetails()
                    }
                    .accessibilityLabel(Text("Cancel showing details"))
                }
                // After a yield, as in the prompt for passwords.
                .task {
                    await Task.yield()
                    if !Task.isCancelled { focused = true }
                }
            } else if editor.certificateCard.offersDetails {
                Button("Show details") { editor.requestCertificateDetails() }
            }
        }
        .disabled(editor.saving || editor.importing)
        .onChange(of: editor.asksForDetails) { _, asks in
            if !asks { SecretEntry.clear(&passphrase) }
        }
        .onChange(of: editor.importing) { _, importing in
            if !importing, editor.asksForDetails { focused = true }
        }
        .onDisappear { SecretEntry.clear(&passphrase) }
    }

    /// Return can arrive as both a submit and the default button. The editor
    /// claims the reading at once, so the second call does nothing. The entry
    /// is emptied also when the editor refuses to start.
    private func show() {
        editor.showCertificateDetails {
            SecretEntry.take(&passphrase, maximumBytes: ClientIdentityContract.maximumPassphraseBytes)
        }
        SecretEntry.clear(&passphrase)
    }
}

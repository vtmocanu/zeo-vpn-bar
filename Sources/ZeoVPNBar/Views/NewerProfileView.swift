import SwiftUI

/// The page of a profile that only a newer version of Zeo can use. It can be
/// deleted, and nothing else: until then everything about it stays as that
/// version left it.
struct NewerProfileView: View {
    static let text = "This VPN was made or changed with a newer version of Zeo, and has a setting that this version does not know."
    static let kept = "This version does not connect or change it, so that no setting is ignored. "
        + "Its settings, certificate and saved sign-in stay as they are. Update Zeo to use it again."

    static let deletion = "The newer version of Zeo loses this VPN too, with its saved sign-in, its checks and its approval of names. "
        + "Its certificate file goes once no other VPN here needs a newer version. This cannot be undone."

    /// Sanitized for display.
    let name: String
    /// Why the last deletion did not finish.
    var message: String?
    let canDelete: Bool
    let delete: () -> Void
    @State private var confirmingDelete = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(verbatim: name)
                .font(.title.bold())
                .accessibilityAddTraits(.isHeader)
            VStack(alignment: .leading, spacing: 10) {
                Text(Self.text)
                Text(Self.kept)
            }
            .fixedSize(horizontal: false, vertical: true)
            .pageCard()
            if let message {
                Text(verbatim: message)
                    .foregroundStyle(StatusColor.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button("Delete…", role: .destructive) { confirmingDelete = true }
                .disabled(!canDelete)
        }
        .confirmationDialog(Text(verbatim: "Delete " + name + "?"), isPresented: $confirmingDelete) {
            Button("Delete Profile", role: .destructive, action: delete)
            // Return must not delete what another version still needs.
            Button("Cancel", role: .cancel) {}
                .keyboardShortcut(.defaultAction)
        } message: {
            Text(verbatim: Self.deletion)
        }
    }
}

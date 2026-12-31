import SwiftUI

/// The page of a profile that only a newer version of Zeo can use. It has no
/// buttons: everything about the profile stays as that version left it.
struct NewerProfileView: View {
    static let text = "This VPN was made or changed with a newer version of Zeo, and has a setting that this version does not know."
    static let kept = "This version does not connect or change it, so that no setting is ignored. "
        + "Its settings, certificate and saved sign-in stay as they are. Update Zeo to use it again."

    /// Sanitized for display.
    let name: String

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
        }
    }
}

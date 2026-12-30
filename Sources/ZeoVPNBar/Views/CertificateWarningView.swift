import SwiftUI

/// The profile page's warning that the saved client certificate has expired
/// or soon will.
struct CertificateWarningView: View {
    let warning: String

    var body: some View {
        Label {
            Text(verbatim: warning)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle")
                .accessibilityHidden(true)
        }
        .foregroundStyle(StatusColor.warning)
    }
}

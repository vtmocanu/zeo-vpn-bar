import SwiftUI

/// The profile page's warning that the saved client certificate has expired
/// or soon will. Shows nothing while no warning is due.
struct CertificateWarningView: View {
    let warning: String?

    var body: some View {
        if let warning {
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
}

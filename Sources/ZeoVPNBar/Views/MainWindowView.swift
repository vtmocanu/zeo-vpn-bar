import SwiftUI

/// The main window: profiles, pending deletions, credentials, and status.
struct MainWindowView: View {
    let model: AppModel

    var body: some View {
        Text("Profiles")
            .frame(minWidth: 480, minHeight: 320)
    }
}

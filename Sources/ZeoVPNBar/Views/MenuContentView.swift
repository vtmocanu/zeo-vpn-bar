import AppKit
import SwiftUI
import VPNCore

/// The menu bar menu: one status line per profile, the helper status, and
/// entry points to the main window.
struct MenuContentView: View {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Text(verbatim: "Zeo VPN Bar \(AppVersion.current)")
        Divider()
        Button("Open Zeo VPN Bar…") {
            openWindow(id: MainWindow.id)
            NSApp.activate()
        }
        Divider()
        Button("Quit") {
            NSApplication.shared.terminate(nil)
        }
        .keyboardShortcut("q")
    }
}

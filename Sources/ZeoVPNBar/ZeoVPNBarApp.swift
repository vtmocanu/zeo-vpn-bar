import AppKit
import SwiftUI
import VPNCore

@main
struct ZeoVPNBarApp: App {
    var body: some Scene {
        MenuBarExtra {
            Text("Zeo VPN Bar")
            Text("Version \(AppVersion.current)")
            Divider()
            Button("Quit") {
                NSApplication.shared.terminate(nil)
            }
            .keyboardShortcut("q")
        } label: {
            Label("Zeo VPN Bar", systemImage: "network.badge.shield.half.filled")
        }
        .menuBarExtraStyle(.menu)
    }
}

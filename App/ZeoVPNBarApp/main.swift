import AppKit
import SwiftUI
import VPNCore
import ZeoVPNBarUI

struct ZeoVPNBarApp: App {
    var body: some Scene {
        MenuBarExtra {
            Text("Zeo VPN Bar")
            Text("Version \(AppVersion.current)")
            Text("VPN engines are not installed.")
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

ZeoVPNBarApp.main()

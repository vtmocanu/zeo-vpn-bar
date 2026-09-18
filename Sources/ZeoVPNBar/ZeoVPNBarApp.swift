import AppKit
import SwiftUI
import VPNCore

public struct ZeoVPNBarApplication: App {
    public init() {}

    public var body: some Scene {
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

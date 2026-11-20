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
        switch model.storeStatus {
        case .loading:
            Text("Loading profiles…")
        case .recovery, .unreadable:
            Text("Profile storage needs attention")
        case .ready:
            if model.profiles.isEmpty {
                Text("No profiles")
            }
            ForEach(model.profiles) { profile in
                MenuProfileItems(model: model, profile: profile)
            }
            if !model.pendingDeletions.isEmpty {
                Text(verbatim: model.pendingDeletions.count == 1
                    ? "1 deletion pending"
                    : "\(model.pendingDeletions.count) deletions pending")
            }
        }
        Divider()
        Text(verbatim: model.helperStatus.title)
        Divider()
        Button("Open Zeo VPN Bar…") {
            openWindow(id: MainWindow.id)
            NSApp.activate()
        }
        Button("Quit") {
            NSApplication.shared.terminate(nil)
        }
        .keyboardShortcut("q")
    }
}

/// A profile's status line, plus its action when one is available.
private struct MenuProfileItems: View {
    let model: AppModel
    let profile: VPNProfile

    var body: some View {
        let name = DisplayText.sanitize(profile.displayName)
        let state = model.runtimeStates[profile.id] ?? .disconnected
        switch model.connectControl(for: profile) {
        case .notInstalled(let backend):
            Text(verbatim: name + " · " + UIText.backend(backend) + " engine not installed")
        case .connect:
            Text(verbatim: name + " · " + RuntimeText.state(state))
            Button {
                Task { await model.connect(profile.id) }
            } label: {
                Text(verbatim: "Connect " + name)
            }
        case .disconnect:
            Text(verbatim: name + " · " + RuntimeText.state(state))
            Button {
                Task { await model.disconnect(profile.id) }
            } label: {
                Text(verbatim: "Disconnect " + name)
            }
        case .cancel:
            Text(verbatim: name + " · " + RuntimeText.state(state))
            Button {
                Task { await model.disconnect(profile.id) }
            } label: {
                Text(verbatim: "Cancel " + name)
            }
        case .unavailable:
            Text(verbatim: name + " · " + RuntimeText.state(state))
        }
        #if ZEOVPN_ROUTE_SLICE
        if let details = model.connectionDetails[profile.id], details.attemptID == nil,
           let ended = details.endedNetwork, let warning = EndedRouteDisplay.cleanupWarning(ended) {
            Text(verbatim: name + " · " + warning)
        }
        #endif
    }
}

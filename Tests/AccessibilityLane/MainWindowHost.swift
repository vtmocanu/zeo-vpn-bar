#if DEBUG
import AppKit
import ProfileStore
import SwiftUI
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

enum MainWindowAppearance: String, CaseIterable {
    case light
    case dark

    var title: String { "PRD 42 main window " + rawValue }
    var name: NSAppearance.Name { self == .light ? .aqua : .darkAqua }
}

/// Shows the production main window twice, light and dark, side by side, with
/// one selected row each. A selected row looks different in the active window,
/// so `active` says which of the two that is. The models are never started and
/// the windows ignore clicks: no helper, real profile or Keychain item is read.
@MainActor
final class MainWindowHost: NSObject, FixtureHost {
    private var windows: [NSWindow] = []
    private(set) var failed = false
    private let directory: URL
    private let active: MainWindowAppearance
    private var reported: MainWindowAppearance?

    init(directory: URL, active: MainWindowAppearance) {
        self.directory = directory
        self.active = active
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        for name in [NSWindow.didBecomeKeyNotification, NSWindow.didResignKeyNotification,
                     NSApplication.didBecomeActiveNotification, NSApplication.didResignActiveNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(activeWindowMayHaveChanged(_:)), name: name, object: nil)
        }
        do {
            let visible = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 800)
            for (index, appearance) in MainWindowAppearance.allCases.enumerated() {
                let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 680, height: 472),
                    styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
                window.title = appearance.title
                window.isReleasedWhenClosed = false
                window.appearance = NSAppearance(named: appearance.name)
                window.contentView = NSHostingView(rootView: MainWindowView(model: try model()).allowsHitTesting(false))
                window.setFrameTopLeftPoint(NSPoint(x: visible.minX + 10 + CGFloat(index) * 700, y: visible.maxY - 10))
                window.orderFront(nil)
                windows.append(window)
            }
            NSApplication.shared.activate(ignoringOtherApps: true)
            windows.first { $0.title == active.title }?.makeKeyAndOrderFront(nil)
            Task { await reportReady() }
        } catch {
            failed = true
            axReport("main-window-host", "fail", "fixture-construction-failed")
            NSApplication.shared.terminate(nil)
        }
    }

    /// Reports the window that is really active, up to 5 seconds after asking
    /// for it. The line is flushed, because the output may go to a file.
    private func reportReady() async {
        for _ in 0..<50 where activeWindow != active {
            try? await Task.sleep(for: .milliseconds(100))
        }
        reportChange()
        report("main-window-host", "ready")
    }

    /// Read on the next turn, once AppKit has finished the change.
    @objc private func activeWindowMayHaveChanged(_ notification: Notification) {
        Task { reportChange() }
    }

    /// One line per change, so a picture can be tied to the window that was
    /// active while it was taken.
    private func reportChange() {
        guard activeWindow != reported else { return }
        reported = activeWindow
        report("main-window-key", "changed")
    }

    private func report(_ caseID: String, _ status: String) {
        axReport(caseID, status, (activeWindow?.rawValue ?? "no") + "-window-active")
        fflush(nil)
    }

    private var activeWindow: MainWindowAppearance? {
        guard NSApplication.shared.isActive, let title = NSApplication.shared.keyWindow?.title else { return nil }
        return MainWindowAppearance.allCases.first { $0.title == title }
    }

    private func model() throws -> AppModel {
        let model = AppModel(dependencies: AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: directory)))
        let attempt = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
        let states: [(String, ProfileRuntimeState)] = [
            ("Work VPN", .connected(attempt)), ("Staging", .failed(.pinMismatch)),
            ("Client Portal", .waitingForCredentialAccess(attempt)), ("Lab", .disconnected),
        ]
        for (name, state) in states {
            let profile = try VPNProfile(displayName: name, backend: .openConnect,
                                         endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)])
            model.profiles.append(profile)
            model.runtimeStates[profile.id] = state
            model.profileReadiness[profile.id] = .ready
        }
        model.storeStatus = .ready
        model.requestWindow(.profile(model.profiles[0].id))
        return model
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
#endif

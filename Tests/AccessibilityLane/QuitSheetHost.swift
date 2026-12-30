#if DEBUG
import AppKit
import ProfileStore
import SwiftUI
import VPNCore
@testable import ZeoVPNBarUI

/// Quits through the app's own path while the editor is open with a sheet of
/// its own. macOS attaches a sheet only to a visible window, and the quit ends
/// the process, so the ordinary tests cannot do this. The run passes only if it
/// first saw the same sheets hold up a plain request to quit. With `system` it
/// instead asks as macOS does at logout, with the app's hook for that in place.
@MainActor
final class QuitSheetHost: NSObject, FixtureHost {
    private(set) var failed = false
    private let directory: URL
    private var window: NSWindow?
    private var wasHeldUp = false
    private let system: Bool

    init(directory: URL, system: Bool) {
        self.directory = directory
        self.system = system
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if system { NSApplication.shared.letEverySheetEnd() }
        Task {
            do {
                try await check()
            } catch {
                finish("fail", (error as? Failure)?.reason ?? "fixture-construction-failed")
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if system { finish("pass", "quit-event-ended-the-app-with-sheets-open") }
        finish(wasHeldUp ? "pass" : "fail", wasHeldUp ? "quit-ended-the-app-with-sheets-open" : "sheets-did-not-hold-up-a-plain-quit")
    }

    private struct Failure: Error { let reason: String }

    private func finish(_ status: String, _ reason: String) -> Never {
        axReport("quit-sheet", status, reason)
        fflush(nil)
        try? FileManager.default.removeItem(at: directory)
        exit(status == "pass" ? 0 : 1)
    }

    private func check() async throws {
        let model = AppModel(dependencies: AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: directory)))
        let editor = ProfileEditor(model: model, mode: .create, preset: .anyConnect)
        let window = NSWindow(contentRect: NSRect(x: -9000, y: -9000, width: 800, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.alphaValue = 0
        window.contentView = NSHostingView(rootView: ProfilesView(model: model, editor: editor))
        window.orderFrontRegardless()
        self.window = window
        let sheet = try await attachedSheet(of: window)
        let inner = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100), styleMask: [.titled], backing: .buffered, defer: false)
        inner.isReleasedWhenClosed = false
        inner.alphaValue = 0
        sheet.beginSheet(inner, completionHandler: nil)
        guard try await attachedSheet(of: sheet) === inner else { throw Failure(reason: "second-sheet-did-not-open") }

        if system {
            // The hook runs on the turn after a sheet opened.
            try await Task.sleep(for: .milliseconds(200))
            // Sent to this process only.
            let event = NSAppleEventDescriptor(
                eventClass: AEEventClass(kCoreEventClass), eventID: AEEventID(kAEQuitApplication),
                targetDescriptor: NSAppleEventDescriptor(processIdentifier: getpid()),
                returnID: AEReturnID(kAutoGenerateReturnID), transactionID: AETransactionID(kAnyTransactionID)
            )
            _ = try event.sendEvent(options: .noReply, timeout: 1)
            try await Task.sleep(for: .seconds(2))
            throw Failure(reason: "app-still-running-after-the-quit-event")
        }
        NSApplication.shared.terminate(nil)
        try await Task.sleep(for: .seconds(1))
        wasHeldUp = true
        model.quitFromMenu()
        try await Task.sleep(for: .seconds(2))
        throw Failure(reason: "app-still-running-after-its-quit")
    }

    private func attachedSheet(of window: NSWindow) async throws -> NSWindow {
        for _ in 0..<50 where window.attachedSheet == nil { try await Task.sleep(for: .milliseconds(100)) }
        guard let sheet = window.attachedSheet else { throw Failure(reason: "sheet-did-not-open") }
        return sheet
    }
}
#endif

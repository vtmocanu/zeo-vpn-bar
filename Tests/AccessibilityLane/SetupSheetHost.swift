#if DEBUG
import AppKit
import CredentialStore
import CredentialStoreTestSupport
import ProfileStore
import SwiftUI
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Checks by itself, in a window on screen, that the editor's sheet stays open
/// when its first save replaces the setup page and part of that save is
/// refused. AppKit attaches a sheet only to a visible window, so the ordinary
/// tests cannot do this. The helper, the engine and the Keychain are scripted,
/// and the store is in the temporary folder of this run.
@MainActor
final class SetupSheetHost: NSObject, FixtureHost {
    private(set) var failed = false
    private let directory: URL
    private let dataOnly: Bool
    private var window: NSWindow?

    init(directory: URL, dataOnly: Bool) {
        self.directory = directory
        self.dataOnly = dataOnly
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Task {
            do {
                try await check()
                axReport("setup-sheet", "pass", dataOnly ? "data-prepared-no-window-shown" : "same-sheet-kept-its-error-and-saved-as-an-edit")
            } catch {
                failed = true
                axReport("setup-sheet", "fail", (error as? Failure)?.reason ?? "fixture-construction-failed")
            }
            fflush(nil)
            // Unlike terminate, this returns to the caller, which removes the folder.
            NSApplication.shared.stop(nil)
            if let wake = NSEvent.otherEvent(with: .applicationDefined, location: .zero, modifierFlags: [], timestamp: 0,
                                             windowNumber: 0, context: nil, subtype: 0, data1: 0, data2: 0) {
                NSApplication.shared.postEvent(wake, atStart: true)
            }
        }
    }

    private struct Failure: Error { let reason: String }

    private func require(_ condition: Bool, _ reason: String) throws {
        guard condition else { throw Failure(reason: reason) }
    }

    private func check() async throws {
        let model = try await model()
        try require(model.showsSetup, "setup-page-not-shown")
        let editor = ProfileEditor(model: model, mode: .create, preset: .anyConnect)
        editor.typedName = "Work VPN"
        editor.draft.endpoints = [.init(host: "vpn.example.com", port: "443")]
        editor.draft.openConnect?.serverPins = [RehearsalApp.pin]
        editor.reconnectAutomatically = true
        if dataOnly { return }

        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.title = "Setup sheet check"
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: ProfilesView(model: model, editor: editor))
        window.center()
        // Visible, but the keyboard stays where it is.
        window.orderFrontRegardless()
        self.window = window
        for _ in 0..<50 where window.attachedSheet == nil { try await Task.sleep(for: .milliseconds(100)) }
        guard let sheet = window.attachedSheet else { throw Failure(reason: "sheet-did-not-open") }

        // A pass counts only if the window was really on screen.
        try require(window.occlusionState.contains(.visible), "window-not-on-screen")

        // The preferences file is a newer app's, so only the option is refused.
        try require(await !editor.save(passphrase: { nil }), "option-was-not-refused")
        try require(!model.showsSetup && model.profiles.count == 1, "list-did-not-replace-the-page")
        try await Task.sleep(for: .seconds(1))
        try require(window.attachedSheet === sheet, "sheet-closed-with-the-page")
        try require(editor.formMessage == .reconnectOptionNotSaved(.localPreferences(.newerVersion)), "error-lost")

        editor.reconnectAutomatically = false
        try require(await editor.save(passphrase: { nil }), "second-save-refused")
        try require(model.profiles.count == 1, "second-save-made-another-profile")
        try require(window.attachedSheet === sheet, "sheet-replaced")
    }

    private func model() async throws -> AppModel {
        let paths = ProfileStorePaths(baseDirectory: directory)
        // The store makes its folder only with its first write.
        let folder = directory.appendingPathComponent("ProfileStore", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try Data(#"{"schemaVersion":2}"#.utf8).write(to: folder.appendingPathComponent("local-preferences.json"))
        let helper = RehearsalHelper()
        let model = AppModel(dependencies: AppDependencies(
            profileStore: ProfileStore(paths: paths), credentialStore: CredentialStore(backend: InMemoryCredentialBackend()),
            helperLeaseService: helper, helperStatusSource: helper,
            adapters: EngineAdapterRegistry(adapters: [RehearsalEngine(gatewaysStopped: directory.appendingPathComponent("gateways-stopped"))]),
            clock: ContinuousClock(), timeouts: .default
        ))
        await model.start()
        return model
    }
}
#endif

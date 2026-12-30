#if DEBUG
import AppKit
import Foundation
import ProfileStore
import SwiftUI
import VPNCore
@testable import ZeoVPNBarUI

@MainActor
struct FixtureView: View {
    let model: AppModel
    let form: GatewayChallengeDisplay
    let details: ConnectionDetailsDisplay
    let popover: PopoverDisplay
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                GroupBox("Production gateway prompt") {
                    GatewayChallengeView(model: model,
                        profileID: ProfileID(rawValue: "00000000-0000-4000-8000-000000000011")!,
                        attemptID: AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!, form: form)
                        .disabled(true)
                }
                GroupBox("Combining-mark visual check") {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Neighbour row above")
                        DiagnosticsView(lines: [GatewayDisplayText(AXFixtures.overdraw, maximumCharacters: 1024)])
                        Text("Neighbour row below")
                    }
                }
                GroupBox("Production popover") {
                    PopoverContentView(display: popover, refusal: { _ in nil }, perform: { _, _ in }, open: { _ in }, quit: {})
                }
                ForEach(Array(AXFixtures.statusCards.enumerated()), id: \.offset) { _, card in
                    GroupBox("Production status card") {
                        StatusCardView(display: card, perform: { _ in }, retryTitle: {}, content: {}).disabled(true)
                    }
                }
                GroupBox("Production Helper page") {
                    ScrollView { HelperPageView(model: model) }.frame(height: 300).disabled(true)
                }
                GroupBox("Production setup page") {
                    SetupView(model: model) { _ in }.frame(height: 900).disabled(true)
                }
                GroupBox("Production details") { ConnectionDetailsView(details: details) }
                GroupBox("Production diagnostics") { DiagnosticsView(lines: details.diagnostics) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(20)
        }
    }
}

@MainActor
protocol FixtureHost: NSApplicationDelegate {
    var failed: Bool { get }
}

@MainActor
final class AXHost: NSObject, FixtureHost {
    private var windows: [NSWindow] = []
    private var model: AppModel?
    private(set) var failed = false
    private let directory: URL
    init(directory: URL) { self.directory = directory }
    func applicationDidFinishLaunching(_ notification: Notification) {
        do {
            // The model is never started; disabled fixture controls cannot
            // contact the helper, load real profiles or read Keychain items.
            let model = AppModel(dependencies: AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: directory)))
            self.model = model
            let view = FixtureView(model: model, form: GatewayChallengeDisplay(try AXFixtures.form()), details: try AXFixtures.details(),
                                   popover: try AXFixtures.popover())
            let production = window(AXFixtures.productionTitle, size: NSSize(width: 900, height: 950))
            production.contentView = NSHostingView(rootView: view)
            production.center(); production.makeKeyAndOrderFront(nil)
            let control = window(AXFixtures.controlTitle, size: NSSize(width: 460, height: 180))
            control.contentView = NSHostingView(rootView: VStack(alignment: .leading) {
                ForEach(Array(AXFixtures.rawValues.enumerated()), id: \.offset) { _, value in
                    Text(verbatim: value).accessibilityLabel(Text(verbatim: value))
                }
            }.padding(20))
            control.setFrameOrigin(NSPoint(x: 30, y: 30)); control.orderFront(nil)
            for tab in ProfileEditorTab.allCases {
                let editor = ProfileEditor(model: model, mode: .create)
                editor.draft = AXFixtures.editorDraft()
                let editorWindow = window(AXFixtures.editorTitles[tab]!, size: NSSize(width: 720, height: 680))
                editorWindow.contentView = NSHostingView(rootView: ProfileEditorView(editor: editor, tab: tab).disabled(true))
                editorWindow.orderFront(nil)
            }
            let certificateEditor = ProfileEditor(model: model, mode: .create)
            certificateEditor.draft = AXFixtures.certificateDraft()
            let certificateWindow = window(AXFixtures.certificateEditorTitle, size: NSSize(width: 720, height: 680))
            certificateWindow.contentView = NSHostingView(
                rootView: ProfileEditorView(editor: certificateEditor, tab: .signInAndTrust).disabled(true))
            certificateWindow.orderFront(nil)
            NSApplication.shared.activate(ignoringOtherApps: true)
            axReport("fixture-host", "ready", "production-views-and-unfiltered-ax-control")
        } catch { failed = true; axReport("fixture-host", "fail", "fixture-construction-failed"); NSApplication.shared.terminate(nil) }
    }
    private func window(_ title: String, size: NSSize) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .resizable], backing: .buffered, defer: false)
        window.title = title; window.isReleasedWhenClosed = false
        windows.append(window); return window
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@MainActor func runAXHost(policy: NSApplication.ActivationPolicy = .regular, _ makeHost: (URL) -> any FixtureHost) throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-m9-ax-\(UUID())")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let application = NSApplication.shared
    application.setActivationPolicy(policy)
    let host = makeHost(directory)
    application.delegate = host
    withExtendedLifetime(host) { application.run() }
    if host.failed { throw AXObservationFailure.unavailable }
}
#endif

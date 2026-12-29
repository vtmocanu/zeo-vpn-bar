import AppKit
import Foundation
import SwiftUI
import Testing
import VPNCore
@testable import ZeoVPNBarUI

@Suite("OpenConnect settings view")
@MainActor
struct OpenConnectSettingsViewTests {
    @Test("incomplete, AnyConnect and portal editors construct with raw invalid fields and inline errors")
    func configurations() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft.backend = .openConnect
        for variant in 0..<3 {
            if variant == 1 { editor.configureOpenConnect() }
            if variant == 2 {
                editor.draft.openConnect?.engineProtocol = .globalProtect
                editor.draft.openConnect?.gpEntry = .portal
                editor.draft.openConnect?.serverPins = ["pin-sha256:AAAA"]
                #expect(await editor.save() == false)
            }
            let host = NSHostingView(rootView: OpenConnectSettingsSection(editor: editor))
            host.frame = NSRect(x: 0, y: 0, width: 800, height: 600)
            host.layoutSubtreeIfNeeded()
            for tab in ProfileEditorTab.allCases {
                let full = NSHostingView(rootView: ProfileEditorView(editor: editor, tab: tab))
                full.frame = NSRect(x: 0, y: 0, width: 720, height: 680)
                full.layoutSubtreeIfNeeded()
            }
        }
        // Construction/layout does not assert the hosted accessibility tree.
        #expect(editor.draft.openConnect?.serverPins == ["pin-sha256:AAAA"])
        #expect(editor.fieldErrors[.serverPin(0)] == .invalidServerPin)
    }
}

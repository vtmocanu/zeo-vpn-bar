import AppKit
import Foundation
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #49 M2: the menu's Quit asks first while a VPN is connected.
@Suite("Quit confirmation", .timeLimit(.minutes(1)))
@MainActor
struct QuitConfirmationTests {
    @Test("asks only for connected profiles, names them in list order, and only while the setting is on")
    func question() async throws {
        let h = try await UIHarness.make(profiles: ["Work VPN", "Lab", "Staging"].map { try UIFixtures.profile($0) })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let model = h.model
        let ids = model.profiles.map(\.id)
        #expect(model.quitQuestion == nil)
        for state in [ProfileRuntimeState.connecting(AttemptID()), .waitingForCredentialAccess(AttemptID()), .failed(.engineExited)] {
            model.runtimeStates[ids[0]] = state
            #expect(model.quitQuestion == nil)
        }
        model.runtimeStates[ids[2]] = .connected(AttemptID())
        #expect(model.quitQuestion == "Quit Zeo VPN Bar? This disconnects \(model.profiles[2].displayName).")
        model.runtimeStates[ids[0]] = .connectedWithPersistenceWarning(AttemptID(), slots: [:])
        #expect(model.quitQuestion
            == "Quit Zeo VPN Bar? This disconnects \(model.profiles[0].displayName), \(model.profiles[2].displayName).")

        #expect(await model.setAppPreference(.confirmQuitWhileConnected, to: false) == nil)
        #expect(model.quitQuestion == nil)
    }

    @Test("zeovpn quit never waits for the question")
    func toolDoesNotAsk() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        h.model.runtimeStates[h.model.profiles[0].id] = .connected(AttemptID())
        #expect(h.model.quitQuestion != nil)
        #expect(h.model.controlQuit().frames == [.quitAccepted])
    }

    private static func connected() async throws -> (h: UIHarness, terminations: Counter) {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        let counter = Counter()
        h.model.terminateApp = { counter.count += 1 }
        h.model.runtimeStates[h.model.profiles[0].id] = .connected(AttemptID())
        return (h, counter)
    }

    /// The sidebar with the page. The question takes its place from it.
    private static func split(in view: NSView) -> NSSplitView? {
        (view as? NSSplitView) ?? view.subviews.lazy.compactMap { split(in: $0) }.first
    }

    @MainActor
    private final class Counter { var count = 0 }

    @Test("Command-Q in the main window asks while a VPN is connected, and otherwise quits at once")
    func appMenu() async throws {
        let (h, terminations) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(!h.model.quitFromAppMenu(questionIsCovered: true))
        #expect(!h.model.asksToQuit && terminations.count == 0)
        // Again and again: still only asked.
        for _ in 0..<2 { #expect(h.model.quitFromAppMenu(questionIsCovered: false)) }
        #expect(h.model.asksToQuit && h.model.opensMainWindow && terminations.count == 0)

        h.model.asksToQuit = false
        h.model.runtimeStates[h.model.profiles[0].id] = .disconnected
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        #expect(!h.model.asksToQuit && terminations.count == 1)

        // Nothing to lose: a dialog in front changes nothing about that.
        #expect(h.model.quitFromAppMenu(questionIsCovered: true))
        #expect(!h.model.asksToQuit && terminations.count == 2)
    }

    @Test("unsaved changes are asked about too, whatever the setting for VPNs says")
    func unsavedChanges() async throws {
        let (h, terminations) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let vpn = "Quit Zeo VPN Bar? This disconnects \(h.model.profiles[0].displayName)."
        let sheet = QuitSheet()
        h.model.quitSheets = [sheet]
        #expect(h.model.quitQuestion == vpn)
        sheet.hasUnsavedChanges = true
        #expect(h.model.quitQuestion == vpn + " Any unsaved changes will be lost.")
        #expect(await h.model.setAppPreference(.confirmQuitWhileConnected, to: false) == nil)
        #expect(h.model.quitQuestion == "Quit Zeo VPN Bar? Any unsaved changes will be lost.")

        #expect(!h.model.quitFromAppMenu(questionIsCovered: true))
        #expect(!h.model.asksToQuit)
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        #expect(h.model.asksToQuit && !h.model.opensMainWindow && terminations.count == 0)
        // The tool never asks.
        #expect(h.model.controlQuit().frames == [.quitAccepted])
    }

    @Test("the editor has unsaved changes only while something differs from what it opened with")
    func editorChanges() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        for mode in [ProfileEditorMode.create, .edit(h.model.profiles[0].id)] {
            let editor = ProfileEditor(model: h.model, mode: mode, preset: .anyConnect)
            #expect(!editor.hasUnsavedChanges)
            let name = editor.typedName
            editor.typedName = "Lab"
            #expect(editor.hasUnsavedChanges)
            editor.typedName = name
            #expect(!editor.hasUnsavedChanges)
            editor.reconnectAutomatically.toggle()
            #expect(editor.hasUnsavedChanges)
            editor.reconnectAutomatically.toggle()
            editor.typedMenuBarLabel = "Q"
            #expect(editor.hasUnsavedChanges)
            editor.typedMenuBarLabel = ""
            editor.addEndpoint()
            #expect(editor.hasUnsavedChanges)
            editor.removeEndpoint(at: editor.draft.endpoints.count - 1)
            #expect(!editor.hasUnsavedChanges)
            editor.chooseCertificateFile(URL(fileURLWithPath: "/nonexistent/client.p12"))
            #expect(editor.hasUnsavedChanges)
            editor.cancelCertificateImport()
            #expect(!editor.hasUnsavedChanges)
        }
    }

    @Test("Return keeps the app running until the question is gone, also when a save ends meanwhile")
    func returnStaysSafe() async throws {
        struct Question: View {
            let state: QuitSheet
            let confirm: () -> Void, cancel: () -> Void
            var body: some View {
                QuitQuestionView(question: "Quit Zeo VPN Bar?", returnQuits: true, keepsEditing: state.hasUnsavedChanges, confirm: confirm, cancel: cancel)
            }
        }
        func press(_ key: String, _ code: UInt16, in window: NSWindow) throws {
            let event = try #require(NSEvent.keyEvent(
                with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber, context: nil,
                characters: key, charactersIgnoringModifiers: key, isARepeat: false, keyCode: code
            ))
            _ = window.performKeyEquivalent(with: event)
        }
        for startsUnsaved in [true, false] {
            let state = QuitSheet()
            state.hasUnsavedChanges = startsUnsaved
            let quits = Counter(), keeps = Counter()
            let host = NSHostingView(rootView: Question(state: state, confirm: { quits.count += 1 }, cancel: { keeps.count += 1 }))
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 372, height: 120), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            defer { window.close() }
            host.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(50))
            state.hasUnsavedChanges = false
            try await Task.sleep(for: .milliseconds(50))
            host.layoutSubtreeIfNeeded()
            try press("\r", 36, in: window)
            #expect(await eventually { quits.count == (startsUnsaved ? 0 : 1) && keeps.count == (startsUnsaved ? 1 : 0) })
            try press("\u{1b}", 53, in: window)
            #expect(await eventually { keeps.count == (startsUnsaved ? 2 : 1) })
        }
    }

    private static func sheetWithField() throws -> (sheet: QuitSheet, window: NSWindow, field: NSTextField, other: NSTextField) {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 100, height: 24)), other = NSTextField(frame: NSRect(x: 0, y: 40, width: 100, height: 24))
        for one in [field, other] { window.contentView?.addSubview(one) }
        let sheet = QuitSheet()
        sheet.window = window
        try #require(window.makeFirstResponder(field) && field.currentEditor() != nil)
        sheet.rememberFocus()
        try #require(window.makeFirstResponder(nil) && field.currentEditor() == nil)
        return (sheet, window, field, other)
    }

    @Test("a late update that takes the keyboard from the field again does not win")
    func focusIsKept() async throws {
        let (sheet, window, field, _) = try Self.sheetWithField()
        defer { window.close() }
        let turns = Counter()
        await sheet.returnFocus {
            turns.count += 1
            if turns.count == 5 { #expect(field.currentEditor() != nil && window.makeFirstResponder(nil)) }
        }.value
        #expect(turns.count > 6 && field.currentEditor() != nil)
    }

    @Test("a field that the user chose meanwhile keeps the keyboard")
    func otherFieldIsLeftAlone() async throws {
        let (sheet, window, field, other) = try Self.sheetWithField()
        defer { window.close() }
        let turns = Counter()
        await sheet.returnFocus {
            turns.count += 1
            if turns.count == 2 { #expect(window.makeFirstResponder(other)) }
        }.value
        #expect(turns.count == 2 && other.currentEditor() != nil && field.currentEditor() == nil)
    }

    @Test("a new question stops it, and the field gets the keyboard after that one")
    func askedAgain() async throws {
        let (sheet, window, field, _) = try Self.sheetWithField()
        defer { window.close() }
        let turns = Counter()
        let first = sheet.returnFocus {
            turns.count += 1
            guard turns.count == 2 else { return }
            #expect(window.makeFirstResponder(nil))
            sheet.rememberFocus()
        }
        await first.value
        #expect(turns.count == 2 && field.currentEditor() == nil)
        await sheet.returnFocus {}.value
        #expect(field.currentEditor() != nil)
    }

    @Test("the question shows under the form, which stays as it is, and goes with the form")
    func formKeepsItsText() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let editor = ProfileEditor(model: h.model, mode: .create)
        let host = NSHostingView(rootView: ProfileEditorView(editor: editor).modifier(QuitQuestionSheet(model: h.model)))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return h.model.quitSheets.last?.window === window })
        #expect(!h.model.hasUnsavedChanges && h.model.quitQuestion == nil)
        editor.typedName = "Lab"
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return h.model.hasUnsavedChanges })

        let field = try #require(Self.textField("Lab", in: host))
        #expect(window.makeFirstResponder(field))
        let before = host.fittingSize.height
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return host.fittingSize.height > before + 40 && !field.isEnabled })
        h.model.asksToQuit = false
        let isBack = await eventually { host.layoutSubtreeIfNeeded(); return host.fittingSize.height == before && field.currentEditor() != nil }
        #expect(isBack, "height \(host.fittingSize.height), was \(before); field enabled \(field.isEnabled), edited \(field.currentEditor() != nil), shown \(field.window != nil); key \(window.isKeyWindow)")
        #expect(editor.typedName == "Lab" && h.model.hasUnsavedChanges)

        // As after a save that ends while the question is open.
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        window.contentView = nil
        #expect(await eventually { h.model.quitSheets.isEmpty && !h.model.asksToQuit })
        #expect(h.model.quitQuestion == nil)
    }

    private static func textField(_ text: String, in view: NSView) -> NSTextField? {
        if let field = view as? NSTextField, field.isEditable, field.stringValue == text { return field }
        return view.subviews.lazy.compactMap { textField(text, in: $0) }.first
    }

    @Test("the question adds nothing that can hold up a logout, a restart or a shutdown: no dialog and no delegate that answers for the app")
    func systemQuit() async throws {
        #expect(!AppDelegate.instancesRespond(to: #selector(NSApplicationDelegate.applicationShouldTerminate(_:))))
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let host = NSHostingView(rootView: MainWindowView(model: h.model))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 680, height: 440), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = host
        defer { window.close() }
        host.layoutSubtreeIfNeeded()
        let before = try #require(Self.split(in: host)).frame.height
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return (Self.split(in: host)?.frame.height ?? before) < before - 40 })
        #expect(window.attachedSheet == nil && NSApp?.modalWindow == nil)
        #expect(host.fittingSize.height <= 440 + 40, "the question must fit in the smallest window")
    }

    @Test("before the app ends itself, no window may keep it running, also not a sheet on a sheet")
    func sheetsAllowQuit() {
        let windows = (0..<3).map { _ in
            NSWindow(contentRect: NSRect(x: 0, y: 0, width: 100, height: 100), styleMask: [.titled], backing: .buffered, defer: false)
        }
        for window in windows {
            window.isReleasedWhenClosed = false
            window.preventsApplicationTerminationWhenModal = true
        }
        defer { for window in windows { window.close() } }
        NSApplication.shared.letModalWindowsEnd()
        #expect(windows.allSatisfy { !$0.preventsApplicationTerminationWhenModal })
    }

    @Test("zeovpn quit is accepted while the question is open")
    func toolDuringQuestion() async throws {
        let (h, terminations) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        let answer = h.model.controlQuit()
        #expect(answer.frames == [.quitAccepted])
        answer.unsubscribe?()
        #expect(await eventually { terminations.count == 1 })
    }

    @Test("the question goes when the last VPN disconnects")
    func questionEnds() async throws {
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let host = NSHostingView(rootView: MainWindowView(model: h.model))
        host.frame = NSRect(x: 0, y: 0, width: 680, height: 440)
        host.layoutSubtreeIfNeeded()
        #expect(h.model.quitFromAppMenu(questionIsCovered: false))
        host.layoutSubtreeIfNeeded()
        h.model.runtimeStates[h.model.profiles[0].id] = .disconnected
        #expect(await eventually { host.layoutSubtreeIfNeeded(); return !h.model.asksToQuit })
    }

    @Test("main window image", .enabled(if: renderDirectory != nil))
    func image() async throws {
        let (h, _) = try await Self.connected()
        defer { try? FileManager.default.removeItem(at: h.base) }
        try await MainWindowRenderTests.writeWindow(MainWindowView(model: h.model), "window-quit", size: NSSize(width: 680, height: 440),
                                                    prepare: { _ = h.model.quitFromAppMenu(questionIsCovered: false) })
    }
}

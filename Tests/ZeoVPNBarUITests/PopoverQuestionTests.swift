import AppKit
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A server's question in the popover: which prompt an answer reaches, what
/// empties the fields, and that the server's text cannot move the app's own out
/// of sight. How the real popover closes needs the screen.
@Suite("Popover questions", .timeLimit(.minutes(1)))
@MainActor
struct PopoverQuestionTests {
    private typealias G = GatewayChallengeUITests

    private struct Rig {
        let h: M8UIHarness
        let id: ProfileID
        let attempt: AttemptID
        let engine: M8EngineSession
        let form: GatewayAuthForm

        /// Presses Submit on what `key` showed.
        @MainActor
        func press(_ entries: inout [GatewayAuthFieldName: String], _ key: PromptSession.Key, _ session: PromptSession,
                   form other: GatewayAuthForm? = nil, error: inout ChallengeEntryError?) -> Task<Void, Never>? {
            h.model.submitAnswers(&entries, selections: [G.selection: 7], for: GatewayChallengeDisplay(other ?? form), from: key, in: session, error: &error)
        }

        func cleanUp() { try? FileManager.default.removeItem(at: h.rig.paths.storeDirectory.deletingLastPathComponent()) }
    }

    /// A profile whose server asks for a text, a password and a choice.
    private static func rig() async throws -> Rig {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        (h.model.popoverSignInIsProven, h.model.sleepIsReported) = (true, true)
        await h.model.connect(profile.id)
        let attempt = try #require(await h.model.coordinator.state(of: profile.id).attemptID)
        #expect(await eventually { h.engine.session(attempt) != nil })
        let engine = try #require(h.engine.session(attempt)), form = try G.form()
        engine.expect(G.textSentinel, for: G.text)
        engine.expect(G.passwordSentinel, for: G.password)
        engine.emit(.authenticationChallenge(form))
        #expect(await h.wait(profile.id, for: .waitingForAuthentication(attempt, .engineChallenge(form))))
        return Rig(h: h, id: profile.id, attempt: attempt, engine: engine, form: form)
    }

    private static func session() -> PromptSession {
        let session = PromptSession(surface: .popover) {}
        session.closingIsWatched = true
        return session
    }

    private static var typed: [GatewayAuthFieldName: String] { [G.text: G.textSentinel, G.password: G.passwordSentinel] }

    // MARK: What a press sends

    @Test("Submit sends every answer once, to the question it was shown with, and leaves no field filled")
    func submit() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session()
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let key = try #require(session.key)
        #expect(key.identity == .challenge(r.id, r.attempt, r.form.promptID))
        var entries = Self.typed, error: ChallengeEntryError?
        let press = r.press(&entries, key, session, error: &error)
        #expect(entries.isEmpty && error == nil && session.key != key && session.isSubmitting)
        // The same button again, before the first press has been sent.
        var again = Self.typed
        #expect(r.press(&again, key, session, error: &error) == nil && again == Self.typed)
        await (try #require(press)).value
        #expect(r.engine.receipts == [M8ChallengeReceipt(
            promptID: r.form.promptID, fields: [G.text, G.password, G.selection].sorted(),
            textMatches: [G.text: true, G.password: true], selections: [G.selection: 7])])
        await r.h.model.disconnect(r.id)
    }

    @Test("an answer that is missing or too long sends nothing and stays in its field")
    func refusedAnswers() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session()
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let key = try #require(session.key)
        for (text, expected) in [("", ChallengeEntryError.incomplete), (String(repeating: "x", count: ChallengeResponse.maximumAnswerBytes + 1), .tooLong)] {
            var entries = Self.typed, error: ChallengeEntryError?
            entries[G.text] = text
            let before = entries
            #expect(r.press(&entries, key, session, error: &error) == nil)
            #expect(error == expected && entries == before && session.key == key && !session.isSubmitting)
        }
        #expect(r.engine.receipts.isEmpty)
        await r.h.model.disconnect(r.id)
    }

    @Test("presses from before the popover closed do nothing, although the question still waits", arguments: ["submit", "cancel", "back"])
    func oldPress(button: String) async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session()
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let old = try #require(session.key)
        session.clear(.dismissed)
        let now = session.key
        switch button {
        case "submit":
            var entries = Self.typed, error: ChallengeEntryError?
            #expect(r.press(&entries, old, session, error: &error) == nil)
            #expect(session.notice == .signInInterrupted(partlySent: false))
        case "cancel": #expect(r.h.model.cancelTyped(from: old, in: session) == nil)
        default: r.h.model.leavePopoverPrompt(from: old, in: session)
        }
        #expect(session.key == now && now != old && now?.identity == old.identity)
        #expect(await r.h.model.coordinator.state(of: r.id) == .waitingForAuthentication(r.attempt, .engineChallenge(r.form)))
        #expect(r.engine.receipts.isEmpty)
        await r.h.model.disconnect(r.id)
    }

    @Test("the server's next question takes the place of the first, and nothing typed for the first is sent with it")
    func nextQuestion() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session(), next = try G.form(promptID: 2, error: "Wrong code")
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let old = try #require(session.key)
        // The main window answers the first one, and the server asks again.
        r.engine.afterSubmit(next)
        guard let response = G.response(r.form) else { Issue.record("response missing"); return }
        let answered = r.h.model.submitChallenge(profileID: r.id, attemptID: r.attempt, promptID: r.form.promptID, response: response)
        #expect(await (try #require(answered)).value == nil)
        #expect(await r.h.wait(r.id, for: .waitingForAuthentication(r.attempt, .engineChallenge(next))))
        #expect(r.h.model.question(old.identity) == nil)

        // The old Submit comes before the popover has noticed, and after it.
        var entries = Self.typed, error: ChallengeEntryError?
        #expect(r.press(&entries, old, session, error: &error) == nil)
        #expect(session.notice == .promptNoLongerActive)
        r.h.model.followPopoverPrompt(session)
        let new = try #require(session.key)
        #expect(new.identity == .challenge(r.id, r.attempt, next.promptID) && new.generation != old.generation && session.notice == nil)
        #expect(r.h.model.question(new.identity) == GatewayChallengeDisplay(next))
        #expect(r.press(&entries, old, session, error: &error) == nil)
        // Not even with the new question's key: the form is the old one.
        #expect(r.press(&entries, new, session, error: &error) == nil && !session.isSubmitting)
        #expect(r.engine.receipts.map(\.promptID) == [r.form.promptID])
        await r.h.model.disconnect(r.id)
    }

    @Test("a press is withdrawn when the fields are emptied before it was sent",
          arguments: [PromptSession.Surface.popover, .window], [PromptSession.Trigger.screenLocked, .sleep, .otherRow])
    func withdrawn(surface: PromptSession.Surface, trigger: PromptSession.Trigger) async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = PromptSession(surface: surface) {}
        session.closingIsWatched = true
        session.show(r.h.model.promptIdentity(r.id))
        var entries = Self.typed, error: ChallengeEntryError?
        let press = r.press(&entries, try #require(session.key), session, error: &error)
        // The task has not begun: nothing was awaited since the press.
        session.clear(trigger)
        await (try #require(press)).value
        #expect(session.result.refusal == .signInInterrupted(partlySent: false))
        #expect(r.engine.receipts.isEmpty)
        #expect(await r.h.model.coordinator.state(of: r.id) == .waitingForAuthentication(r.attempt, .engineChallenge(r.form)))
        await r.h.model.disconnect(r.id)
    }

    @Test("when the window and the popover answer together, one answer arrives")
    func twoSurfaces() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let popover = Self.session(), window = PromptSession(surface: .window) {}
        try #require(r.h.model.openPopoverPrompt(r.id, in: popover))
        window.show(r.h.model.promptIdentity(r.id))
        var first = Self.typed, second = Self.typed, error: ChallengeEntryError?
        let a = r.press(&first, try #require(window.key), window, error: &error)
        let b = r.press(&second, try #require(popover.key), popover, error: &error)
        await (try #require(a)).value
        await (try #require(b)).value
        #expect(r.engine.receipts.count == 1)
        #expect([window.result.refusal, popover.result.refusal].filter { $0 == nil }.count == 1)
        await r.h.model.disconnect(r.id)
    }

    @Test("Cancel ends the attempt that asked")
    func cancel() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session()
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let key = try #require(session.key)
        let cancelled = try #require(r.h.model.cancelTyped(from: key, in: session))
        await cancelled.value
        #expect(await r.h.wait(r.id, for: .failed(.userCancelled)))
        #expect(r.engine.cancellations == [r.form.promptID] && r.engine.receipts.isEmpty)
        r.h.model.followPopoverPrompt(session)
        #expect(session.identity == nil)
    }

    @Test("without the gate Answer stays with the main window, and an open question closes unsent", arguments: 0..<4)
    func gate(missing: Int) async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let session = Self.session()
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        let key = try #require(session.key)
        switch missing {
        case 0: r.h.model.popoverSignInIsProven = false
        case 1: r.h.model.sleepIsReported = false
        case 2: session.closingIsWatched = false
        default: r.h.model.catalogReadFailed()
        }
        var entries = Self.typed, error: ChallengeEntryError?
        #expect(r.press(&entries, key, session, error: &error) == nil && entries == Self.typed)
        r.h.model.followPopoverPrompt(session)
        #expect(session.identity == nil && !r.h.model.openPopoverPrompt(r.id, in: session))
        #expect(r.engine.receipts.isEmpty)
        await r.h.model.disconnect(r.id)
    }

    // MARK: In a window

    private static func window(_ view: some View) -> (NSWindow, NSView) {
        let hosting = NSHostingView(rootView: view.frame(width: PopoverContentView.width))
        let window = NSWindow(contentRect: NSRect(origin: .zero, size: hosting.fittingSize), styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        window.setContentSize(hosting.fittingSize)
        hosting.layoutSubtreeIfNeeded()
        return (window, hosting)
    }

    private static func fields(_ view: NSView) -> [NSTextField] {
        if let field = view as? NSTextField, field.isEditable { return [field] }
        return view.subviews.flatMap(fields)
    }

    private static func question(_ form: GatewayAuthForm, _ session: PromptSession) -> PopoverQuestionView {
        PopoverQuestionView(name: "Profile A", form: GatewayChallengeDisplay(form), session: session, submit: { _, _, _ in }, cancel: {}, back: {})
    }

    /// Every text, field and choice at its limit.
    static func largest() throws -> GatewayAuthForm {
        func words(_ bytes: Int) -> String { String(String(repeating: "**long** words ", count: bytes / 8).prefix(bytes)) }
        let options = try (0..<8).map { try GatewayAuthForm.Option(index: UInt8($0), label: words(GatewayAuthForm.maximumOptionLabelBytes)) }
        return try GatewayAuthForm(
            promptID: try #require(ChallengePromptID(rawValue: 1)), formID: try #require(GatewayFormID(rawValue: GatewayAuthForm.challengeFormID)),
            message: words(GatewayAuthForm.maximumTextBytes), banner: words(GatewayAuthForm.maximumTextBytes), errorText: words(GatewayAuthForm.maximumTextBytes),
            fields: (0..<GatewayAuthForm.maximumFields).map { number in
                try GatewayAuthForm.Field(name: try #require(GatewayAuthFieldName(rawValue: "field\(number)")), label: words(GatewayAuthForm.maximumLabelBytes),
                                          kind: number % 2 == 0 ? .select(options) : number % 4 == 1 ? .text : .password)
            }
        )
    }

    @Test("the largest question scrolls inside a fixed height, every field can be reached, and nothing else is in the part that scrolls")
    func largestQuestion() throws {
        let session = PromptSession(surface: .popover) {}
        let (window, hosting) = Self.window(Self.question(try Self.largest(), session))
        defer { window.close() }
        #expect(hosting.fittingSize.height < 560)
        let fields = Self.fields(hosting)
        #expect(fields.count == GatewayAuthForm.maximumFields / 2)
        let last = try #require(fields.last), scroll = try #require(last.enclosingScrollView), content = try #require(scroll.documentView)
        #expect(content.frame.height > scroll.contentSize.height && scroll.contentSize.height <= 300)
        last.scrollToVisible(last.bounds)
        #expect(scroll.documentVisibleRect.intersects(last.convert(last.bounds, to: content)))
    }

    @Test("closing empties a plain field and a password field at once, before anything is drawn again", arguments: [false, true])
    func emptied(secure: Bool) throws {
        let center = NotificationCenter(), reader = NSObject()
        let watcher = PopoverWindowWatcher(center: center) { _ in true }
        let session = PromptSession(surface: .popover) { watcher.emptyFields() }
        session.show(.challenge(ProfileID(), AttemptID(), try #require(ChallengePromptID(rawValue: 1))))
        let (window, hosting) = Self.window(Self.question(try G.form(), session))
        defer { window.close() }
        watcher.attach(window, by: reader)
        watcher.dismissed = { session.clear($0) }
        let field = try #require(Self.fields(hosting).first { ($0 is NSSecureTextField) == secure })
        #expect(window.makeFirstResponder(field))
        let editor = try #require(field.currentEditor() as? NSTextView)
        editor.insertText("half-typed", replacementRange: NSRange(location: 0, length: 0))
        #expect(field.stringValue == "half-typed")

        center.post(name: NSWindow.didResignKeyNotification, object: window)
        #expect(field.stringValue.isEmpty && field.currentEditor() == nil && editor.string.isEmpty)
    }

    @Test("Submit in the popover sends what is typed also while a field is being edited, and leaves the new fields empty")
    func submitWhileEditing() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        final class Seen {
            var session: PromptSession?
            var press: (() -> Void)?
        }
        let seen = Seen()
        let (window, hosting) = Self.window(PopoverView(model: r.h.model, probe: PopoverSignInProbe(
            shown: { seen.press = $1 }, emptied: { _, _, _ in }, attached: { seen.session = $1 })))
        defer { window.close() }
        #expect(await eventually { seen.session?.closingIsWatched == true })
        let session = try #require(seen.session)
        try #require(r.h.model.openPopoverPrompt(r.id, in: session))
        func fields() -> [NSTextField] {
            hosting.layoutSubtreeIfNeeded()
            return Self.fields(hosting)
        }
        #expect(await eventually { fields().count == 2 && seen.press != nil })
        // The server refuses this delivery, so the same question stays.
        r.engine.afterSubmit(nil, delivery: .stalePrompt)
        for (index, text) in [G.textSentinel, G.passwordSentinel].enumerated() {
            let field = try #require(fields().dropFirst(index).first)
            #expect(window.makeFirstResponder(field))
            (try #require(field.currentEditor() as? NSTextView)).insertText(text, replacementRange: NSRange(location: 0, length: 0))
            #expect(await eventually { fields().dropFirst(index).first?.stringValue == text })
        }
        let old = fields()
        #expect((window.firstResponder as? NSTextView)?.isFieldEditor == true)
        seen.press?()
        #expect(old.allSatisfy(\.stringValue.isEmpty) && (window.firstResponder as? NSTextView)?.isFieldEditor != true)
        #expect(await eventually { r.engine.receipts.count == 1 })
        #expect(r.engine.receipts.first?.textMatches == [G.text: true, G.password: true])
        #expect(await r.h.wait(r.id, for: .waitingForAuthentication(r.attempt, .engineChallenge(r.form))))
        // Closed meanwhile or still there: either way with empty fields.
        if session.identity == nil { try #require(r.h.model.openPopoverPrompt(r.id, in: session)) }
        #expect(await eventually { fields().map(\.stringValue) == ["", ""] })
        await r.h.model.disconnect(r.id)
    }

    @Test("a refused Cancel is said at the prompt it was pressed in, never at another one")
    func refusedCancel() async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let shown = PromptIdentity.challenge(r.id, r.attempt, try #require(ChallengePromptID(rawValue: 9)))
        for replaced in [false, true] {
            let session = PromptSession(surface: .window) {}
            session.show(shown)
            let cancel = r.h.model.cancelTyped(from: try #require(session.key), in: session)
            if replaced { session.show(r.h.model.promptIdentity(r.id)) }
            await (try #require(cancel)).value
            #expect(session.result.refusal == (replaced ? nil : .runtime(.stalePrompt)))
        }
        #expect(r.engine.cancellations.isEmpty)
        await r.h.model.disconnect(r.id)
    }

    private enum Event: CaseIterable { case lock, sleep, otherApp }

    @Test("in the main window a lock or sleep empties the answers; another app does not", arguments: Event.allCases)
    private func mainWindow(event: Event) async throws {
        let r = try await Self.rig()
        defer { r.cleanUp() }
        let (window, hosting) = Self.window(GatewayChallengeView(
            model: r.h.model, profileID: r.id, attemptID: r.attempt, form: GatewayChallengeDisplay(r.form)))
        defer { window.close() }
        func shown() -> [String] {
            hosting.layoutSubtreeIfNeeded()
            return Self.fields(hosting).map(\.stringValue)
        }
        for (index, text) in ["first", "second"].enumerated() {
            let field = try #require(Self.fields(hosting).dropFirst(index).first)
            #expect(window.makeFirstResponder(field))
            (try #require(field.currentEditor() as? NSTextView)).insertText(text, replacementRange: NSRange(location: 0, length: 0))
            #expect(await eventually { shown().dropFirst(index).first == text })
        }
        #expect(await eventually { !r.h.model.promptSessions.compactMap(\.session).isEmpty })
        let session = try #require(r.h.model.promptSessions.compactMap(\.session).first)
        switch event {
        case .lock, .sleep:
            r.h.model.emptyTypedText(for: event == .lock ? .screenLocked : .sleep)
            #expect(await eventually { shown() == ["", ""] })
        case .otherApp:
            session.clear(.appInactive)
            // Long enough for a wrong emptying to show.
            try await Task.sleep(for: .milliseconds(300))
            #expect(shown() == ["first", "second"])
        }
        #expect(r.engine.receipts.isEmpty)
        await r.h.model.disconnect(r.id)
    }

    // MARK: The source

    @Test("the popover draws nothing of the server's itself, and keeps its own words and buttons out of the part that scrolls")
    func source() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Sources/ZeoVPNBar/Views/PopoverQuestionView.swift")
        let source = try String(contentsOf: url, encoding: .utf8)
        for own in ["form.message", "form.banner", "form.error", "form.fields", "displayLabel", "TextField(", "SecureField(", "Picker(", ".help(", "NSPasteboard"] {
            #expect(!source.contains(own), "\(own)")
        }
        #expect(source.components(separatedBy: "GatewayChallengeFields(form: form").count == 2)
        let order = try ["PopoverPromptHeader(", "Label(\"Requested by the VPN server\"", "ScrollView { fields }", "Button(\"Cancel connection\"", "Button(\"Submit\""]
            .map { try #require(source.range(of: $0)).lowerBound }
        #expect(order == order.sorted())
        #expect(source.components(separatedBy: "ScrollView {").count == 2)
    }
}

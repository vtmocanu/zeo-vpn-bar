import AppKit
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// The main window's password prompt: what a press sends, and when the typed
/// text goes.
@Suite("Main window prompt", .timeLimit(.minutes(1)))
@MainActor
struct WindowPromptTests {
    private struct Prompt {
        let h: UIHarness
        let id: ProfileID
        let session: PromptSession
        let slots: [CredentialSlotDescriptor]
        var displayed: Set<CredentialSlotID> { Set(slots.map(\.id)) }
        @MainActor var key: PromptSession.Key { get throws { try #require(session.key) } }
    }

    private static func prompt() async throws -> Prompt {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let session = PromptSession(surface: .window) {}
        session.show(h.model.promptIdentity(a.id))
        h.model.watch(session)
        return Prompt(h: h, id: a.id, session: session, slots: h.model.promptedSlots(a.id))
    }

    @Test("Submit sends its own slot and leaves the prompt with the others, whose fields are not renewed")
    func oneSlot() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let key = try p.key
        p.h.model.profileMessages[p.id] = .unexpected
        var entry = UIFixtures.loginSentinel
        let task = try #require(p.h.model.submitTyped(&entry, for: p.slots[0], remember: false, displayed: p.displayed, from: key, in: p.session))
        #expect(entry.isEmpty && p.session.isSubmitting)
        await task.value
        #expect(await p.h.awaitState(p.id) { $0.promptedSlots == Array(FakeEngineAdapter.allSlots.dropFirst()) })
        #expect(p.session.key == key && !p.session.isSubmitting)
        #expect(p.session.result == CredentialAnswerResult())
        #expect(p.h.model.profileMessages[p.id] == nil)
    }

    @Test("an entry over the limit is refused at its own field and stays there")
    func tooLong() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let long = String(repeating: "x", count: SecretEntry.maximumBytes(for: p.slots[0]) + 1)
        var entry = long
        #expect(p.h.model.submitTyped(&entry, for: p.slots[0], remember: false, displayed: p.displayed, from: try p.key, in: p.session) == nil)
        #expect(entry == long)
        #expect(p.session.result.slots == [p.slots[0].id: .secretTooLong])
        #expect(p.h.model.profileMessages[p.id] == nil)
    }

    @Test("a press from before a lock or sleep sends nothing and says so", arguments: [SystemPauseObserver.Event.screenLocked, .sleep])
    func pressedBeforeThePause(event: SystemPauseObserver.Event) async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let old = try p.key
        p.h.model.emptyTypedText(for: event)
        #expect(p.session.key != old)
        var entry = UIFixtures.loginSentinel
        #expect(p.h.model.submitTyped(&entry, for: p.slots[0], remember: false, displayed: p.displayed, from: old, in: p.session) == nil)
        #expect(p.session.notice == .signInInterrupted(partlySent: false))
        #expect(p.h.state(p.id)?.promptedSlots == FakeEngineAdapter.allSlots)
    }

    @Test("Cancel from the shown prompt ends the attempt; from an earlier attempt's prompt it does nothing")
    func cancel() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let old = try p.key
        await p.h.model.cancelTyped(from: old, in: p.session)?.value
        #expect(await p.h.awaitState(p.id) { $0 == .failed(.userCancelled) })
        await p.h.model.connect(p.id)
        #expect(await p.h.awaitState(p.id) { $0.isPrompting })
        p.session.show(p.h.model.promptIdentity(p.id))
        #expect(p.h.model.cancelTyped(from: old, in: p.session) == nil)
        #expect(p.h.state(p.id)?.isPrompting == true)
    }

    @Test("a press on a prompt that has ended sends nothing, says so there, and leaves the profile's message alone")
    func endedMeanwhile() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let key = try p.key
        await p.h.model.disconnect(p.id)
        #expect(await p.h.awaitState(p.id) { $0.attemptID == nil })
        p.h.model.profileMessages[p.id] = .unexpected
        var entry = UIFixtures.loginSentinel
        #expect(p.h.model.submitTyped(&entry, for: p.slots[0], remember: false, displayed: p.displayed, from: key, in: p.session) == nil)
        #expect(p.session.notice == .promptNoLongerActive)
        #expect(p.h.model.profileMessages[p.id] == .unexpected)
    }

    @Test("a press on a button that was shown with other slots sends nothing and keeps the field")
    func otherSlots() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        var entry = UIFixtures.loginSentinel
        #expect(p.h.model.submitTyped(&entry, for: p.slots[0], remember: false, displayed: [p.slots[0].id], from: try p.key, in: p.session) == nil)
        #expect(entry == UIFixtures.loginSentinel)
        #expect(p.session.notice == .signInInterrupted(partlySent: false))
        #expect(p.h.state(p.id)?.promptedSlots == FakeEngineAdapter.allSlots)
    }

    @Test("an old Cancel does nothing after a lock, also for the same attempt")
    func cancelBeforeTheLock() async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let old = try p.key
        p.h.model.emptyTypedText(for: .screenLocked)
        #expect(p.h.model.cancelTyped(from: old, in: p.session) == nil)
        #expect(p.h.state(p.id)?.isPrompting == true)
    }

    @Test("a submission that reports after another attempt has started leaves that one's message alone",
          arguments: [CredentialAnswerResult(), CredentialAnswerResult(refusal: .promptNoLongerActive)])
    func lateReport(result: CredentialAnswerResult) async throws {
        let p = try await Self.prompt()
        defer { try? FileManager.default.removeItem(at: p.h.base) }
        let starts = p.h.model.attemptsStarted[p.id, default: 0]
        await p.h.model.disconnect(p.id)
        #expect(await p.h.awaitState(p.id) { $0.attemptID == nil })
        // Control: before another start it does update the message.
        p.h.model.profileMessages[p.id] = .unexpected
        p.h.model.reportTyped(result, for: p.id, startedAt: starts)
        #expect(p.h.model.profileMessages[p.id] == result.refusal)

        await p.h.model.connect(p.id)
        #expect(await p.h.awaitState(p.id) { $0.isPrompting })
        await p.h.model.disconnect(p.id)
        #expect(await p.h.awaitState(p.id) { $0.attemptID == nil })
        p.h.model.profileMessages[p.id] = .unexpected
        p.h.model.reportTyped(result, for: p.id, startedAt: starts)
        #expect(p.h.model.profileMessages[p.id] == .unexpected)
    }

    // MARK: The mounted view

    @Test("Return sends the field it is pressed in, and nothing from an empty one, after a move to another field or after a lock")
    func returnKey() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let hosting = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: a) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled],
                              backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        defer { window.close() }
        hosting.layoutSubtreeIfNeeded()
        func fields() -> [NSSecureTextField] {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting)
        }
        func editor(_ index: Int) throws -> NSTextView {
            let field = try #require(fields().dropFirst(index).first)
            #expect(window.makeFirstResponder(field))
            return try #require(field.currentEditor() as? NSTextView)
        }
        func type() async throws -> NSTextView {
            let editor = try editor(0)
            editor.insertText(UIFixtures.loginSentinel, replacementRange: NSRange(location: 0, length: 0))
            #expect(await eventually { fields().first?.stringValue == UIFixtures.loginSentinel })
            return editor
        }
        func nothingSent() async throws {
            // Long enough for a wrong submission to show.
            try await Task.sleep(for: .milliseconds(300))
            #expect(h.state(a.id)?.promptedSlots == FakeEngineAdapter.allSlots)
        }
        try editor(0).insertNewline(nil)
        try await nothingSent()
        let old = try await type()
        try editor(1).insertNewline(nil)
        try await nothingSent()
        h.model.emptyTypedText(for: .screenLocked)
        old.insertNewline(nil)
        try await nothingSent()
        #expect(await eventually { fields().first?.stringValue == "" })

        try await type().insertNewline(nil)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == Array(FakeEngineAdapter.allSlots.dropFirst()) })
    }

    private enum Cursor: CaseIterable { case inTheSentField, inAnotherField, outside }

    @Test("the cursor starts in the first field and moves on only when its own field was sent", arguments: Cursor.allCases)
    private func cursor(_ cursor: Cursor) async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let hosting = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: a) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled],
                              backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        defer { window.close() }
        func fields() -> [NSSecureTextField] {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting)
        }
        func fieldWithCursor() -> Int? {
            fields().firstIndex { field in field.currentEditor().map { $0 === window.firstResponder } == true }
        }
        let count = FakeEngineAdapter.allSlots.count
        // With two, staying in a field and moving on would look the same.
        try #require(count >= 3)
        #expect(await eventually { fields().count == count && fieldWithCursor() == 0 })

        let last = try #require(fields().last)
        switch cursor {
        case .inTheSentField: break
        case .inAnotherField: #expect(window.makeFirstResponder(last))
        case .outside: #expect(window.makeFirstResponder(nil))
        }
        // The view has to notice the move before the field goes.
        try await Task.sleep(for: .milliseconds(300))
        let session = try #require(h.model.promptSessions.compactMap(\.session).first)
        let displayed = h.model.promptedSlots(a.id)
        var entry = UIFixtures.loginSentinel
        await h.model.submitTyped(&entry, for: displayed[0], remember: false, displayed: Set(displayed.map(\.id)),
                                  from: try #require(session.key), in: session)?.value
        #expect(await eventually { fields().count == count - 1 })
        let expected: Int? = switch cursor {
        case .inTheSentField: 0
        case .inAnotherField: count - 2
        case .outside: nil
        }
        #expect(await eventually { fieldWithCursor() == expected })
        // Long enough for a wrong move to show.
        try await Task.sleep(for: .milliseconds(300))
        #expect(fieldWithCursor() == expected)
    }

    /// The window is there before the question and has its cursor elsewhere, so
    /// AppKit's own choice of a first field cannot pass for the app's.
    @Test("a question that appears takes the cursor from where it was")
    func cursorFromElsewhere() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let hosting = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: a) {})
        let elsewhere = NSTextField(frame: NSRect(x: 0, y: 600, width: 200, height: 24))
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 800, height: 640))
        hosting.frame = NSRect(x: 0, y: 0, width: 800, height: 600)
        content.addSubview(hosting)
        content.addSubview(elsewhere)
        let window = NSWindow(contentRect: content.frame, styleMask: [.titled], backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = content
        defer { window.close() }
        func fields() -> [NSSecureTextField] {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting)
        }
        func hasCursor(_ field: NSTextField) -> Bool { field.currentEditor().map { $0 === window.firstResponder } == true }
        #expect(fields().isEmpty)
        #expect(window.makeFirstResponder(elsewhere) && hasCursor(elsewhere))

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        #expect(await eventually { fields().count == FakeEngineAdapter.allSlots.count && fields().first.map(hasCursor) == true })
        #expect(!hasCursor(elsewhere))
    }

    @Test("a server's question starts in its first empty field, never in a list to choose from")
    func serverQuestion() throws {
        let choice = try #require(GatewayAuthFieldName(rawValue: "choice")), code = try #require(GatewayAuthFieldName(rawValue: "code"))
        let form = GatewayChallengeDisplay(try GatewayAuthForm(
            promptID: #require(ChallengePromptID(rawValue: 1)), formID: #require(GatewayFormID(rawValue: "_challenge")),
            message: nil, banner: nil, errorText: nil,
            fields: [
                GatewayAuthForm.Field(name: choice, label: "Method", kind: .select([GatewayAuthForm.Option(index: 1, label: "Phone")])),
                GatewayAuthForm.Field(name: code, label: "Code", kind: .password),
            ]
        ))
        #expect(GatewayChallengeView.emptyField(of: form, entries: [:]) == code)
        #expect(GatewayChallengeView.emptyField(of: form, entries: [code: "1"]) == nil)
    }

    private enum Event: CaseIterable { case lock, sleep, otherApp, otherSlotSubmitted }

    @Test("a lock or sleep empties the fields; another app or a submitted neighbour does not", arguments: Event.allCases)
    private func fields(event: Event) async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let hosting = NSHostingView(rootView: ProfileDetailView(model: h.model, profile: a) {})
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled],
                              backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        defer { window.close() }
        hosting.layoutSubtreeIfNeeded()
        func shown() -> [String] {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting).map(\.stringValue)
        }
        for (index, text) in ["first", "second"].enumerated() {
            let field = try #require(CredentialEntryIdentityTests.secureFields(hosting).dropFirst(index).first)
            #expect(window.makeFirstResponder(field))
            let editor = try #require(field.currentEditor() as? NSTextView)
            editor.insertText(text, replacementRange: NSRange(location: 0, length: 0))
            #expect(await eventually { shown().dropFirst(index).first == text })
        }
        let session = try #require(h.model.promptSessions.compactMap(\.session).first)
        let slots = FakeEngineAdapter.allSlots.count

        switch event {
        case .lock, .sleep:
            h.model.emptyTypedText(for: event == .lock ? .screenLocked : .sleep)
            #expect((window.firstResponder as? NSTextView)?.isFieldEditor != true)
            #expect(await eventually { shown() == Array(repeating: "", count: slots) })
        case .otherApp:
            session.clear(.appInactive)
            // Long enough for a wrong renewal to show.
            try await Task.sleep(for: .milliseconds(300))
            #expect(Array(shown().prefix(2)) == ["first", "second"])
        case .otherSlotSubmitted:
            let displayed = h.model.promptedSlots(a.id)
            var entry = UIFixtures.loginSentinel
            await h.model.submitTyped(&entry, for: displayed[0], remember: false, displayed: Set(displayed.map(\.id)),
                                      from: try #require(session.key), in: session)?.value
            #expect(await eventually { shown().count == slots - 1 })
            #expect(shown().first == "second")
        }
    }
}

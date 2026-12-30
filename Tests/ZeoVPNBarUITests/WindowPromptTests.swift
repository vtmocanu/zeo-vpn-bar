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

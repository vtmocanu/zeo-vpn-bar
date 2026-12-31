import AppKit
@testable import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Signing in inside the popover: when it is offered, what empties it, and
/// what a press sends. How the system closes the real popover is not tested
/// here; that needs the screen.
@Suite("Popover sign-in", .timeLimit(.minutes(1)))
@MainActor
struct PopoverSignInTests {
    private static let slots = FakeEngineAdapter.allSlots

    private static func harness(_ names: [String] = [UIFixtures.nameA]) async throws -> (UIHarness, [ProfileID]) {
        let profiles = try names.map { try UIFixtures.profile($0) }
        let h = try await UIHarness.make(profiles: profiles)
        h.model.popoverSignInIsProven = true
        h.model.sleepIsReported = true
        for profile in profiles {
            await h.model.connect(profile.id)
            #expect(await h.awaitState(profile.id) { $0.promptedSlots == slots })
        }
        return (h, profiles.map(\.id))
    }

    private static func session(watched: Bool = true) -> PromptSession {
        let session = PromptSession(surface: .popover) {}
        session.closingIsWatched = watched
        return session
    }

    private static func typed(_ slots: [CredentialSlotID] = slots) -> [CredentialSlotID: String] {
        Dictionary(uniqueKeysWithValues: slots.map { ($0, UIFixtures.loginSentinel) })
    }

    // MARK: The gate

    @Test("a new model does not offer it, and each missing condition closes it", arguments: 0..<4)
    func gate(missing: Int) async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let fresh = try await UIHarness.make(profiles: [])
        defer { try? FileManager.default.removeItem(at: fresh.base) }
        #expect(!fresh.model.popoverSignInIsProven && !fresh.model.offersPopoverSignIn(in: Self.session()))

        let session = Self.session()
        #expect(h.model.openPopoverPrompt(ids[0], in: session))
        switch missing {
        case 0: h.model.popoverSignInIsProven = false
        case 1: h.model.sleepIsReported = false
        case 2: session.closingIsWatched = false
        // Nothing missing: the control.
        default: break
        }
        #expect(h.model.offersPopoverSignIn(in: session) == (missing == 3))
        h.model.followPopoverPrompt(session)
        #expect((session.identity == nil) == (missing != 3))
        // Another popover whose window is watched does not open this one.
        #expect(h.model.openPopoverPrompt(ids[0], in: session) == (missing == 3))
        #expect(h.model.openPopoverPrompt(ids[0], in: Self.session()) == (missing >= 2))
    }

    @Test("a profile that asks for nothing opens no prompt")
    func nothingAsked() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        await h.model.disconnect(ids[0])
        #expect(await h.awaitState(ids[0]) { $0.attemptID == nil })
        let session = Self.session()
        #expect(!h.model.openPopoverPrompt(ids[0], in: session) && session.identity == nil)
    }

    @Test("the prompt closes when the profiles can no longer be read, sends nothing, and does not come back by itself", arguments: 0..<3)
    func unreadableProfiles(way: Int) async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session(), profiles = h.model.profiles
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let key = try #require(session.key)
        // Each is enough on its own. In the last one the earlier list stays.
        switch way {
        case 0: h.model.storeStatus = .unreadable(.unexpected)
        case 1: h.model.profiles = []
        default: h.model.showCatalog(ProfileListing(revision: h.model.catalogRevision, result: .failure(.ioFailure(code: 5))))
        }
        #expect(h.model.profiles.isEmpty == (way == 1))
        var entries = Self.typed()
        #expect(h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: key, in: session) == nil)
        #expect(h.state(ids[0])?.promptedSlots == Self.slots)
        h.model.followPopoverPrompt(session)
        #expect(session.identity == nil)
        #expect(!h.model.openPopoverPrompt(ids[0], in: session))
        (h.model.storeStatus, h.model.profiles, h.model.catalogIsCurrent) = (.ready, profiles, true)
        h.model.followPopoverPrompt(session)
        #expect(session.identity == nil)
        #expect(h.model.openPopoverPrompt(ids[0], in: session))
    }

    @Test("a press that waits to be sent is withdrawn when the profiles can no longer be read")
    func unreadableBeforeSending() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let key = try #require(session.key)
        var entries = Self.typed()
        let press = h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: key, in: session)
        // The task has not begun: nothing was awaited since the press.
        h.model.catalogReadFailed()
        await (try #require(press)).value
        #expect(session.result.refusal == .signInInterrupted(partlySent: false))
        #expect(h.state(ids[0])?.promptedSlots == Self.slots)
    }

    // MARK: What a press sends

    @Test("Connect answers every field at once and leaves none filled")
    func connect() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let attempt = try #require(h.state(ids[0])?.attemptID), key = try #require(session.key)
        var entries = Self.typed()
        let task = h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: key, in: session)
        #expect(entries.values.allSatisfy(\.isEmpty) && session.key != key)
        await task?.value
        #expect(await eventually { h.engine.session(attempt)?.startedWith.isEmpty == false })
    }

    @Test("with a field missing nothing is sent and the typed ones stay")
    func partlyFilled() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        var entries = Self.typed([Self.slots[0]])
        #expect(h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: try #require(session.key), in: session) == nil)
        #expect(entries == Self.typed([Self.slots[0]]))
        #expect(h.state(ids[0])?.promptedSlots == Self.slots)
    }

    @Test("presses from before a dismissal do nothing, although the same attempt still waits", arguments: ["connect", "cancel", "back"])
    func oldPress(button: String) async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let old = try #require(session.key)
        session.clear(.dismissed)
        let now = session.key
        switch button {
        case "connect":
            var entries = Self.typed()
            #expect(h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: old, in: session) == nil)
        case "cancel": #expect(h.model.cancelTyped(from: old, in: session) == nil)
        default: h.model.leavePopoverPrompt(from: old, in: session)
        }
        #expect(session.key == now && session.identity == h.model.promptIdentity(ids[0]))
        #expect(h.state(ids[0])?.promptedSlots == Self.slots)
    }

    @Test("an old Connect sends nothing to a new attempt that asks for the same")
    func newAttempt() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let old = try #require(session.key)
        await h.model.disconnect(ids[0])
        #expect(await h.awaitState(ids[0]) { $0.attemptID == nil })
        await h.model.connect(ids[0])
        #expect(await h.awaitState(ids[0]) { $0.promptedSlots == Self.slots })
        var entries = Self.typed()
        #expect(h.model.submitPopover(&entries, for: h.model.promptedSlots(ids[0]), remember: [], from: old, in: session) == nil)
        #expect(session.notice == .promptNoLongerActive)
        h.model.followPopoverPrompt(session)
        // The list shows it, until the popover closes or a prompt opens.
        #expect(session.identity == nil && session.notice == .promptNoLongerActive)
        #expect(h.state(ids[0])?.promptedSlots == Self.slots)
        let other = Self.session()
        #expect(other.begin(old) == nil && other.notice == .promptNoLongerActive)
        other.clear(.dismissed)
        #expect(other.notice == nil)
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        #expect(session.notice == nil)
    }

    @Test("Back keeps the attempt waiting; another profile's prompt starts with new fields")
    func otherProfile() async throws {
        let (h, ids) = try await Self.harness([UIFixtures.nameA, UIFixtures.nameB])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let session = Self.session()
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let first = try #require(session.key)
        h.model.leavePopoverPrompt(from: first, in: session)
        #expect(session.identity == nil && h.state(ids[0])?.isPrompting == true)
        try #require(h.model.openPopoverPrompt(ids[1], in: session))
        #expect(session.key != nil && session.key != first)
        #expect(session.identity == h.model.promptIdentity(ids[1]))
    }

    // MARK: In a window

    @Test("the prompt replaces the list and stays, and Back brings the list again, all in the same watched window")
    func staysOpen() async throws {
        let (h, ids) = try await Self.harness()
        defer { try? FileManager.default.removeItem(at: h.base) }
        final class Seen {
            var session: PromptSession?
            var attached: [Bool] = []
            var emptied = 0
        }
        let seen = Seen(), window = Watched.window()
        defer { window.close() }
        let probe = PopoverSignInProbe(shown: { _, _ in }, emptied: { _, _, _ in seen.emptied += 1 }, attached: {
            seen.attached.append($0)
            seen.session = $1
        })
        let hosting = NSHostingView(rootView: PopoverView(model: h.model, probe: probe))
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        #expect(await eventually { seen.attached == [true] })
        let session = try #require(seen.session)
        func fields() -> Int {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting).count
        }
        #expect(fields() == 0)
        try #require(h.model.openPopoverPrompt(ids[0], in: session))
        let key = try #require(session.key)
        #expect(await eventually { fields() == Self.slots.count })
        for _ in 0..<20 { try await Task.sleep(for: .milliseconds(10)) }
        #expect(fields() == Self.slots.count && session.key == key)
        #expect(seen.attached == [true] && seen.emptied == 0)
        h.model.leavePopoverPrompt(from: key, in: session)
        #expect(await eventually { fields() == 0 })
        #expect(seen.attached == [true] && session.closingIsWatched)
    }

    @Test("after a server change the popover explains the question above the field, and Remember is not ticked")
    func changedServer() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA), login = FakeEngineAdapter.loginPassword
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        (h.model.popoverSignInIsProven, h.model.sleepIsReported) = (true, true)
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: login)
        try await h.model.profileStore.upsert(VPNProfile(
            id: a.id, displayName: a.displayName, backend: a.backend, endpoints: [VPNEndpoint(host: "vpn.example.net", port: 443)]))
        await h.model.reloadLists()
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attempt = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.model.promptExplanations(a.id, of: attempt)[login] != nil })
        let explanations = h.model.promptExplanations(a.id, of: attempt)
        #expect(explanations[login] == "The server of this VPN, or its pin, changed after this password was saved. "
            + "If you did not change it, cancel. You sign in at: vpn.example.net:443.")
        #expect(h.model.promptExplanations(a.id, of: AttemptID()).isEmpty)

        final class Seen { var session: PromptSession? }
        let seen = Seen(), window = Watched.window()
        defer { window.close() }
        let hosting = NSHostingView(rootView: PopoverView(
            model: h.model, probe: PopoverSignInProbe(shown: { _, _ in }, emptied: { _, _, _ in }, attached: { seen.session = $1 })))
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        #expect(await eventually { seen.session?.closingIsWatched == true })
        let session = try #require(seen.session), slots = h.model.promptedSlots(a.id)
        try #require(h.model.openPopoverPrompt(a.id, in: session))
        let key = try #require(session.key)
        #expect(await eventually {
            hosting.layoutSubtreeIfNeeded()
            return CredentialEntryIdentityTests.secureFields(hosting).count == slots.count
        })
        // A view without a screen has no accessibility elements, so pictures are
        // compared: with the same prompt, and with one thing changed in it.
        func prompt(_ texts: [CredentialSlotID: String], serverChanged: Bool = true, remembered: Set<CredentialSlotID> = []) throws -> Data {
            let other = Watched.window()
            defer { other.close() }
            let view = NSHostingView(rootView: PopoverPromptView(
                name: UIFixtures.nameA, slots: slots, explanations: texts, changeWarning: serverChanged ? PopoverPromptView.serverChangedText : nil, remembered: remembered, session: session,
                promptKey: key, submit: { _, _ in }, cancel: {}, back: {}
            ).frame(width: PopoverContentView.width))
            other.contentView = view
            return try Self.picture(view)
        }
        let same = try prompt(explanations)
        #expect(await eventually(timeout: .seconds(5)) { (try? Self.picture(hosting)) == same })
        #expect(try prompt(explanations) == same, "the same prompt always gives the same picture")
        #expect(try prompt([:]) != same)
        #expect(try prompt(explanations, serverChanged: false) != same)
        #expect(try prompt(explanations, remembered: [login]) != same)
    }

    /// What a view draws, at its own size.
    private static func picture(_ view: NSView) throws -> Data {
        view.window?.setContentSize(view.fittingSize)
        view.layoutSubtreeIfNeeded()
        let bitmap = try #require(view.bitmapImageRepForCachingDisplay(in: view.bounds))
        view.cacheDisplay(in: view.bounds, to: bitmap)
        return try #require(bitmap.tiffRepresentation)
    }

    @Test("with 16 long server names the text scrolls, the warning does not, and every field can be reached")
    func manyServers() throws {
        let endpoints = try (1...16).map { try VPNEndpoint(host: "gateway-\($0).a-rather-long-name-for-a-region.example.com", port: 8443) }
        let slot = try CredentialSlotDescriptor(id: Self.slots[0], kind: .password, persistencePolicy: .allowed, label: "Password")
        let text = CredentialPromptText.explanation(CredentialPromptContext(endpoints: endpoints, reasons: [slot.id: .savedForOtherServer]), slot)
        let session = PromptSession(surface: .popover) {}, window = Watched.window()
        defer { window.close() }
        session.show(.credentials(ProfileID(), AttemptID()))
        let key = try #require(session.key)
        func prompt(serverChanged: Bool) -> NSHostingView<some View> {
            NSHostingView(rootView: PopoverPromptView(
                name: "Profile A", slots: [slot], explanations: [slot.id: text], changeWarning: serverChanged ? PopoverPromptView.serverChangedText : nil, remembered: [], session: session,
                promptKey: key, submit: { _, _ in }, cancel: {}, back: {}
            ).frame(width: PopoverContentView.width))
        }
        let hosting = prompt(serverChanged: true)
        // The scrolling part is at its limit, so the warning has a place of its own.
        #expect(hosting.fittingSize.height > prompt(serverChanged: false).fittingSize.height)
        window.contentView = hosting
        window.setContentSize(hosting.fittingSize)
        hosting.layoutSubtreeIfNeeded()
        #expect(hosting.fittingSize.height < 560)
        let field = try #require(CredentialEntryIdentityTests.secureFields(hosting).first)
        let scroll = try #require(field.enclosingScrollView), content = try #require(scroll.documentView)
        #expect(content.frame.height > scroll.contentSize.height)
        field.scrollToVisible(field.bounds)
        #expect(scroll.documentVisibleRect.intersects(field.convert(field.bounds, to: content)))
    }

    // MARK: The window's signals

    @MainActor
    private final class Watched {
        let center = NotificationCenter()
        let reader = NSObject()
        var isVisible = true
        var told: [PromptSession.Trigger] = []
        var attached: [Bool] = []
        lazy var watcher: PopoverWindowWatcher = {
            let watcher = PopoverWindowWatcher(center: center) { [unowned self] _ in self.isVisible }
            watcher.dismissed = { [unowned self] in self.told.append($0) }
            watcher.attached = { [unowned self] in self.attached.append($0) }
            return watcher
        }()

        static func window() -> NSWindow {
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 320, height: 200), styleMask: [.titled], backing: .buffered, defer: true)
            window.isReleasedWhenClosed = false
            return window
        }
    }

    @Test("a lost keyboard, a closing window and an inactive app are told before the poster goes on",
          arguments: [(NSWindow.didResignKeyNotification, PromptSession.Trigger.dismissed), (NSWindow.willCloseNotification, .dismissed),
                      (NSApplication.didResignActiveNotification, .appInactive)])
    func signals(name: Notification.Name, trigger: PromptSession.Trigger) {
        let w = Watched(), window = Watched.window()
        w.watcher.attach(window, by: w.reader)
        w.center.post(name: name, object: trigger == .appInactive ? NSApplication.shared : window)
        #expect(w.told == [trigger])
    }

    @Test("a change of occlusion counts only when the window is no longer visible")
    func occlusion() {
        let w = Watched(), window = Watched.window()
        w.watcher.attach(window, by: w.reader)
        w.center.post(name: NSWindow.didChangeOcclusionStateNotification, object: window)
        #expect(w.told.isEmpty)
        w.isVisible = false
        w.center.post(name: NSWindow.didChangeOcclusionStateNotification, object: window)
        #expect(w.told == [.dismissed])
    }

    @Test("losing or changing the window counts as closing it, and the old window is not heard any more")
    func lifecycle() {
        let w = Watched(), first = Watched.window(), second = Watched.window()
        w.watcher.attach(first, by: w.reader)
        w.watcher.attach(first, by: w.reader)
        #expect(w.told.isEmpty && w.attached == [true])
        w.watcher.attach(second, by: w.reader)
        #expect(w.told == [.dismissed] && w.attached == [true, true])
        w.center.post(name: NSWindow.didResignKeyNotification, object: first)
        #expect(w.told == [.dismissed])
        w.watcher.attach(nil, by: w.reader)
        #expect(w.told == [.dismissed, .dismissed] && w.attached == [true, true, false])
        w.center.post(name: NSWindow.didResignKeyNotification, object: second)
        #expect(w.told.count == 2)
    }

    @Test("a view that is taken down late does not detach the one that replaced it", arguments: [true, false])
    func lateDismantling(sameWindow: Bool) {
        let w = Watched(), window = Watched.window(), next = sameWindow ? window : Watched.window(), replacement = NSObject()
        w.watcher.attach(window, by: w.reader)
        w.watcher.attach(next, by: replacement)
        let told = w.told.count
        w.watcher.attach(nil, by: w.reader)
        #expect(w.told.count == told && w.attached.last == true)
        w.center.post(name: NSWindow.didResignKeyNotification, object: next)
        #expect(w.told.count == told + 1)
        w.watcher.attach(nil, by: replacement)
        #expect(w.attached.last == false)
    }

    @Test("emptying ends the editing and empties the old field at once, before anything is drawn again")
    func emptiesTheOldField() throws {
        let w = Watched(), window = Watched.window()
        defer { window.close() }
        let session = PromptSession(surface: .popover) { w.watcher.emptyFields() }
        session.show(.credentials(ProfileID(), AttemptID()))
        let slot = try CredentialSlotDescriptor(id: Self.slots[0], kind: .password, persistencePolicy: .allowed, label: "Password")
        let hosting = NSHostingView(rootView: PopoverPromptView(
            name: "Profile A", slots: [slot], explanations: [:], changeWarning: nil, remembered: [], session: session, promptKey: try #require(session.key),
            submit: { _, _ in }, cancel: {}, back: {}
        ))
        window.contentView = hosting
        hosting.layoutSubtreeIfNeeded()
        w.watcher.attach(window, by: w.reader)
        w.watcher.dismissed = { session.clear($0) }
        let field = try #require(CredentialEntryIdentityTests.secureFields(hosting).first)
        #expect(window.makeFirstResponder(field))
        let editor = try #require(field.currentEditor() as? NSTextView)
        editor.insertText("half-typed", replacementRange: NSRange(location: 0, length: 0))
        #expect(field.stringValue == "half-typed")

        w.center.post(name: NSWindow.didResignKeyNotification, object: window)
        // Nothing is awaited here: this is the moment of closing.
        #expect(field.stringValue.isEmpty)
        #expect(field.currentEditor() == nil)
        #expect(editor.string.isEmpty)
    }
}

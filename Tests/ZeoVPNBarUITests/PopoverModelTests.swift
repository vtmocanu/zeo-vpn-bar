import CredentialStore
import AppKit
import Foundation
@testable import LocalChecks
import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #41: the popover over a real model: rows, window requests, actions.
@Suite("Popover model", .timeLimit(.minutes(1)))
@MainActor
struct PopoverModelTests {
    private static func rows(_ model: AppModel) -> [PopoverRowDisplay] {
        if case .rows(let rows) = model.popoverDisplay.content { return rows }
        return []
    }

    @Test("rows follow the model from disconnected to waiting, and the icon clears when the prompt ends")
    func rowsFollowTheModel() async throws {
        let profiles = try [UIFixtures.profile(UIFixtures.nameA), UIFixtures.profile(UIFixtures.nameB)]
        let h = try await UIHarness.make(profiles: profiles)
        #expect(Self.rows(h.model).map(\.name) == [UIFixtures.nameA, UIFixtures.nameB])
        #expect(h.model.popoverDisplay.header == "0 of 2 connected")
        #expect(h.model.menuBarIcon.kind == .idle)

        let actions = PopoverActions(model: h.model)
        await actions.perform(.connect, on: profiles[0].id)
        #expect(await h.awaitState(profiles[0].id) { $0.isPrompting })
        #expect(Self.rows(h.model)[0].secondary == .enter)
        #expect(Self.rows(h.model)[0].primary == .cancel)
        #expect(h.model.popoverDisplay.header == "0 of 2 connected · 1 needs you")
        #expect(h.model.menuBarIcon.kind == .needsAttention)

        await actions.perform(.disconnect, on: profiles[0].id)
        #expect(await h.awaitState(profiles[0].id) { $0 == .failed(.userCancelled) })
        #expect(Self.rows(h.model)[0].line == "Cancelled")
        #expect(Self.rows(h.model)[0].primary == .connect)
        #expect(h.model.menuBarIcon.kind == .idle)
    }

    @Test("no profiles, and a store in recovery, show no rows")
    func contentWithoutRows() async throws {
        let empty = try await UIHarness.make()
        #expect(empty.model.popoverDisplay.content == .empty)
        #expect(empty.model.popoverDisplay.canAddProfile)
        #expect(empty.model.popoverDisplay.helper == empty.model.helperStatus.title)
        let notStarted = try await UIHarness.make(start: false)
        #expect(notStarted.model.popoverDisplay.content == .loading)
        let damaged = try await UIHarness.make(profiles: [UIFixtures.profile(UIFixtures.nameA)], beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        #expect(damaged.model.popoverDisplay.content == .storageNeedsAttention)
        #expect(!damaged.model.popoverDisplay.canAddProfile)
        #expect(damaged.model.menuBarIcon.kind == .needsAttention)
    }

    /// PRD #92.
    @Test("a hidden profile is left out only while it is idle, and the counts are about the rows that show")
    func hiddenProfiles() async throws {
        let profiles = try ["Work VPN", "Web", "Lab"].map { try UIFixtures.profile($0) }
        let h = try await UIHarness.make(profiles: profiles)
        defer { try? FileManager.default.removeItem(at: h.base) }
        let (web, lab) = (profiles[1].id, profiles[2].id)
        #expect(h.model.popoverDisplay.hidden == nil)
        for id in [web, lab] { #expect(await h.model.setHiddenInPopup(true, for: id) == nil) }
        #expect(Self.rows(h.model).map(\.name) == ["Work VPN"])
        #expect(h.model.popoverDisplay.hidden == "2 hidden")
        #expect(h.model.popoverDisplay.header == "0 of 1 connected")
        #expect(h.model.menuBarIcon.summary == "Zeo VPN Bar: 0 of 1 connected")

        let attempt = AttemptID()
        let shown: [ProfileRuntimeState] = [
            .connecting(attempt), .connected(attempt), .connectedWithPersistenceWarning(attempt, slots: [:]), .disconnecting(attempt),
            .waitingForCredentialAccess(attempt), .finalizingCredentials(attempt), .failed(.pinMismatch), .cleanupPending(PopoverDisplayTests.lease),
        ]
        for state in shown {
            h.model.runtimeStates[web] = state
            #expect(Self.rows(h.model).map(\.name) == ["Work VPN", "Web"], "\(state)")
            #expect(h.model.popoverDisplay.hidden == "1 hidden")
        }
        for state in [ProfileRuntimeState.disconnected, .failed(.userCancelled)] {
            h.model.runtimeStates[web] = state
            #expect(Self.rows(h.model).map(\.name) == ["Work VPN"], "\(state)")
        }

        // The hidden "Work VPN" keeps the letter W.
        h.model.runtimeStates[web] = .connected(attempt)
        #expect(await h.model.setHiddenInPopup(true, for: profiles[0].id) == nil)
        #expect(h.model.popoverDisplay.header == "1 of 1 connected")
        #expect(h.model.menuBarIcon.summary == "Zeo VPN Bar, 1 connected: Web")
        #expect(h.model.menuBarIcon.labels.labels.map(\.text) == ["WE"])

        h.model.runtimeStates[web] = .disconnected
        #expect(h.model.popoverDisplay.content == .allHidden)
        #expect(h.model.popoverDisplay.header == nil && h.model.popoverDisplay.hidden == nil)
        #expect(h.model.menuBarIcon.kind == .idle && h.model.menuBarIcon.summary == "Zeo VPN Bar: nothing connected")
        #expect(await h.model.setHiddenInPopup(false, for: lab) == nil)
        #expect(Self.rows(h.model).map(\.name) == ["Lab"])
    }

    @Test("a hidden switch that cannot be saved says why, and every profile shows")
    func hiddenRefused() async throws {
        let profile = try UIFixtures.profile("Work VPN")
        let h = try await UIHarness.make(profiles: [profile], beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(await h.model.setHiddenInPopup(true, for: profile.id) == .localPreferences(.newerVersion))
        #expect(Self.rows(h.model).count == 1)
    }

    /// PRD #94.
    @Test("failed checks show in the popover and the icon in every state of the profiles, until they pass or go")
    func failedChecks() async throws {
        let h = try await UIHarness.make()
        defer { try? FileManager.default.removeItem(at: h.base) }
        let checks = try #require(h.model.checks)
        #expect(h.model.popoverDisplay.failedChecks == nil && h.model.menuBarIcon.failedChecks == 0)
        let saved = try [1, 2].map { try ChecksModelTests.check($0) }
        for check in saved { await checks.save(check) }
        func show(_ verdict: CheckVerdict, _ number: UInt64, of check: CheckDefinition) {
            var result = CheckResult(id: check.id, revision: check.revision, observation: .noAddress, verdict: verdict, elapsed: .zero)
            result.number = number
            checks.show(result, of: check)
        }
        show(.failed, 1, of: saved[0])
        #expect(h.model.popoverDisplay.failedChecks == "1 check failed")
        show(.failed, 2, of: saved[1])
        #expect(h.model.popoverDisplay.failedChecks == "2 checks failed")
        #expect(h.model.menuBarIcon.failedChecks == 2 && h.model.menuBarIcon.kind == .idle)
        #expect(h.model.menuBarIcon.summary == "Zeo VPN Bar: no profiles; 2 checks failed")
        #expect(ChecksSidebarDisplay(checks).text == "2 failed")
        show(.pass, 3, of: saved[0])
        await checks.delete(saved[1])
        #expect(h.model.popoverDisplay.failedChecks == nil && h.model.menuBarIcon.failedChecks == 0)
    }

    @Test("pending deletions are counted")
    func pendingDeletions() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        #expect(h.model.popoverDisplay.pendingDeletions == nil)
        h.backend.setDeleteFailure(-25244)
        await h.model.deleteProfile(a.id)
        #expect(h.model.popoverDisplay.pendingDeletions == "1 deletion pending")
    }

    @Test("a profile request is taken once, waits for an open editor, and is dropped when the profile is gone")
    func profileRequest() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == nil)
        h.model.windowRequest = .profile(a.id)
        #expect(h.model.takeWindowRequest(editorIsOpen: true) == nil)
        #expect(h.model.windowRequest == .profile(a.id))
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == .profile(a.id))
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == nil)
        h.model.windowRequest = .profile(ProfileID())
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == nil)
        #expect(h.model.windowRequest == nil)
    }

    @Test("a new-profile request opens once, never replaces an open draft, and is refused while editing is blocked")
    func newProfileRequest() async throws {
        let h = try await UIHarness.make()
        h.model.windowRequest = .newProfile
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == .newProfile)
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == nil)
        h.model.windowRequest = .newProfile
        #expect(h.model.takeWindowRequest(editorIsOpen: true) == nil)
        #expect(h.model.windowRequest == nil)
        h.model.manifestInRecovery = true
        h.model.windowRequest = .newProfile
        #expect(h.model.takeWindowRequest(editorIsOpen: false) == nil)
        #expect(h.model.windowRequest == nil)
    }

    @Test("a refused action says why on its own row until the state moves on; the window's messages are not mirrored")
    func refusals() async throws {
        let profiles = try [UIFixtures.profile(UIFixtures.nameA), UIFixtures.profile(UIFixtures.nameB)]
        let h = try await UIHarness.make(profiles: profiles)
        let id = profiles[0].id
        let actions = PopoverActions(model: h.model)
        h.model.profileMessages[id] = .unexpected
        #expect(actions.refusal(for: id) == nil)

        h.model.manifestInRecovery = true
        await actions.perform(.retryCleanup, on: id)
        #expect(actions.refusal(for: id) == ProfileEditingBlock.cleanupRecordsNeedRecovery.text)
        #expect(actions.refusal(for: profiles[1].id) == nil)
        h.model.manifestInRecovery = false

        h.model.coordinator.markQuitting()
        await actions.perform(.connect, on: id)
        #expect(actions.refusal(for: id) == UIText.runtime(.appQuitting))
    }

    /// Holds an action until the test lets it finish.
    @MainActor final class Hold {
        private var continuation: CheckedContinuation<Void, Never>?
        var arrived: Bool { continuation != nil }
        func wait() async { await withCheckedContinuation { continuation = $0 } }
        func open() { continuation?.resume(); continuation = nil }
    }

    @Test("a refusal that arrives after the state moved on is never shown, even once an equal state returns")
    func lateRefusal() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let actions = PopoverActions(model: h.model)
        // The first cancel leaves the state this action starts in.
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .failed(.userCancelled) })

        let hold = Hold()
        let held = Task { await actions.track(a.id) { await hold.wait(); return .unexpected } }
        #expect(await eventually { hold.arrived })
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        hold.open()
        await held.value
        #expect(actions.refusal(for: a.id) == nil)
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .failed(.userCancelled) })
        #expect(actions.refusal(for: a.id) == nil)
        // Control: the same refusal shows when the state did not move.
        await actions.track(a.id) { .unexpected }
        #expect(actions.refusal(for: a.id) == UIMessage.unexpected.text)
    }

    @Test("an older action that finishes last does not replace the newer action's refusal")
    func overlappingActions() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let actions = PopoverActions(model: h.model)
        let hold = Hold()
        let older = Task { await actions.track(a.id) { await hold.wait(); return .unexpected } }
        #expect(await eventually { hold.arrived })
        await actions.track(a.id) { .promptNoLongerActive }
        hold.open()
        await older.value
        #expect(actions.refusal(for: a.id) == UIMessage.promptNoLongerActive.text)
    }

    @Test("each state change advances the revision")
    func revisions() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let before = h.model.runtimeStateRevisions[a.id, default: 0]
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let prompting = h.model.runtimeStateRevisions[a.id, default: 0]
        #expect(prompting > before)
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .failed(.userCancelled) })
        #expect(h.model.runtimeStateRevisions[a.id, default: 0] > prompting)
    }

    @Test("a cleanup retry that ends in the same state does not advance the revision")
    func repeatedState() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: slot)
        }
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { if case .connecting = $0 { return true } else { return false } })
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0.isConnected })
        h.helper.replyToRemove(.failed(.unavailable))
        h.helper.replyToRecover(.failed(.unavailable))
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { if case .cleanupPending = $0 { return true } else { return false } })
        let owed = h.model.runtimeStateRevisions[a.id, default: 0]
        await h.model.retryCleanup(a.id)
        h.helper.replyToRecover(.alreadyAbsent)
        await h.model.retryCleanup(a.id)
        #expect(await h.awaitState(a.id) { $0 == .disconnected })
        // Events arrive in order, so the failed retry's repeat was counted, if at all, before this.
        #expect(h.model.runtimeStateRevisions[a.id, default: 0] == owed + 1)
    }

    // MARK: Hand-off through the view

    @Observable final class Window {
        var editorIsOpen = false
        var shown: [WindowRequest] = []
    }

    private struct Consumer: View {
        let model: AppModel
        let window: Window
        var body: some View {
            Text("window").modifier(WindowRequestConsumer(model: model, editorIsOpen: window.editorIsOpen) { window.shown.append($0) })
        }
    }

    /// Mounts the modifier the main window uses, in a window never shown.
    private static func mount(_ model: AppModel, _ window: Window) -> NSWindow {
        let host = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100), styleMask: [.borderless], backing: .buffered, defer: false)
        host.isReleasedWhenClosed = false
        host.contentView = NSHostingView(rootView: Consumer(model: model, window: window))
        host.contentView?.layoutSubtreeIfNeeded()
        return host
    }

    private static func settle(_ host: NSWindow, _ condition: () -> Bool) async -> Bool {
        await eventually {
            host.contentView?.layoutSubtreeIfNeeded()
            return condition()
        }
    }

    @Test("Enter, Answer and Details open the profile; Try again and Retry run their own action")
    func secondaryRouting() {
        for kind in [PopoverRowDisplay.Secondary.enter, .answer, .details] { #expect(kind.action == nil) }
        #expect(PopoverRowDisplay.Secondary.tryAgain.action == .tryAgain)
        #expect(PopoverRowDisplay.Secondary.retryCleanup.action == .retryCleanup)
    }

    @Test("a request made before the window appears is shown when it does, and one made later is shown once")
    func requestBeforeAndAfterMount() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let window = Window()
        h.model.requestWindow(.profile(a.id))
        let host = Self.mount(h.model, window)
        #expect(await Self.settle(host) { window.shown == [.profile(a.id)] })
        h.model.requestWindow(.newProfile)
        #expect(await Self.settle(host) { window.shown == [.profile(a.id), .newProfile] })
        #expect(h.model.windowRequest == nil)
    }

    @Test("Answer, then Add, with an editor open: the profile is shown when the editor closes")
    func answerSurvivesAdd() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let window = Window()
        window.editorIsOpen = true
        let host = Self.mount(h.model, window)
        h.model.requestWindow(.profile(a.id))
        h.model.requestWindow(.newProfile)
        host.contentView?.layoutSubtreeIfNeeded()
        #expect(window.shown == [])
        #expect(h.model.windowRequest == .profile(a.id))
        window.editorIsOpen = false
        #expect(await Self.settle(host) { window.shown == [.profile(a.id)] })
        #expect(h.model.windowRequest == nil)
    }

    @Test("a profile asked for while the editor is open wins over the one Save and connect selects")
    func requestWinsOverSaveAndConnect() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        defer { try? FileManager.default.removeItem(at: h.base) }
        let window = Window()
        window.editorIsOpen = true
        let host = Self.mount(h.model, window)
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile C", endpoints: [.init(host: "vpn.example.com", port: "443")])
        editor.draft.openConnect = OpenConnectDraft(try OpenConnectEditorTests.settings())
        h.model.requestWindow(.profile(a.id))
        // The editor's order: select the saved profile, then close.
        let saved = try #require(await editor.saveAndConnect())
        #expect(saved.profileID != a.id)
        #expect(h.model.windowRequest == .profile(a.id))
        window.shown.append(.profile(saved.profileID))
        window.editorIsOpen = false
        #expect(await Self.settle(host) { window.shown == [.profile(saved.profileID), .profile(a.id)] })
        #expect(h.model.windowRequest == nil)
        // Showing another profile does not stop the connection.
        guard case .started? = await saved.start.value else { Issue.record("no attempt was started"); return }
        await h.model.disconnect(saved.profileID)
    }
}

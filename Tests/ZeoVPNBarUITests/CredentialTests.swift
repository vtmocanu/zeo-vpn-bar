import AppKit
import CredentialStore
import Foundation
import Observation
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D10: credential prompts, Remember, Forget, locked Keychain,
/// persistence warning, and replacement.
@Suite("Credentials", .timeLimit(.minutes(1)))
@MainActor
struct CredentialTests {
    private static let login = FakeEngineAdapter.loginPassword

    private static func submit(_ h: UIHarness, _ id: ProfileID, _ slot: CredentialSlotID, _ text: String, remember: Bool) async {
        #expect(await h.awaitState(id) { $0.promptedSlots.first == slot })
        var entry = text
        guard let secret = SecretEntry.take(&entry) else {
            Issue.record("entry refused")
            return
        }
        #expect(await h.model.answer(id, slot: slot, secret: secret, remember: remember) == CredentialAnswerResult())
    }

    private static func copyCount(_ h: UIHarness) -> Int {
        h.backend.operations.filter { if case .copy = $0 { return true } else { return false } }.count
    }

    private static func connectAndAuthenticate(_ h: UIHarness, _ id: ProfileID) async throws -> AttemptID {
        let attemptID = try #require(h.state(id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID)?.startedWith.isEmpty == false })
        h.engine.send(.authenticated, to: attemptID)
        h.engine.send(.connected, to: attemptID)
        return attemptID
    }

    @Test("the prompt shows only engine-declared slots with Remember off by default")
    func promptUsesDeclaredSlotsRememberOff() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        #expect(h.model.credentialSlots[a.id]?.map(\.id) == FakeEngineAdapter.allSlots)

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let prompted = h.model.promptedSlots(a.id)
        #expect(prompted.map(\.id) == FakeEngineAdapter.allSlots)
        #expect(prompted.allSatisfy { !h.model.remembersByDefault(a.id, $0) })
    }

    @Test("a slot that may not be remembered never defaults to Remember")
    func forbiddenSlotsHideRemember() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], policy: .forbidden)
        let slots = try #require(h.model.credentialSlots[a.id])
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attempt = try #require(h.state(a.id)?.attemptID)
        h.model.rememberPresets[attempt] = Set(slots.map(\.id))
        #expect(slots.allSatisfy { $0.persistencePolicy == .forbidden && !h.model.remembersByDefault(a.id, $0) })
    }

    @Test("memory-only status is tracked per attempt and cleared when the attempt ends")
    func memoryOnlyPerAttempt() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        for slot in FakeEngineAdapter.allSlots {
            await Self.submit(h, a.id, slot, UIFixtures.loginSentinel, remember: false)
        }
        _ = try await Self.connectAndAuthenticate(h, a.id)
        #expect(await h.awaitState(a.id) { $0.isConnected })
        #expect(h.model.slotDisplay(a.id, Self.login) == .memoryOnly)
        #expect(h.backend.itemCount == 0)

        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .disconnected })
        #expect(h.model.memoryOnly.isEmpty)
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.absent))
    }

    @Test("Remember saves only after sign-in succeeds")
    func rememberSavesAfterSuccess() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        await Self.submit(h, a.id, Self.login, UIFixtures.loginSentinel, remember: true)
        #expect(h.backend.itemCount == 0)
        await Self.submit(h, a.id, FakeEngineAdapter.certificatePassphrase, UIFixtures.certificateSentinel, remember: false)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        _ = try await Self.connectAndAuthenticate(h, a.id)
        #expect(await h.awaitState(a.id) { $0.isConnected })
        #expect(await eventually { h.model.slotDisplay(a.id, Self.login) == .state(.saved) })
        #expect(h.backend.itemCount == 1)
    }

    @Test("a locked Keychain waits with no secret fields, and the unlock hint retries")
    func lockedKeychain() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: slot)
        }
        h.backend.setReadLocked(true)

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { if case .waitingForCredentialAccess = $0 { return true } else { return false } })
        #expect(h.model.promptedSlots(a.id).isEmpty)
        #expect(h.model.replaceableSlots(a.id).isEmpty)

        // Still locked: the hint retries (the Keychain is read again) and the
        // attempt waits again.
        let reads = Self.copyCount(h)
        await h.model.keychainMayHaveUnlocked()
        #expect(Self.copyCount(h) > reads)
        #expect(await h.awaitState(a.id) { if case .waitingForCredentialAccess = $0 { return true } else { return false } })

        h.backend.setReadLocked(false)
        await h.model.keychainMayHaveUnlocked()
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID)?.startedWith == Set(FakeEngineAdapter.allSlots) })
        #expect(h.backend.itemCount == 3)
    }

    @Test("a persistence warning offers Retry save, which saves once the Keychain accepts it")
    func persistenceWarning() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        h.backend.setWriteFailure(-25299)
        await h.model.connect(a.id)
        await Self.submit(h, a.id, Self.login, UIFixtures.loginSentinel, remember: true)
        await Self.submit(h, a.id, FakeEngineAdapter.certificatePassphrase, UIFixtures.certificateSentinel, remember: false)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        _ = try await Self.connectAndAuthenticate(h, a.id)
        #expect(await h.awaitState(a.id) { if case .connectedWithPersistenceWarning = $0 { return true } else { return false } })

        #expect(await eventually { h.model.slotDisplay(a.id, Self.login) == .persistenceWarning(status: -25299) })
        #expect(h.model.slotDisplay(a.id, Self.login).text == "Could not be saved. Keychain error (status -25299).")
        #expect(!h.model.slotDisplay(a.id, Self.login).text.contains(UIFixtures.loginSentinel))

        h.backend.setWriteFailure(-34018)
        await h.model.retryCredentialSave(a.id)
        #expect(await eventually { h.model.slotDisplay(a.id, Self.login) == .persistenceWarning(status: -34018) })
        #expect(h.model.slotDisplay(a.id, Self.login).text == "Could not be saved. Keychain access is not entitled in this build (status -34018).")
        #expect(!h.model.slotDisplay(a.id, Self.login).text.contains(UIFixtures.loginSentinel))
        #expect(h.model.slotDisplay(a.id, FakeEngineAdapter.certificatePassphrase) == .memoryOnly)

        h.backend.setWriteFailure(nil)
        await h.model.retryCredentialSave(a.id)
        #expect(await h.awaitState(a.id) { if case .connected = $0 { return true } else { return false } })
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.saved))
    }

    @Test("multi-slot warnings update on retry, withdraw independently, and disappear with their attempt")
    func multiSlotPersistenceWarnings() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let certificate = FakeEngineAdapter.certificatePassphrase
        await h.model.connect(a.id)
        await Self.submit(h, a.id, Self.login, UIFixtures.loginSentinel, remember: true)
        await Self.submit(h, a.id, certificate, UIFixtures.certificateSentinel, remember: true)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        h.backend.setWriteFailure(-25308)
        let attempt = try await Self.connectAndAuthenticate(h, a.id)
        #expect(await h.awaitState(a.id) {
            $0 == .connectedWithPersistenceWarning(attempt, slots: [Self.login: -25308, certificate: -25308])
        })
        #expect(await eventually { h.model.slotDisplay(a.id, certificate) == .persistenceWarning(status: -25308) })

        await h.model.forget(a.id, Self.login)
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.absent))
        h.backend.setWriteFailure(-12345)
        await h.model.retryCredentialSave(a.id)
        #expect(await h.awaitState(a.id) {
            $0 == .connectedWithPersistenceWarning(attempt, slots: [certificate: -12345])
        })
        #expect(await eventually { h.model.slotDisplay(a.id, certificate) == .persistenceWarning(status: -12345) })
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.absent))
        #expect(h.model.slotDisplay(a.id, certificate).text == "Could not be saved. Keychain error (status -12345).")
        for slot in FakeEngineAdapter.allSlots {
            let text = h.model.slotDisplay(a.id, slot).text
            for sentinel in [UIFixtures.loginSentinel, UIFixtures.certificateSentinel, UIFixtures.passphraseSentinel] {
                #expect(!text.contains(sentinel))
            }
        }

        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .disconnected })
        #expect(await eventually { h.model.slotDisplay(a.id, certificate) == .state(.absent) })
        #expect(await h.credentialStore.retryPersistence(profileID: a.id, slotID: certificate, attemptID: attempt) == .noCandidate)
        #expect(h.backend.itemCount == 0)
    }

    @Test("after a rejection, Replace prompts for the saved slots with Remember checked")
    func replaceSavedCredential() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        await h.model.connect(a.id)
        await Self.submit(h, a.id, FakeEngineAdapter.certificatePassphrase, UIFixtures.certificateSentinel, remember: false)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.authenticationRejected, to: attemptID)
        #expect(await h.awaitState(a.id) { $0 == .failed(.authenticationRejected) })
        #expect(await eventually { h.model.replaceableSlots(a.id) == [Self.login] })

        await h.model.replaceSavedCredential(a.id)

        #expect(await h.awaitState(a.id) { $0.promptedSlots.contains(Self.login) })
        let slot = try #require(h.model.promptedSlots(a.id).first { $0.id == Self.login })
        #expect(h.model.remembersByDefault(a.id, slot))
        let certificate = try #require(h.model.credentialSlots[a.id]?.first { $0.id == FakeEngineAdapter.certificatePassphrase })
        #expect(!h.model.remembersByDefault(a.id, certificate))
    }

    @Test("a certificate that did not open keeps every saved credential and offers to replace only its passphrase")
    func replaceOnlyThePassphrase() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        try await h.saveCredential(UIFixtures.certificateSentinel, profileID: a.id, slot: FakeEngineAdapter.certificatePassphrase)
        await h.model.connect(a.id)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        let attemptID = try #require(h.state(a.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID) != nil })
        h.engine.send(.failed(.certificatePassphrase), to: attemptID)
        #expect(await h.awaitState(a.id) { $0 == .failed(.certificatePassphrase) })
        #expect(await eventually { h.model.replaceableSlots(a.id) == [FakeEngineAdapter.certificatePassphrase] })
        #expect(h.backend.itemCount == 2)

        await h.model.replaceSavedCredential(a.id)

        #expect(await h.awaitState(a.id) { $0.promptedSlots.contains(FakeEngineAdapter.certificatePassphrase) })
        #expect(!h.model.promptedSlots(a.id).contains { $0.id == Self.login })
        #expect(h.backend.itemCount == 2)

        // OpenVPN's cause for its own key does the same.
        h.model.runtimeStates[a.id] = .failed(.keyPassphrase)
        #expect(h.model.replaceableSlots(a.id) == [FakeEngineAdapter.certificatePassphrase])
    }

    @Test("a withdrawn Connect does not change the Remember selection of a newer replacement")
    func withdrawnConnectKeepsTheNewerPreset() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        await h.model.refreshCredentialStates(a.id)
        let old = AttemptID()
        let withdrawn = h.model.beginManualConnect(a.id, old)
        await h.model.disconnect(a.id)

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let newer = try #require(h.state(a.id)?.attemptID)
        h.model.rememberPresets[newer] = [Self.login]
        h.model.rememberPresets[old] = []
        #expect(await h.model.startAttempt(
            a.id, promptingFor: [Self.login], attemptID: old, permit: withdrawn.permit
        ) == .withdrawn)
        #expect(h.model.rememberPresets == [newer: [Self.login]])

        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0.attemptID == nil })
        #expect(h.model.rememberPresets.isEmpty)
    }

    @Test("Forget during an attempt withdraws a staged Remember: sign-in then saves nothing")
    func forgetWithdrawsStagedCandidate() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        await h.model.connect(a.id)
        await Self.submit(h, a.id, Self.login, UIFixtures.loginSentinel, remember: true)
        await h.model.refreshCredentialStates(a.id)
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.pendingReplacement))

        await h.model.forget(a.id, Self.login)
        await Self.submit(h, a.id, FakeEngineAdapter.certificatePassphrase, UIFixtures.certificateSentinel, remember: false)
        await Self.submit(h, a.id, FakeEngineAdapter.privateKeyPassphrase, UIFixtures.passphraseSentinel, remember: false)
        _ = try await Self.connectAndAuthenticate(h, a.id)
        #expect(await h.awaitState(a.id) { $0.isConnected })

        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.absent))
        #expect(h.backend.itemCount == 0)
    }

    @Test("Forget shows gone only when confirmed; a failure stays visible with its status and can be retried")
    func forget() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: Self.login)
        await h.model.refreshCredentialStates(a.id)
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.saved))

        h.backend.setDeleteFailure(-34018)
        await h.model.forget(a.id, Self.login)
        let failed = h.model.slotDisplay(a.id, Self.login)
        #expect(failed == .forgetFailed(status: -34018))
        #expect(failed.text.contains("not entitled in this build"))
        #expect(failed.offersForget)
        #expect(h.backend.itemCount == 1)

        h.backend.setDeleteFailure(nil)
        await h.model.forget(a.id, Self.login)
        #expect(h.model.slotDisplay(a.id, Self.login) == .state(.absent))
        #expect(h.backend.itemCount == 0)
    }
}

/// Text typed for one profile's prompt must never be on offer for another's.
@Suite("Credential entry identity", .timeLimit(.minutes(1)))
@MainActor
struct CredentialEntryIdentityTests {
    @Observable
    final class Shown {
        var profile: VPNProfile
        /// The profile the detail view was last built for.
        @ObservationIgnored var built: ProfileID?
        init(_ profile: VPNProfile) { self.profile = profile }
    }

    struct Detail: View {
        let model: AppModel
        let shown: Shown
        var body: some View {
            shown.built = shown.profile.id
            return ProfileDetailView(model: model, profile: shown.profile) {}
        }
    }

    static func secureFields(_ view: NSView) -> [NSSecureTextField] {
        (view as? NSSecureTextField).map { [$0] } ?? view.subviews.flatMap(secureFields)
    }

    @Test("selecting another profile that waits on the same slot shows an empty field")
    func typedTextStaysWithItsProfile() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        for profile in [a, b] {
            await h.model.connect(profile.id)
            #expect(await h.awaitState(profile.id) { $0.isPrompting })
        }
        let shown = Shown(a)
        let hosting = NSHostingView(rootView: Detail(model: h.model, shown: shown))
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 800, height: 600), styleMask: [.titled],
                              backing: .buffered, defer: true)
        window.isReleasedWhenClosed = false
        window.contentView = hosting
        defer { window.close() }
        hosting.layoutSubtreeIfNeeded()
        let field = try #require(Self.secureFields(hosting).first)
        #expect(window.makeFirstResponder(field))
        let editor = try #require(field.currentEditor() as? NSTextView)
        editor.insertText("typed-for-a", replacementRange: NSRange(location: 0, length: 0))
        #expect(await eventually { Self.secureFields(hosting).first?.stringValue == "typed-for-a" })

        shown.profile = b
        #expect(await eventually {
            hosting.layoutSubtreeIfNeeded()
            return shown.built == b.id
        })
        // Lets the text control take over the new view's (empty) text.
        try await Task.sleep(for: .milliseconds(300))
        hosting.layoutSubtreeIfNeeded()
        let after = Self.secureFields(hosting)
        #expect(after.count == FakeEngineAdapter.allSlots.count)
        #expect(after.allSatisfy { $0.stringValue.isEmpty })
    }
    @Test("a submit from an earlier attempt's prompt is refused while a new attempt waits on the same slot")
    func staleAttemptIsRefused() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        let slot = FakeEngineAdapter.loginPassword
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots.contains(slot) })
        let first = try #require(h.state(a.id)?.attemptID)
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0.attemptID == nil })
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots.contains(slot) })
        let second = try #require(h.state(a.id)?.attemptID)
        #expect(second != first)

        var entry = UIFixtures.loginSentinel
        guard let secret = SecretEntry.take(&entry) else { Issue.record("entry refused"); return }
        #expect(await h.model.answer(a.id, attempt: first, slot: slot, secret: secret, remember: false).refusal == .promptNoLongerActive)
        #expect(h.state(a.id)?.attemptID == second)
        #expect(h.state(a.id)?.promptedSlots.contains(slot) == true)
    }

    @Test("the prompt's identity changes with the profile and with the attempt")
    func identity() {
        let a = ProfileID(), b = ProfileID(), first = AttemptID(), second = AttemptID()
        #expect(Set([
            CredentialPromptIdentity(profileID: a, attemptID: first),
            CredentialPromptIdentity(profileID: b, attemptID: first),
            CredentialPromptIdentity(profileID: a, attemptID: second),
        ]).count == 3)
    }
}

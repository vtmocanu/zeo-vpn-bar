import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD journeys "Remember a credential", "Replace an expired credential",
/// "Wait for Keychain access", "Forget credentials"; PRD "Credential
/// lifecycle"; brief D10 with A2. Driven through the model's credential API
/// as the profile view calls it.
@Suite("Acceptance: credential journeys", .timeLimit(.minutes(1)))
@MainActor
struct CredentialJourneyAcceptanceTests {
    let slots = AccEngine.slots

    private func key(_ id: ProfileID, _ slot: CredentialSlotID) -> CredentialItemKey {
        CredentialItemKey(profileID: id, slotID: slot)
    }

    private func started(_ profile: VPNProfile, engine: AccEngine = AccEngine()) async throws -> AccRig {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths, engine: engine)
        await rig.model.start()
        return rig
    }

    @Test("Remember defaults off; a remembered slot is saved only after sign-in; unremembered slots are this-attempt-only and gone after disconnect")
    func rememberJourney() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        #expect(rig.model.credentialSlots[profile.id]?.map(\.id) == slots)
        for slot in slots { #expect(rig.model.slotDisplay(profile.id, slot) == .state(.absent)) }

        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == slots })
        #expect(rig.model.promptedSlots(profile.id).map(\.id) == slots)
        #expect(rig.model.promptedSlots(profile.id).allSatisfy { !rig.model.remembersByDefault(profile.id, $0) })
        #expect(rig.model.connectControl(for: profile) == .cancel)
        let attemptID = try #require(rig.state(profile.id)?.attemptID)

        await rig.type(AccFixtures.sentinels[0], into: slots[0], of: profile.id, remember: true)
        #expect(await accEventually { rig.model.promptedSlots(profile.id).map(\.id) == Array(slots.dropFirst()) })
        await rig.type(AccFixtures.sentinels[1], into: slots[1], of: profile.id, remember: false)
        #expect(await accEventually { rig.model.promptedSlots(profile.id).map(\.id) == [slots[2]] })
        await rig.type(AccFixtures.sentinels[2], into: slots[2], of: profile.id, remember: false)

        #expect(rig.model.slotDisplay(profile.id, slots[1]) == .memoryOnly)
        #expect(!rig.backend.contains(key(profile.id, slots[0])))
        #expect(await rig.signIn(profile.id, attemptID))
        #expect(rig.model.connectControl(for: profile) == .disconnect)
        #expect(await accEventually { rig.model.slotDisplay(profile.id, slots[0]) == .state(.saved) })
        #expect(rig.backend.storedBytes(key(profile.id, slots[0])) == Array(AccFixtures.sentinels[0].utf8))
        #expect(!rig.backend.contains(key(profile.id, slots[1])))
        #expect(rig.model.slotDisplay(profile.id, slots[1]) == .memoryOnly)
        #expect(rig.model.slotDisplay(profile.id, slots[0]).offersForget)

        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })
        #expect(rig.model.memoryOnly.isEmpty)
        #expect(await accEventually { rig.model.slotDisplay(profile.id, slots[1]) == .state(.absent) })

        // Reconnect reads the saved slot and prompts only for the others.
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == Array(slots.dropFirst()) })
    }

    @Test("a forbidden slot is never remembered: no default, no preset, and a Remember request is refused with its message")
    func forbiddenSlot() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile, engine: AccEngine(forbidden: [AccEngine.slots[1]]))
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == slots })
        let forbidden = try #require(rig.model.promptedSlots(profile.id).first { $0.id == slots[1] })
        #expect(forbidden.persistencePolicy == .forbidden)
        #expect(!rig.model.remembersByDefault(profile.id, forbidden))

        await rig.type(AccFixtures.sentinels[0], into: slots[0], of: profile.id, remember: false)
        #expect(await accEventually { rig.state(profile.id)?.accPromptSlots?.first == slots[1] })
        let refused = await rig.model.answer(profile.id, slot: slots[1], secret: accSecret(AccFixtures.sentinels[1]), remember: true)
        #expect(refused == CredentialAnswerResult(slots: [slots[1]: .runtime(.persistenceForbidden)]))
        #expect(rig.state(profile.id)?.accPromptSlots?.first == slots[1])
        #expect(rig.backend.itemCount == 0)
    }

    @Test("Forget shows gone only when confirmed; a failed Forget keeps the saved state visible with its status and a retry")
    func forgetJourney() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let attemptID = try #require(await rig.connectAnswering(profile.id, remember: Set(slots)))
        #expect(await rig.signIn(profile.id, attemptID))
        await rig.model.disconnect(profile.id)
        #expect(await accEventually { slots.allSatisfy { rig.model.slotDisplay(profile.id, $0) == .state(.saved) } })

        rig.backend.setDeleteFailure(-34_018)
        await rig.model.forget(profile.id, slots[0])
        let failed = rig.model.slotDisplay(profile.id, slots[0])
        #expect(failed == .forgetFailed(status: -34_018))
        #expect(failed.text.hasPrefix("Still saved"))
        #expect(failed.text.contains("Keychain access is not entitled in this build (status -34018)"))
        #expect(!failed.text.contains("signed"))
        #expect(failed.offersForget)
        #expect(rig.backend.contains(key(profile.id, slots[0])))

        rig.backend.setDeleteFailure(nil)
        await rig.model.forget(profile.id, slots[0])
        #expect(rig.model.slotDisplay(profile.id, slots[0]) == .state(.absent))
        #expect(!rig.model.slotDisplay(profile.id, slots[0]).offersForget)
        #expect(!rig.backend.contains(key(profile.id, slots[0])))
        // Only the forgotten slot changed.
        #expect(rig.model.slotDisplay(profile.id, slots[1]) == .state(.saved))

        // Forgetting what is already gone is a confirmed no-op.
        await rig.model.forget(profile.id, slots[0])
        #expect(rig.model.slotDisplay(profile.id, slots[0]) == .state(.absent))
    }

    @Test("a locked Keychain waits with no secret fields; the unlock hint retries, a still-locked Keychain waits again, and no saved value is replaced")
    func lockedKeychain() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let first = try #require(await rig.connectAnswering(profile.id, remember: Set(slots)))
        #expect(await rig.signIn(profile.id, first))
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })
        let savedBefore = slots.map { rig.backend.storedBytes(key(profile.id, $0)) }

        rig.backend.setReadLocked(true)
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { if case .waitingForCredentialAccess = $0 { return true } else { return false } })
        let waiting = try #require(rig.state(profile.id)?.attemptID)
        #expect(rig.model.promptedSlots(profile.id).isEmpty)
        #expect(rig.model.connectControl(for: profile) == .cancel)
        #expect(RuntimeText.state(rig.state(profile.id)!) == "Waiting for Keychain")

        // The hint arrives while still locked: it retries and waits again.
        await rig.model.keychainMayHaveUnlocked()
        #expect(await rig.wait(profile.id) { $0 == .waitingForCredentialAccess(waiting) })
        #expect(rig.model.promptedSlots(profile.id).isEmpty)

        rig.backend.setReadLocked(false)
        await rig.model.keychainMayHaveUnlocked()
        #expect(await accEventually { rig.engine.session(waiting)?.startedSlots == Set(slots) })
        #expect(slots.map { rig.backend.storedBytes(key(profile.id, $0)) } == savedBefore)
    }

    @Test("cancelling while waiting for the Keychain is a cancellation that keeps every saved value")
    func cancelWhileLocked() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let first = try #require(await rig.connectAnswering(profile.id, remember: Set(slots)))
        #expect(await rig.signIn(profile.id, first))
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })

        rig.backend.setReadLocked(true)
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { if case .waitingForCredentialAccess = $0 { return true } else { return false } })
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .failed(.userCancelled) })
        #expect(rig.backend.itemCount == 3)
        #expect(await accEventually { slots.allSatisfy { rig.model.slotDisplay(profile.id, $0) == .state(.saved) } })
    }

    @Test("Replace after a rejection prompts the saved slots with Remember preset; a rejected replacement keeps the old values, an accepted one replaces them")
    func replaceSavedCredential() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let first = try #require(await rig.connectAnswering(profile.id, remember: Set(slots)))
        #expect(await rig.signIn(profile.id, first))
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })
        let old = slots.map { rig.backend.storedBytes(key(profile.id, $0)) }
        #expect(rig.model.replaceableSlots(profile.id).isEmpty)

        // Saved values are used without a prompt, then rejected.
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.attemptID != nil && $0.attemptID != first })
        let second = try #require(rig.state(profile.id)?.attemptID)
        #expect(await accEventually { rig.engine.session(second)?.startedSlots == Set(slots) })
        rig.engine.drive(.authenticationRejected, second)
        #expect(await rig.wait(profile.id) { $0 == .failed(.authenticationRejected) })
        #expect(await accEventually { rig.model.replaceableSlots(profile.id) == Set(slots) })

        let replacements = ["acc-replacement-a1", "acc-replacement-b2", "acc-replacement-c3"]
        for round in 0 ..< 2 {
            await rig.model.replaceSavedCredential(profile.id)
            #expect(await rig.wait(profile.id) { $0.accPromptSlots == slots })
            let attempt = try #require(rig.state(profile.id)?.attemptID)
            #expect(rig.model.promptedSlots(profile.id).allSatisfy { rig.model.remembersByDefault(profile.id, $0) })
            for (index, slot) in slots.enumerated() {
                #expect(await rig.wait(profile.id) { $0.accPromptSlots?.first == slot })
                await rig.type(replacements[index], into: slot, of: profile.id, remember: true)
            }
            #expect(await accEventually { rig.engine.session(attempt)?.startedSlots == Set(slots) })
            if round == 0 {
                rig.engine.drive(.authenticationRejected, attempt)
                #expect(await rig.wait(profile.id) { $0 == .failed(.authenticationRejected) })
                #expect(slots.map { rig.backend.storedBytes(key(profile.id, $0)) } == old)
                #expect(rig.model.rememberPresets.isEmpty)
            } else {
                #expect(await rig.signIn(profile.id, attempt))
                #expect(slots.map { rig.backend.storedBytes(key(profile.id, $0)) } == replacements.map { Array($0.utf8) })
            }
        }
    }

    @Test("a save that fails after sign-in connects with a warning, keeps the old value, and Retry save saves it")
    func persistenceWarning() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let attemptID = try #require(await rig.connectAnswering(profile.id, remember: [slots[0]]))
        rig.backend.setWriteFailure(-25_293)
        #expect(await rig.signIn(profile.id, attemptID))
        #expect(rig.state(profile.id) == .connectedWithPersistenceWarning(attemptID, slots: [slots[0]: -25_293]))
        #expect(RuntimeText.state(rig.state(profile.id)!) == "Connected, credential not saved")
        #expect(await accEventually { rig.model.slotDisplay(profile.id, slots[0]) == .persistenceWarning(status: -25_293) })
        #expect(rig.model.connectControl(for: profile) == .disconnect)

        // A retry that fails again keeps the warning.
        await rig.model.retryCredentialSave(profile.id)
        #expect(rig.state(profile.id) == .connectedWithPersistenceWarning(attemptID, slots: [slots[0]: -25_293]))

        rig.backend.setWriteFailure(nil)
        await rig.model.retryCredentialSave(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .connected(attemptID) })
        #expect(rig.model.slotDisplay(profile.id, slots[0]) == .state(.saved))
        #expect(rig.backend.storedBytes(key(profile.id, slots[0])) == Array(AccFixtures.sentinels[0].utf8))
    }

    @Test("memory-only marks clear when the attempt is replaced, not only when it ends")
    func memoryOnlyClearsOnReplacement() async throws {
        let profile = try AccFixtures.profile()
        let rig = try await started(profile)
        let first = try #require(await rig.connectAnswering(profile.id))
        #expect(rig.model.memoryOnly.count == 3)
        rig.engine.drive(.exited(status: 1), first)
        #expect(await rig.wait(profile.id) { $0 == .failed(.processExited(status: 1)) })
        #expect(rig.model.memoryOnly.isEmpty)

        let second = try #require(await rig.connectAnswering(profile.id))
        #expect(second != first)
        #expect(rig.model.memoryOnly.count == 3)
        #expect(rig.model.memoryOnly.allSatisfy { $0.attemptID == second })
    }
}

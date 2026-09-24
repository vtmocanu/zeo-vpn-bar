import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D1 "ONE CredentialStore instance" (auditor B1): a Forget issued by the
/// UI after a Remember was staged must win over the attempt's later commit.
@Suite("Acceptance: one credential store", .timeLimit(.minutes(1)))
@MainActor
struct SharedCredentialStoreAcceptanceTests {
    /// Connects, submits every slot (the first with Remember on), runs
    /// `forget` against `uiStore`, then authenticates and connects. Returns the
    /// forget outcome.
    private func stagedRememberThenForget(_ rig: AccRig, uiStore: CredentialStore, profile: VPNProfile) async throws -> CredentialDeletionOutcome {
        await rig.model.start()
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == AccEngine.slots })
        let attemptID = try #require(rig.state(profile.id)?.attemptID)

        for (index, slot) in AccEngine.slots.enumerated() {
            #expect(await rig.wait(profile.id) { $0.accPromptSlots?.first == slot })
            var entry = AccFixtures.sentinels[index]
            let task = rig.model.submitCredential(profileID: profile.id, slotID: slot, secret: SecretEntry.take(&entry), remember: index == 0)
            #expect(task != nil)
            await task?.value
        }
        #expect(rig.model.profileMessages[profile.id] == nil)
        #expect(try await rig.model.credentialStore.currentState(profileID: profile.id, slotID: AccEngine.slots[0]) == .pendingReplacement)
        #expect(await accEventually { rig.engine.session(attemptID)?.startedSlots == Set(AccEngine.slots) })

        let outcome = await uiStore.forget(profileID: profile.id, slotID: AccEngine.slots[0])

        rig.engine.drive(.authenticated, attemptID)
        rig.engine.drive(.connected, attemptID)
        #expect(await rig.wait(profile.id) { $0 == .connected(attemptID) })
        return outcome
    }

    @Test("Forget through the model's store after a staged Remember leaves nothing saved once the attempt authenticates")
    func forgetAfterStagedRememberWins() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        #expect(rig.model.credentialStore === rig.dependencies.credentialStore)

        let outcome = try await stagedRememberThenForget(rig, uiStore: rig.model.credentialStore, profile: profile)

        #expect(outcome.isConfirmedGone)
        #expect(!rig.backend.contains(CredentialItemKey(profileID: profile.id, slotID: AccEngine.slots[0])))
        #expect(rig.backend.itemCount == 0)
        #expect(try await rig.model.credentialStore.currentState(profileID: profile.id, slotID: AccEngine.slots[0]) == .absent)
    }

    /// Positive control: the same journey with the Forget sent to a second
    /// store over the same Keychain re-saves the secret after Forget reported
    /// it gone. The instrument can see the two-instance defect.
    @Test("control: a second store instance lets the staged Remember re-save after Forget reported success")
    func controlSecondInstanceResaves() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        let other = CredentialStore(backend: rig.backend)

        let outcome = try await stagedRememberThenForget(rig, uiStore: other, profile: profile)

        #expect(outcome.isConfirmedGone)
        #expect(rig.backend.contains(CredentialItemKey(profileID: profile.id, slotID: AccEngine.slots[0])))
    }
}

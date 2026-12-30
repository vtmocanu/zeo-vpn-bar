import CredentialStore
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D1 "ONE CredentialStore instance" (auditor B1) and A2 R1-6: a Forget
/// issued by the UI after a Remember was staged must win over the attempt's
/// later commit.
@Suite("Acceptance: one credential store", .timeLimit(.minutes(1)))
@MainActor
struct SharedCredentialStoreAcceptanceTests {
    /// Connects through the model, answers every slot (the first with Remember
    /// on), runs `forget`, then signs in.
    private func stagedRememberThenForget(_ rig: AccRig, profile: VPNProfile, forget: () async -> Void) async throws {
        await rig.model.start()
        let slot = AccEngine.slots[0]
        let attemptID = try #require(await rig.connectAnswering(profile.id, remember: [slot]))
        #expect(rig.model.profileMessages[profile.id] == nil)
        #expect(try await rig.model.credentialStore.currentState(
            profileID: profile.id, slotID: slot, binding: CredentialBinding(profile: profile)) == .pendingReplacement)

        await forget()

        #expect(await rig.signIn(profile.id, attemptID))
    }

    @Test("Forget through the model after a staged Remember leaves nothing saved once the attempt signs in")
    func forgetAfterStagedRememberWins() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        let slot = AccEngine.slots[0]

        try await stagedRememberThenForget(rig, profile: profile) {
            await rig.model.forget(profile.id, slot)
            #expect(rig.model.slotDisplay(profile.id, slot) == .state(.absent))
        }

        #expect(!rig.backend.contains(CredentialItemKey(profileID: profile.id, slotID: slot)))
        #expect(rig.backend.itemCount == 0)
        await rig.model.refreshCredentialStates(profile.id)
        #expect(rig.model.slotDisplay(profile.id, slot) == .state(.absent))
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

        try await stagedRememberThenForget(rig, profile: profile) {
            #expect(await other.forget(profileID: profile.id, slotID: AccEngine.slots[0]).isConfirmedGone)
        }

        #expect(rig.backend.contains(CredentialItemKey(profileID: profile.id, slotID: AccEngine.slots[0])))
    }
}

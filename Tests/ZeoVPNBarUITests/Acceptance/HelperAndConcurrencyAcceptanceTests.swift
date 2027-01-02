import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD journeys "Approve or deny the helper" and "Run profiles concurrently";
/// brief D3 (model actions), D1 mirror ordering (A2 R1-8).
@Suite("Acceptance: helper actions and concurrency", .timeLimit(.minutes(1)))
@MainActor
struct HelperAndConcurrencyAcceptanceTests {
    @Test("each helper status offers only its action; editing never waits on the helper; Connect appears only once the helper is ready")
    func helperApprovalJourney() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let status = AccStatusSource(HelperObservation(registration: .notRegistered, probe: nil))
        let rig = AccRig.make(paths: paths, status: status)
        await rig.model.start()

        #expect(rig.model.helperStatus == .notInstalled)
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        #expect(rig.model.profileEditingBlock == nil)
        let editor = ProfileEditor(model: rig.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "Profile B", endpoints: [.init(host: "vpn.example.com", port: "443")])
        #expect(await editor.save())
        await rig.model.connect(profile.id)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.backend.secretOperations.isEmpty)

        // An action the status does not offer is ignored.
        await rig.model.performHelperAction(.openSystemSettings)
        #expect(!status.actions.contains("settings"))

        status.set(HelperObservation(registration: .requiresApproval, probe: nil))
        await rig.model.performHelperAction(.installHelper)
        #expect(status.actions.filter { $0 == "register" }.count == 1)
        #expect(rig.model.helperStatus == .approvalRequired)
        #expect(rig.model.helperMessage == nil)
        await rig.model.performHelperAction(.installHelper)
        #expect(status.actions.filter { $0 == "register" }.count == 1)
        await rig.model.performHelperAction(.openSystemSettings)
        #expect(status.actions.contains("settings"))

        // Approval happens outside the app; activation refreshes the status.
        status.set(HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted))
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .unreachableOrUntrusted)
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        status.set(HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0)))
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .paused)
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        status.set(AccStatusSource.ready)
        await rig.model.performHelperAction(.checkAgain)
        #expect(rig.model.helperStatus == .paused)
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.connectControl(for: profile) == .connect)
    }

    @Test("a connected profile keeps Disconnect when the helper stops being ready")
    func disconnectSurvivesHelperLoss() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let attemptID = try #require(await rig.connectAnswering(profile.id))
        #expect(await rig.signIn(profile.id, attemptID))

        rig.status.set(HelperObservation(registration: .requiresApproval, probe: nil))
        // A new read: one still out from the connect would answer as before.
        await rig.model.refreshHelperStatus(startingNewRead: true)
        #expect(rig.model.connectControl(for: profile) == .disconnect)
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })
        #expect(rig.model.connectControl(for: profile) == .unavailable(.helperNotReady))
    }

    @Test("two profiles run independently, and after a burst of changes each mirror equals the runtime's own state")
    func concurrentProfilesAndMirror() async throws {
        let paths = AccFixtures.temporaryPaths()
        let a = try AccFixtures.profile("Profile A")
        let b = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [a, b])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()

        let attemptA = try #require(await rig.connectAnswering(a.id))
        await rig.model.connect(b.id)
        #expect(await rig.wait(b.id) { $0.accPromptSlots == AccEngine.slots })
        #expect(await rig.signIn(a.id, attemptA))
        #expect(rig.state(b.id)?.accPromptSlots == AccEngine.slots)

        // Burst: B cancels and reconnects repeatedly while A disconnects and
        // reconnects; nothing awaits the mirror in between.
        for _ in 0 ..< 10 {
            await rig.model.coordinator.disconnect(profileID: b.id)
            _ = try? await rig.model.coordinator.connect(profileID: b.id)
        }
        await rig.model.coordinator.disconnect(profileID: a.id)
        _ = try? await rig.model.coordinator.connect(profileID: a.id)

        let finalA = await rig.model.coordinator.state(of: a.id)
        let finalB = await rig.model.coordinator.state(of: b.id)
        #expect(await accEventually { rig.state(a.id) == finalA && rig.state(b.id) == finalB })
        #expect(finalA.accPromptSlots == AccEngine.slots)
        #expect(finalB.accPromptSlots == AccEngine.slots)
        #expect(finalA.attemptID != finalB.attemptID)
    }
}

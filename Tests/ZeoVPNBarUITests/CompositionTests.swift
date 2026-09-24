import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief D1: composition, the shared credential store, and the fail-closed
/// helper stub.
@Suite("Composition", .timeLimit(.minutes(1)))
@MainActor
struct CompositionTests {
    @Test("without a helper transport every lease call fails as unavailable, never as removed or absent")
    func productionLeaseServiceFailsClosed() async throws {
        let dependencies = AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase()))
        let service = dependencies.helperLeaseService
        let profileID = ProfileID()

        let created = await service.leaseCreate(profileID: profileID, operationID: OperationID())
        guard case .failed(let createFailure) = consume created else {
            Issue.record("lease create did not fail")
            return
        }
        #expect(createFailure == .unavailable)

        let capability = try LeaseCapability(copying: [UInt8](repeating: 0x33, count: LeaseCapability.byteCount))
        let removed = await service.leaseRemove(profileID: profileID, leaseID: LeaseID(), capability: capability)
        #expect(removed == .failed(.unavailable))

        let recovered = await service.leaseRecover(profileID: profileID, operationID: OperationID())
        #expect(recovered == .failed(.unavailable))
    }

    @Test("the production graph installs no engine and reports the helper not included in this build")
    func productionGraphHasNoEngineAndNoHelper() async {
        let dependencies = AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase()))
        for backend in VPNBackend.allCases {
            #expect(dependencies.adapters.availability(for: backend) == .backendNotInstalled(backend))
        }
        let observation = await dependencies.helperStatusSource.observe()
        #expect(HelperStatus.resolve(registration: observation.registration, probe: observation.probe) == .notIncludedInThisBuild)
    }

    @Test("the model shares one credential store with the runtime: a secret saved through it is read by the attempt")
    func oneCredentialStore() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        #expect(h.model.credentialStore === h.credentialStore)
        for slot in FakeEngineAdapter.allSlots {
            try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
        }

        await h.model.connect(profile.id)

        #expect(await h.awaitState(profile.id) { if case .connecting = $0 { return true } else { return false } })
        let attemptID = try #require(h.state(profile.id)?.attemptID)
        #expect(await eventually { h.engine.session(attemptID)?.startedWith == Set(FakeEngineAdapter.allSlots) })
        #expect(!h.state(profile.id)!.isPrompting)
    }

    @Test("a typed secret moves from the main actor into the runtime and reaches the engine")
    func secretReachesTheEngine() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])

        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let attemptID = try #require(h.state(profile.id)?.attemptID)

        for slot in FakeEngineAdapter.allSlots {
            #expect(await h.awaitState(profile.id) { $0.promptedSlots.first == slot })
            var entry = UIFixtures.loginSentinel
            let secret = SecretEntry.take(&entry)
            #expect(entry.isEmpty)
            let task = h.model.submitCredential(profileID: profile.id, slotID: slot, secret: secret, remember: false)
            #expect(task != nil)
            await task?.value
        }

        #expect(await eventually { h.engine.session(attemptID)?.startedWith == Set(FakeEngineAdapter.allSlots) })
        #expect(h.model.memoryOnly.count == 3)
        #expect(h.model.profileMessages[profile.id] == nil)
    }

    @Test("a submit with no matching prompt is refused and drops the secret")
    func submitWithoutPromptIsRefused() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        var entry = UIFixtures.loginSentinel
        let secret = SecretEntry.take(&entry)

        let task = h.model.submitCredential(profileID: profile.id, slotID: FakeEngineAdapter.loginPassword, secret: secret, remember: false)
        #expect(task == nil)
    }
}

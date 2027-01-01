import CredentialStore
import Foundation
import HelperClient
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

    // The production graph uses the real Keychain: tests built on it must not
    // read credentials through it.
    @Test("the production graph installs OpenConnect, OpenVPN only with its switch, and reports the helper not included in this build")
    func productionGraphInstallsOpenConnectWithoutClaimingAHelper() async throws {
        let dependencies = AppComposition.make(profileStorePaths: ProfileStorePaths(baseDirectory: UIFixtures.makeBase()))
        #expect(dependencies.adapters.availability(for: .openConnect) == .available)
        #if ZEOVPN_OPENVPN
        #expect(dependencies.adapters.availability(for: .openVPN) == .available)
        #else
        #expect(dependencies.adapters.availability(for: .openVPN) == .backendNotInstalled(.openVPN))
        #endif
        let leaseClient = try #require(dependencies.helperLeaseService as? PrivilegedHelperClient)
        let engineClient = try #require(dependencies.engineService as? PrivilegedHelperClient)
        #expect(leaseClient === engineClient)
        let observation = await dependencies.helperStatusSource.observe()
        #expect(HelperStatus.resolve(registration: observation.registration, probe: observation.probe) == .notIncludedInThisBuild)
    }

    /// Starts no model, so no profile and no saved password is read.
    @Test("only a build with the switch offers an import")
    func importNeedsTheSwitch() {
        #if ZEOVPN_OPENVPN
        #expect(AppComposition.production().openVPN != nil)
        #else
        #expect(AppComposition.production().openVPN == nil)
        #endif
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

    @Test("a typed secret moves from the main actor into the runtime and reaches the engine byte-for-byte")
    func secretReachesTheEngine() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        let sentinels = [
            FakeEngineAdapter.loginPassword: UIFixtures.loginSentinel,
            FakeEngineAdapter.certificatePassphrase: UIFixtures.certificateSentinel,
            FakeEngineAdapter.privateKeyPassphrase: UIFixtures.passphraseSentinel,
        ]
        for (slot, text) in sentinels {
            h.engine.expect(text, profileID: profile.id, slot: slot)
        }

        await h.model.connect(profile.id)
        #expect(await h.awaitState(profile.id) { $0.promptedSlots == FakeEngineAdapter.allSlots })
        let attemptID = try #require(h.state(profile.id)?.attemptID)

        for slot in FakeEngineAdapter.allSlots {
            #expect(await h.awaitState(profile.id) { $0.promptedSlots.first == slot })
            var entry = try #require(sentinels[slot])
            guard let secret = SecretEntry.take(&entry) else {
                Issue.record("entry refused")
                return
            }
            #expect(entry.isEmpty)
            #expect(await h.model.answer(profile.id, slot: slot, secret: secret, remember: false) == CredentialAnswerResult())
        }

        #expect(await eventually { h.engine.session(attemptID)?.matches.count == 3 })
        #expect(h.engine.session(attemptID)?.matches == [
            FakeEngineAdapter.loginPassword: true,
            FakeEngineAdapter.certificatePassphrase: true,
            FakeEngineAdapter.privateKeyPassphrase: true,
        ])
        #expect(h.model.memoryOnly.count == 3)
        #expect(h.model.profileMessages[profile.id] == nil)
    }

    @Test("an entry over 4 KiB is refused and left in place; one at the limit is taken")
    func secretEntryLimit() {
        var over = String(repeating: "a", count: SecretEntry.maximumBytes + 1)
        let refused = SecretEntry.take(&over)
        let wasRefused = refused == nil
        #expect(wasRefused)
        #expect(over.count == SecretEntry.maximumBytes + 1)
        var atLimit = String(repeating: "a", count: SecretEntry.maximumBytes)
        let taken = SecretEntry.take(&atLimit)
        #expect(taken?.withUnsafeBytes(\.count) == SecretEntry.maximumBytes)
        #expect(atLimit.isEmpty)
    }

    @Test("the fallback lease service fails closed for every call")
    func fallbackLeaseServiceFailsClosed() async throws {
        let service = UnavailableHelperLeaseService()
        let profileID = ProfileID()
        let created = await service.leaseCreate(profileID: profileID, operationID: OperationID())
        guard case .failed(let failure) = consume created else {
            Issue.record("lease create did not fail")
            return
        }
        #expect(failure == .unavailable)
        let capability = try LeaseCapability(copying: [UInt8](repeating: 0x33, count: LeaseCapability.byteCount))
        #expect(await service.leaseRemove(profileID: profileID, leaseID: LeaseID(), capability: capability) == .failed(.unavailable))
        #expect(await service.leaseRecover(profileID: profileID, operationID: OperationID()) == .failed(.unavailable))
    }

    @Test("a burst of state changes for two interleaved profiles ends with the mirror equal to the runtime")
    func mirrorFollowsRuntimeOrder() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b])
        for profile in [a, b] {
            for slot in FakeEngineAdapter.allSlots {
                try await h.saveCredential(UIFixtures.loginSentinel, profileID: profile.id, slot: slot)
            }
        }
        for _ in 0..<3 {
            await h.model.connect(a.id)
            await h.model.connect(b.id)
            let attemptA = try #require(await h.model.coordinator.state(of: a.id).attemptID)
            let attemptB = try #require(await h.model.coordinator.state(of: b.id).attemptID)
            #expect(await eventually { h.engine.session(attemptA) != nil && h.engine.session(attemptB) != nil })
            h.engine.send(.authenticated, to: attemptA)
            h.engine.send(.authenticated, to: attemptB)
            h.engine.send(.connected, to: attemptB)
            h.engine.send(.connected, to: attemptA)
            #expect(await h.awaitState(a.id) { $0.isConnected })
            #expect(await h.awaitState(b.id) { $0.isConnected })
            await h.model.disconnect(b.id)
            await h.model.disconnect(a.id)
            #expect(await h.awaitState(a.id) { $0 == .disconnected })
            #expect(await h.awaitState(b.id) { $0 == .disconnected })
        }
        for id in [a.id, b.id] {
            let runtime = await h.model.coordinator.state(of: id)
            #expect(runtime == .disconnected)
            #expect(await eventually { h.state(id) == runtime })
        }
    }

    @Test("a submit with no matching prompt is refused and drops the secret")
    func submitWithoutPromptIsRefused() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        var entry = UIFixtures.loginSentinel
        guard let secret = SecretEntry.take(&entry) else {
            Issue.record("entry refused")
            return
        }

        let result = await h.model.answer(profile.id, slot: FakeEngineAdapter.loginPassword, secret: secret, remember: false)
        #expect(result.refusal == .promptNoLongerActive)
    }
}

import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Brief A4 R2-6 to R2-14.
@Suite("Resume gate, presets, and editing details", .timeLimit(.minutes(1)))
@MainActor
struct RoundTwoTests {
    private static func storeAt(_ directory: URL) -> ProfileStore {
        ProfileStore(paths: ProfileStorePaths(baseDirectory: directory.deletingLastPathComponent()))
    }

    // MARK: R2-6 resume gate

    @Test("cleanup does not resume while the profile store is in recovery, so a restore cannot resurrect a deleted profile")
    func noResumeDuringProfileRecovery() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            let catalog = try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
            let store = Self.storeAt(directory)
            try await store.load()
            try await store.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
            try catalog.write(to: directory.appendingPathComponent("profiles.json"))
            try catalog.write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        guard case .recovery = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }
        #expect(!h.model.manifestInRecovery)
        #expect(try await h.model.profileStore.cleanupEntries().map(\.profileID) == [a.id])

        await h.model.restoreProfilesFromBackup()

        #expect(h.model.storeStatus == .ready)
        #expect(!h.model.profiles.contains { $0.id == a.id })
        #expect(try await h.model.profileStore.profile(id: a.id) == nil)
    }

    @Test("a cleanup retry is refused while the profile store is in recovery, so a later restore cannot resurrect")
    func retryRefusedDuringProfileRecovery() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            let catalog = try Data(contentsOf: directory.appendingPathComponent("profiles.json"))
            let store = Self.storeAt(directory)
            try await store.load()
            try await store.deleteProfile(id: a.id, cleanupSteps: [.credentialSweep(slot: nil, status: .pending)])
            try catalog.write(to: directory.appendingPathComponent("profiles.backup.json"))
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        guard case .recovery = h.model.storeStatus else {
            Issue.record("not in recovery")
            return
        }

        await h.model.retryCleanup(a.id)
        await h.model.retryCleanup(a.id, includingPermanentFailures: true)

        #expect(h.model.profileMessages[a.id] == .profileEditingBlocked(.storeUnavailable))
        #expect(try await h.model.profileStore.cleanupEntries().map(\.profileID) == [a.id])
        await h.model.restoreProfilesFromBackup()
        #expect(h.model.storeStatus == .ready)
        #expect(try await h.model.profileStore.profile(id: a.id) == nil)
    }

    @Test("a model that has not started blocks editing and offers no Connect")
    func unstartedModelIsClosed() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], start: false)
        #expect(h.model.manifestInRecovery)
        #expect(h.model.profileEditingBlock != nil)
        #expect(h.model.connectControl(for: a) != .connect)
    }

    @Test("with damaged cleanup records, start does not try to resume: no refusal message and no helper call")
    func noResumeDuringManifestRecovery() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        #expect(h.model.manifestInRecovery)
        #expect(h.model.cleanupResumeMessage == nil)
        #expect(h.helper.calls.isEmpty)
    }

    // MARK: R2-7 presets

    @Test("after a cancelled replacement, the next ordinary prompt starts with Remember off")
    func presetsClearAfterCancelledReplacement() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        try await h.saveCredential(UIFixtures.loginSentinel, profileID: a.id, slot: FakeEngineAdapter.loginPassword)
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .failed(.userCancelled) })
        // Reach a rejection with the saved login in use.
        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let attempt = try #require(h.state(a.id)?.attemptID)
        for slot in [FakeEngineAdapter.certificatePassphrase, FakeEngineAdapter.privateKeyPassphrase] {
            #expect(await h.awaitState(a.id) { $0.promptedSlots.first == slot })
            var entry = UIFixtures.certificateSentinel
            guard let secret = SecretEntry.take(&entry) else { return }
            await h.model.submitCredential(profileID: a.id, slotID: slot, secret: secret, remember: false)?.value
        }
        #expect(await eventually { h.engine.session(attempt) != nil })
        h.engine.send(.authenticationRejected, to: attempt)
        #expect(await h.awaitState(a.id) { $0 == .failed(.authenticationRejected) })
        #expect(await eventually { !h.model.replaceableSlots(a.id).isEmpty })

        await h.model.replaceSavedCredential(a.id)
        #expect(await h.awaitState(a.id) { $0.promptedSlots.contains(FakeEngineAdapter.loginPassword) })
        await h.model.disconnect(a.id)
        #expect(await h.awaitState(a.id) { $0 == .failed(.userCancelled) })

        await h.model.connect(a.id)
        #expect(await h.awaitState(a.id) { $0.isPrompting })
        let slots = try #require(h.model.credentialSlots[a.id])
        #expect(slots.allSatisfy { !h.model.remembersByDefault(a.id, $0) })
    }

    // MARK: R2-8 backend

    @Test("an edit keeps the stored engine even if the draft names another")
    func editKeepsBackend() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA, backend: .openConnect)
        let h = try await UIHarness.make(profiles: [a])
        var draft = ProfileDraft(a)
        draft.backend = .openVPN
        draft.displayName = UIFixtures.nameB
        #expect(await h.model.save(draft, mode: .edit(a.id)) == .saved(a.id))
        #expect(h.model.profiles.first?.backend == .openConnect)
        #expect(h.model.profiles.first?.displayName == UIFixtures.nameB)
    }

    // MARK: R2-9 lease records

    @Test("a live profile's outstanding lease record is shown; a pending deletion's is not")
    func leaseRecordNote() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let b = try UIFixtures.profile(UIFixtures.nameB)
        let h = try await UIHarness.make(profiles: [a, b], beforeLoad: { directory in
            let store = Self.storeAt(directory)
            try await store.load()
            let opA = try #require(OperationReference(rawValue: OperationID().rawValue))
            let opB = try #require(OperationReference(rawValue: OperationID().rawValue))
            try await store.recordLeaseIntent(profileID: a.id, operation: opA)
            try await store.recordLeaseIntent(profileID: b.id, operation: opB)
            try await store.deleteProfile(id: b.id, cleanupSteps: [.helperLeaseRecover(operation: opB, status: .pending)])
        }, start: false)
        h.helper.replyToRecover(.failed(.unavailable))
        await h.model.start()

        #expect(h.model.pendingDeletions.map(\.id) == [b.id])
        #expect(h.model.profilesWithLeaseRecords == [a.id])
    }

    // MARK: R2-11 sticky message

    @Test("an earlier store message does not suppress a later deletion notice")
    func staleStoreMessageDoesNotSilenceNotice() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a])
        h.model.storeMessage = .unexpected
        await h.model.deleteProfile(a.id)
        #expect(h.model.notice == .profileDeleted(name: UIFixtures.nameA))
        #expect(h.model.storeMessage == nil)
    }

    // MARK: R2-12, R2-13 editor

    @Test("the name error mentions the byte limit")
    func nameErrorMentionsBytes() {
        #expect(ProfileFieldError.invalidDisplayName.text.contains("256 bytes"))
    }

    @Test("removing an endpoint recomputes shown errors so they stay on the right rows")
    func removeEndpointRecomputesErrors() async throws {
        let h = try await UIHarness.make()
        let editor = ProfileEditor(model: h.model, mode: .create)
        editor.draft = ProfileDraft(displayName: "A", backend: .openConnect, endpoints: [
            .init(host: "bad host", port: "443"),
            .init(host: "vpn.example.com", port: "x"),
        ])
        #expect(!(await editor.save()))
        #expect(editor.fieldErrors == [.host(0): .invalidHost, .port(1): .invalidPort])
        editor.removeEndpoint(at: 0)
        #expect(editor.fieldErrors == [.port(0): .invalidPort])
    }

    // MARK: R2-14 connect in recovery

    @Test("Connect is unavailable while profile storage is in recovery, with no cleanup text")
    func connectBlockedInStoreRecovery() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [a], beforeLoad: { directory in
            try Data("{".utf8).write(to: directory.appendingPathComponent("profiles.json"))
        })
        #expect(h.model.connectControl(for: a) == .unavailable(.storeUnavailable))
        await h.model.connect(a.id)
        #expect(h.model.profileMessages[a.id] == nil)
        #expect(h.helper.calls.isEmpty)
    }
}

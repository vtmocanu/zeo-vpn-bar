import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD journeys "Create a profile" and "Forget credentials or delete a
/// profile"; brief D5, D6 (with A3 R1b-4), driven through `ProfileEditor` and
/// `AppModel` as the views call them.
@Suite("Acceptance: profile journeys", .timeLimit(.minutes(1)))
@MainActor
struct ProfileJourneyAcceptanceTests {
    private func storedBytes(_ paths: ProfileStorePaths) throws -> Data {
        try Data(contentsOf: AccFixtures.storeDirectory(paths).appendingPathComponent("profiles.json"))
    }

    // MARK: Create and edit

    @Test("create: field errors name their field, the draft survives every failed save exactly as typed, and a fixed draft saves under a fresh identity")
    func createWithFieldErrors() async throws {
        let rig = AccRig.make()
        await rig.model.start()
        let editor = ProfileEditor(model: rig.model, mode: .create)
        #expect(editor.draft.endpoints.count == 1)

        editor.draft.displayName = "  "
        editor.draft.endpoints = [
            .init(host: "https://vpn.example.com", port: "443"),
            .init(host: "vpn.example.com", port: "443x"),
            .init(host: "VPN.Example.com.", port: "8443"),
            .init(host: "vpn.example.com", port: "8443"),
        ]
        let typed = editor.draft
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors[.displayName] == .invalidDisplayName)
        #expect(editor.fieldErrors[.host(0)] == .invalidHost)
        #expect(editor.fieldErrors[.port(1)] == .invalidPort)
        #expect(editor.fieldErrors[.host(2)] == nil)
        #expect(editor.draft == typed)
        #expect(rig.model.profiles.isEmpty)

        // Rows now valid; rows 2 and 3 normalize to the same endpoint.
        editor.draft.endpoints[0].host = "vpn.example.com"
        editor.draft.endpoints[1].port = "443"
        let second = editor.draft
        #expect(await editor.save() == false)
        #expect(editor.fieldErrors[.duplicate(1)] == .duplicateEndpoint || editor.fieldErrors[.duplicate(3)] == .duplicateEndpoint)
        #expect(editor.fieldErrors[.displayName] == .invalidDisplayName)
        #expect(editor.draft == second)

        editor.draft.displayName = "Profile A"
        editor.draft.endpoints = [.init(host: "vpn.example.com", port: "443"), .init(host: "192.0.2.10", port: "8443"), .init(host: "2001:db8::1", port: "443")]
        #expect(await editor.save())
        #expect(editor.fieldErrors.isEmpty)
        let created = try #require(rig.model.profiles.first)
        #expect(rig.model.profiles.count == 1)
        #expect(created.displayName == "Profile A")
        #expect(created.endpoints.map(\.port) == [443, 8443, 443])

        // A second create with the same values is a new profile, not an update.
        let again = ProfileEditor(model: rig.model, mode: .create)
        again.draft = ProfileDraft(created)
        #expect(await again.save())
        #expect(Set(rig.model.profiles.map(\.id)).count == 2)
    }

    @Test("edit keeps identity and engine, a rename mid-attempt is allowed and applies on the next connect, and a saved credential stays but is not used for an added server")
    func editKeepsIdentity() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let attemptID = try #require(await rig.connectAnswering(profile.id, remember: [AccEngine.slots[0]]))
        #expect(await rig.signIn(profile.id, attemptID))
        #expect(await accEventually { rig.model.slotDisplay(profile.id, AccEngine.slots[0]) == .state(.saved) })

        let editor = ProfileEditor(model: rig.model, mode: .edit(profile.id))
        #expect(editor.draft == ProfileDraft(profile))
        #expect(editor.appliesOnNextConnect)
        editor.draft.displayName = "Profile Renamed"
        editor.draft.backend = .openVPN
        editor.draft.endpoints.append(.init(host: "vpn2.example.com", port: "1194"))
        #expect(await editor.save())

        let saved = try #require(rig.model.profiles.first)
        #expect(rig.model.profiles.count == 1)
        #expect(saved.id == profile.id)
        #expect(saved.displayName == "Profile Renamed")
        #expect(saved.backend == profile.backend)
        #expect(saved.endpoints.count == 2)
        // The running attempt is untouched. The saved secret stays under the id,
        // but the next connect asks, because a server was added.
        #expect(rig.state(profile.id) == .connected(attemptID))
        #expect(rig.model.slotDisplay(profile.id, AccEngine.slots[0]) == .state(.savedForOtherServer))
    }

    @Test("editing a profile that is gone never re-adds it")
    func editOfAGoneProfileIsRefused() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let editor = ProfileEditor(model: rig.model, mode: .edit(profile.id))
        await rig.model.deleteProfile(profile.id)
        #expect(rig.model.notice == .profileDeleted(name: "Profile A"))

        editor.draft.displayName = "Profile Back"
        #expect(await editor.save() == false)
        #expect(editor.formMessage == .profileStore(.profileNotFound))
        #expect(rig.model.profiles.isEmpty)
        #expect(try await rig.model.profileStore.profile(id: profile.id) == nil)
    }

    /// D5 differential: the form accepts exactly what VPNProfile accepts. The
    /// oracle parses ports as integers and builds the profile directly.
    @Test("the editor's validity matches VPNProfile's over boundary fixtures", arguments: ProfileJourneyAcceptanceTests.differentialFixtures)
    func differential(fixture: DraftFixture) {
        let draft = ProfileDraft(displayName: fixture.name, endpoints: fixture.rows.map { .init(host: $0.0, port: $0.1) })
        let oracle: Bool = {
            var endpoints: [VPNEndpoint] = []
            for (host, port) in fixture.rows {
                guard let number = Int(port), let endpoint = try? VPNEndpoint(host: host, port: number) else { return false }
                endpoints.append(endpoint)
            }
            return (try? VPNProfile(displayName: fixture.name, backend: .openConnect, endpoints: endpoints)) != nil
        }()
        #expect(ProfileDraftValidator.validate(draft).isValid == oracle)
        #expect(oracle == fixture.expectedValid, "fixture expectation drifted from VPNProfile")
    }

    struct DraftFixture: @unchecked Sendable, CustomTestStringConvertible {
        let label: String
        let name: String
        let rows: [(String, String)]
        let expectedValid: Bool
        var testDescription: String { label }
    }

    nonisolated static let differentialFixtures: [DraftFixture] = {
        let one = [("vpn.example.com", "443")]
        func rows(_ count: Int) -> [(String, String)] { (0 ..< count).map { ("vpn\($0).example.com", "443") } }
        return [
            DraftFixture(label: "zero rows", name: "A", rows: [], expectedValid: false),
            DraftFixture(label: "one row", name: "A", rows: one, expectedValid: true),
            DraftFixture(label: "16 rows", name: "A", rows: rows(16), expectedValid: true),
            DraftFixture(label: "17 rows", name: "A", rows: rows(17), expectedValid: false),
            DraftFixture(label: "trailing-dot case duplicate", name: "A", rows: [("VPN.Example.com.", "443"), ("vpn.example.com", "443")], expectedValid: false),
            DraftFixture(label: "IPv6 spelling duplicate", name: "A", rows: [("2001:db8::1", "443"), ("2001:0db8:0:0:0:0:0:1", "443")], expectedValid: false),
            DraftFixture(label: "same host two ports", name: "A", rows: [("vpn.example.com", "443"), ("vpn.example.com", "8443")], expectedValid: true),
            DraftFixture(label: "whitespace-only name", name: " \t ", rows: one, expectedValid: false),
            DraftFixture(label: "80 graphemes", name: String(repeating: "a", count: 80), rows: one, expectedValid: true),
            DraftFixture(label: "81 graphemes", name: String(repeating: "a", count: 81), rows: one, expectedValid: false),
            DraftFixture(label: "control character", name: "A\u{7}B", rows: one, expectedValid: false),
            DraftFixture(label: "256 bytes in 64 graphemes", name: String(repeating: "\u{1F511}", count: 64), rows: one, expectedValid: true),
            DraftFixture(label: "260 bytes in 65 graphemes", name: String(repeating: "\u{1F511}", count: 65), rows: one, expectedValid: false),
            DraftFixture(label: "interior U+2028", name: "A\u{2028}B", rows: one, expectedValid: false),
            DraftFixture(label: "interior U+2029", name: "A\u{2029}B", rows: one, expectedValid: false),
            DraftFixture(label: "port 0", name: "A", rows: [("vpn.example.com", "0")], expectedValid: false),
            DraftFixture(label: "port 65535", name: "A", rows: [("vpn.example.com", "65535")], expectedValid: true),
            DraftFixture(label: "port 65536", name: "A", rows: [("vpn.example.com", "65536")], expectedValid: false),
            DraftFixture(label: "port with space", name: "A", rows: [("vpn.example.com", " 443")], expectedValid: false),
            DraftFixture(label: "host with scheme", name: "A", rows: [("https://vpn.example.com", "443")], expectedValid: false),
            DraftFixture(label: "IPv4 documentation", name: "A", rows: [("192.0.2.1", "443")], expectedValid: true),
        ]
    }()

    // MARK: Delete

    @Test("delete says deleted only once the store no longer lists the profile; a failed sweep stays a named, retryable row across a relaunch")
    func deleteConfirmation() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        let keeper = try AccFixtures.profile("Profile A")
        try await AccFixtures.seed(paths, profiles: [keeper, doomed])
        let backend = InMemoryCredentialBackend()
        let rig = AccRig.make(paths: paths, backend: backend)
        await rig.model.start()
        let attemptID = try #require(await rig.connectAnswering(doomed.id, remember: Set(AccEngine.slots)))
        #expect(await rig.signIn(doomed.id, attemptID))
        #expect(backend.itemCount == 3)

        backend.setDeleteFailure(-25_293)
        await rig.model.deleteProfile(doomed.id)

        #expect(rig.model.notice == nil)
        #expect(rig.model.profiles.map(\.id) == [keeper.id])
        let row = try #require(rig.model.pendingDeletions.first)
        #expect(rig.model.pendingDeletions.count == 1)
        #expect(row.id == doomed.id)
        #expect(row.title == "Profile B (\(row.shortID))")
        #expect(row.steps.first?.text == "Remove saved credentials: failed, Keychain error (status -25293).")
        #expect(!row.hasPermanentFailure)
        #expect(backend.itemCount == 3)

        // "Retry anyway" does nothing without a permanent failure.
        let sweepsBefore = backend.operations.count
        await rig.model.retryCleanup(doomed.id, includingPermanentFailures: true)
        #expect(backend.operations.count == sweepsBefore)

        // Relaunch: the row is still there, now without the session's name.
        let relaunched = rig.relaunched()
        await relaunched.model.start()
        let again = try #require(relaunched.model.pendingDeletions.first)
        #expect(again.id == doomed.id)
        #expect(again.name == nil)
        #expect(again.title == "Profile \(again.shortID)")
        #expect(relaunched.model.notice == nil)

        backend.setDeleteFailure(nil)
        await relaunched.model.retryCleanup(doomed.id)
        #expect(relaunched.model.pendingDeletions.isEmpty)
        #expect(relaunched.model.notice == .cleanupCompleted(name: nil))
        #expect(backend.itemCount == 0)
        #expect(relaunched.model.profiles.map(\.id) == [keeper.id])
    }

    @Test("deleting a connected profile ends its attempt and confirms only after cleanup; the other profile is untouched")
    func deleteConnected() async throws {
        let paths = AccFixtures.temporaryPaths()
        let a = try AccFixtures.profile("Profile A")
        let b = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [a, b])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let attemptA = try #require(await rig.connectAnswering(a.id))
        #expect(await rig.signIn(a.id, attemptA))
        let attemptB = try #require(await rig.connectAnswering(b.id))
        #expect(await rig.signIn(b.id, attemptB))

        await rig.model.deleteProfile(a.id)

        #expect(rig.model.notice == .profileDeleted(name: "Profile A"))
        #expect(rig.model.profiles.map(\.id) == [b.id])
        #expect(rig.model.pendingDeletions.isEmpty)
        #expect(rig.helper.count(.remove(a.id)) == 1)
        #expect(rig.state(b.id) == .connected(attemptB))
        #expect(try await rig.model.profileStore.leaseIntents().map(\.profileID) == [b.id])
    }

    @Test("a permanently failed lease step offers Retry anyway on the pending row, and only that retry re-runs it")
    func retryAnywayOnlyForPermanentFailures() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let helper = AccHelper(releaseReply: .failed(.protocolError(.conflict)))
        let rig = AccRig.make(paths: paths, helper: helper)
        await rig.model.start()
        let startup = helper.count(.recover(doomed.id))

        await rig.model.deleteProfile(doomed.id)
        let row = try #require(rig.model.pendingDeletions.first)
        #expect(row.hasPermanentFailure)
        #expect(row.steps.last?.text == "Release helper lease: failed, conflict (needs attention) (will not be retried automatically)")
        #expect(rig.model.connectControl(for: doomed) == .unavailable(.deletionPending))
        #expect(helper.count(.recover(doomed.id)) == startup + 1)

        await rig.model.retryCleanup(doomed.id)
        #expect(helper.count(.recover(doomed.id)) == startup + 1)
        await rig.model.retryCleanup(doomed.id, includingPermanentFailures: true)
        #expect(helper.count(.recover(doomed.id)) == startup + 2)
        #expect(rig.model.notice == nil)
        #expect(rig.model.pendingDeletions.map(\.id) == [doomed.id])

        helper.setReleaseReply(.alreadyAbsent)
        await rig.model.retryCleanup(doomed.id, includingPermanentFailures: true)
        #expect(rig.model.pendingDeletions.isEmpty)
        #expect(rig.model.notice == .cleanupCompleted(name: "Profile B"))
    }

    @Test("a live profile's lease release shows Retry cleanup even when not retryable, and the plain retry clears it")
    func liveLeaseReleaseRetry() async throws {
        let paths = AccFixtures.temporaryPaths()
        let live = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [live], intents: [(live.id, AccFixtures.newOperation())])
        let helper = AccHelper(releaseReply: .failed(.protocolError(.conflict)))
        let rig = AccRig.make(paths: paths, helper: helper)
        await rig.model.start()

        #expect(await accEventually { rig.model.leaseReleaseCleanup(live.id)?.retryable == false })
        #expect(rig.model.profilesWithLeaseRecords == [live.id])
        #expect(rig.model.pendingDeletions.isEmpty)
        // An unreleased earlier lease does not block a new attempt.
        #expect(rig.model.connectControl(for: live) == .connect)

        helper.setReleaseReply(.alreadyAbsent)
        await rig.model.retryCleanup(live.id)
        #expect(await accEventually { rig.model.leaseReleaseCleanup(live.id) == nil })
        #expect(rig.model.profilesWithLeaseRecords.isEmpty)
        #expect(rig.model.notice == nil)
    }
}

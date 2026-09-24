import CredentialStore
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Tester findings at ab2f54b, one test each, recorded as known issues so the
/// gate stays green. When a fix lands, T1 and T2 report "known issue was not
/// recorded" and the wrapper must go; R2-4 is intermittent (19/20 red run
/// alone at ab2f54b), so its wrapper must be removed by hand after A4.
@Suite("Acceptance: UI defect probes", .timeLimit(.minutes(1)))
@MainActor
struct UIDefectProbeAcceptanceTests {
    static let corrupt = Data("{\"acc-sentinel\":\"corrupt-probe-6a40\",".utf8)

    /// T1: after a failed "Remove retained corrupt copy" and a successful
    /// retry, the banner still shows the failure next to the success notice.
    @Test("T1: a successful retry of a failed removal clears the failure message")
    func staleStoreMessageAfterRetry() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile()])
        let directory = AccFixtures.storeDirectory(paths)
        try Self.corrupt.write(to: directory.appendingPathComponent("profiles.json"))
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        await rig.model.restoreProfilesFromBackup()
        #expect(rig.model.retainedProfilesCopy)

        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory.path)
        await rig.model.removeRetainedProfilesCopy()
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        #expect(rig.model.storeMessage == .profileStore(.ioFailure(code: EACCES)))

        await rig.model.removeRetainedProfilesCopy()
        #expect(rig.model.notice == .retainedCopyRemoved)
        withKnownIssue("T1 at ab2f54b: removeRetained*Copy does not clear storeMessage on success") {
            #expect(rig.model.storeMessage == nil, "shown together: \(rig.model.storeMessage?.text ?? "") / \(UIText.notice(.retainedCopyRemoved))")
        }
    }

    /// T2: "Replace Saved Credential…" is shown whenever replaceable slots
    /// exist (ProfileDetailView), but the action silently does nothing when
    /// Connect is not available (helper not ready here).
    @Test("T2: Replace is either not offered or explains itself when it cannot start")
    func replaceOfferedButInert() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let first = try #require(await rig.connectAnswering(profile.id, remember: Set(AccEngine.slots)))
        #expect(await rig.signIn(profile.id, first))
        await rig.model.disconnect(profile.id)
        #expect(await rig.wait(profile.id) { $0 == .disconnected })
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.attemptID != nil && $0.attemptID != first })
        let second = try #require(rig.state(profile.id)?.attemptID)
        #expect(await accEventually { rig.engine.session(second)?.startedSlots != nil })
        rig.engine.drive(.authenticationRejected, second)
        #expect(await rig.wait(profile.id) { $0 == .failed(.authenticationRejected) })

        rig.status.set(HelperObservation(registration: .requiresApproval, probe: nil))
        await rig.model.refreshHelperStatus()
        let offered = !rig.model.replaceableSlots(profile.id).isEmpty
        await rig.model.replaceSavedCredential(profile.id)
        let explained = rig.model.profileMessages[profile.id] != nil
        #expect(rig.state(profile.id) == .failed(.authenticationRejected))
        withKnownIssue("T2 at ab2f54b: Replace is offered while Connect is unavailable and then does nothing") {
            #expect(!offered || explained, "Replace offered (\(offered)) but did nothing and said nothing")
        }
    }

    /// A4 R2-4: while the stores load, editing must never be reported as
    /// allowed before the cleanup records' state has been read.
    @Test("R2-4: during startup with damaged cleanup records, editing is never reported allowed")
    func editingGateDuringStartup() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile()])
        try Self.corrupt.write(to: AccFixtures.storeDirectory(paths).appendingPathComponent("cleanup-manifest.json"))
        let rig = AccRig.make(paths: paths)
        let model = rig.model

        var observedOpen = false
        var samples = 0
        let starting = Task { await model.start() }
        while !starting.isCancelled {
            samples += 1
            if model.storeStatus != .loading, model.profileEditingBlock == nil { observedOpen = true }
            if model.manifestInRecovery, model.storeStatus != .loading { break }
            await Task.yield()
            if samples > 100_000 { break }
        }
        await starting.value
        #expect(model.profileEditingBlock == .cleanupRecordsNeedRecovery)
        #expect(samples > 1)
        withKnownIssue("A4 R2-4 at ab2f54b: readStoreState publishes .ready before reading the manifest state", isIntermittent: true) {
            #expect(!observedOpen, "editing was reported allowed before the cleanup records were read (\(samples) samples)")
        }
    }
}

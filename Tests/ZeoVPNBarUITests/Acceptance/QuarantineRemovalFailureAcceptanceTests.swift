import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// Brief A3 R1b-1: removing a retained corrupt copy must not report success
/// when the unlink fails, and must keep the handle so the user can retry.
/// At bef3c18 both removals ignore the unlink result: these are recorded as
/// known issues. When the fix lands, `withKnownIssue` reports "known issue was
/// not recorded"; remove the wrapper then.
@Suite("Acceptance: retained-copy removal failure", .timeLimit(.minutes(1)))
@MainActor
struct QuarantineRemovalFailureAcceptanceTests {
    static let corrupt = Data("{\"acc-sentinel\":\"corrupt-copy-91fb\",".utf8)

    private func copies(_ paths: ProfileStorePaths, prefix: String) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: AccFixtures.storeDirectory(paths), includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix(prefix) && (try? Data(contentsOf: $0)) == Self.corrupt }
    }

    /// Runs `remove` with the store directory read-only, then again with it
    /// writable, and checks the first refused and the second removed the copy.
    private func removalWithUnwritableDirectory(
        _ paths: ProfileStorePaths,
        prefix: String,
        remove: () async throws -> Void
    ) async throws {
        let directory = AccFixtures.storeDirectory(paths)
        #expect(try copies(paths, prefix: prefix).count == 1)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory.path)
        var threw = false
        do { try await remove() } catch { threw = true }
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        #expect(try copies(paths, prefix: prefix).count == 1)

        withKnownIssue("A3 R1b-1: a failed unlink is reported as success and drops the handle (bef3c18)") {
            #expect(threw, "removal reported success while the copy is still on disk")
        }
        var retried = true
        do { try await remove() } catch { retried = false }
        withKnownIssue("A3 R1b-1: the dropped handle leaves no way to retry the removal (bef3c18)") {
            #expect(retried, "retry after the failure was refused")
        }
        if retried {
            #expect(try copies(paths, prefix: prefix).isEmpty)
        }
    }

    @Test("manifest copy: a removal that cannot unlink fails and stays retryable")
    func manifestCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        try await first.model.coordinator.deleteProfile(id: doomed.id)
        try Self.corrupt.write(to: AccFixtures.storeDirectory(paths).appendingPathComponent("cleanup-manifest.json"))

        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()
        let store = rig.model.profileStore
        try await store.restoreManifestFromBackup()
        try await removalWithUnwritableDirectory(paths, prefix: "cleanup-manifest.corrupt-") {
            try await store.discardRetainedCorruptManifest()
        }
    }

    @Test("profiles copy: a removal that cannot unlink fails and stays retryable")
    func profilesCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile()])
        try Self.corrupt.write(to: AccFixtures.storeDirectory(paths).appendingPathComponent("profiles.json"))

        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        let store = rig.model.profileStore
        guard case .recovery(let report) = await store.state, report.backupAvailable else {
            Issue.record("setup: expected recovery with a backup")
            return
        }
        try await store.restoreFromValidatedBackup()
        try await removalWithUnwritableDirectory(paths, prefix: "profiles.corrupt-") {
            try await store.discardCorruptOriginal()
        }
    }
}

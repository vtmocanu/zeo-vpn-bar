import Darwin
import Foundation
import ProfileStore
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// Brief A3 R1b-1: removing a retained corrupt copy must not report success
/// when the unlink fails, and must keep the handle so the user can retry.
/// Pinned as known issues at bef3c18; fixed in 7c4ce04. Driven through the
/// model's "Remove retained corrupt copy" actions.
@Suite("Acceptance: retained-copy removal failure", .timeLimit(.minutes(1)))
@MainActor
struct QuarantineRemovalFailureAcceptanceTests {
    static let corrupt = Data("{\"acc-sentinel\":\"corrupt-copy-91fb\",".utf8)

    private func copies(_ paths: ProfileStorePaths, prefix: String) throws -> [URL] {
        try FileManager.default.contentsOfDirectory(at: AccFixtures.storeDirectory(paths), includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix(prefix) && (try? Data(contentsOf: $0)) == Self.corrupt }
    }

    /// Runs `remove` with the store directory read-only, then again with it
    /// writable. The first must surface the unlink error and keep the offer;
    /// the second must remove the copy and confirm it.
    private func removalWithUnwritableDirectory(
        _ rig: AccRig,
        prefix: String,
        offered: () -> Bool,
        remove: () async -> Void
    ) async throws {
        let directory = AccFixtures.storeDirectory(rig.paths)
        #expect(try copies(rig.paths, prefix: prefix).count == 1)
        #expect(offered())
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: directory.path)
        await remove()
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)

        #expect(try copies(rig.paths, prefix: prefix).count == 1)
        #expect(rig.model.storeMessage == .profileStore(.ioFailure(code: EACCES)))
        #expect(rig.model.notice == nil)
        #expect(offered(), "the removal is no longer offered after a failed unlink")

        await remove()
        #expect(try copies(rig.paths, prefix: prefix).isEmpty)
        #expect(rig.model.notice == .retainedCopyRemoved)
        #expect(!offered())
    }

    @Test("manifest copy: a removal that cannot unlink fails visibly and stays retryable")
    func manifestCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        let doomed = try AccFixtures.profile("Profile B")
        try await AccFixtures.seed(paths, profiles: [doomed], intents: [(doomed.id, AccFixtures.newOperation())])
        let first = AccRig.make(paths: paths, helper: AccHelper())
        await first.model.start()
        await first.model.deleteProfile(doomed.id)
        #expect(first.model.pendingDeletions.map(\.id) == [doomed.id])
        try Self.corrupt.write(to: AccFixtures.storeDirectory(paths).appendingPathComponent("cleanup-manifest.json"))

        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()
        #expect(rig.model.manifestInRecovery)
        await rig.model.restoreCleanupRecords()
        #expect(!rig.model.manifestInRecovery)
        try await removalWithUnwritableDirectory(rig, prefix: "cleanup-manifest.corrupt-", offered: { rig.model.retainedManifestCopy }) {
            await rig.model.removeRetainedManifestCopy()
        }
    }

    @Test("profiles copy: a removal that cannot unlink fails visibly and stays retryable")
    func profilesCopy() async throws {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: [try AccFixtures.profile()])
        try Self.corrupt.write(to: AccFixtures.storeDirectory(paths).appendingPathComponent("profiles.json"))

        let rig = AccRig.make(paths: paths)
        await rig.model.start()
        #expect(rig.model.canRestoreProfiles)
        await rig.model.restoreProfilesFromBackup()
        #expect(rig.model.storeStatus == .ready)
        try await removalWithUnwritableDirectory(rig, prefix: "profiles.corrupt-", offered: { rig.model.retainedProfilesCopy }) {
            await rig.model.removeRetainedProfilesCopy()
        }
        // The primary file was never the target.
        #expect(rig.model.profiles.count == 1)
        let fresh = ProfileStore(paths: paths)
        try await fresh.load()
        #expect(await fresh.state == .ready)
        #expect(try await fresh.profiles().count == 1)
    }
}

import CredentialStore
import CredentialStoreTestSupport
import Darwin
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime

@Suite("Runtime: identity cleanup and ownership transfer", .timeLimit(.minutes(1)))
struct ClientIdentityCleanupTests {
    private func profile(_ id: ProfileID, identity: ClientIdentityID?) throws -> VPNProfile {
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: identity)
        return try VPNProfile(id: id, displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
    }

    @Test func deletionRecordsAndExecutesIdentityRemovalAndSweepsOrphans() async throws {
        let base = RuntimeFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let identity = ClientIdentityID()
        let orphan = ClientIdentityID()
        let keep = ClientIdentityID()
        let a = try profile(RuntimeFixtures.idA, identity: identity)
        let b = try profile(RuntimeFixtures.idB, identity: keep)
        try await store.upsert(a)
        try await store.upsert(b)
        try FileManager.default.createDirectory(at: paths.identityFile(identity).deletingLastPathComponent(), withIntermediateDirectories: true)
        for id in [identity, orphan, keep] { try Data([1, 2, 3]).write(to: paths.identityFile(id)) }
        let coordinator = RuntimeCoordinator(profileStore: store, credentialStore: CredentialStore(backend: InMemoryCredentialBackend()), helper: ScriptedHelperLeaseService())
        try await coordinator.deleteProfile(id: a.id)
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(orphan).path))
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(keep).path))
        #expect(try await store.cleanupEntries().isEmpty)
    }

    @Test func aLiveNewOwnerCompletesTheOldStepWithoutDeletingOnEveryRetry() async throws {
        let base = RuntimeFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let identity = ClientIdentityID()
        let a = try profile(RuntimeFixtures.idA, identity: identity)
        try await store.upsert(a)
        try FileManager.default.createDirectory(at: paths.identityFile(identity).deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data([1, 2, 3]).write(to: paths.identityFile(identity))
        try await store.deleteProfile(id: a.id, cleanupSteps: [.removeClientIdentity(identity: identity, status: .pending)])
        let b = try profile(RuntimeFixtures.idB, identity: identity)
        try await store.upsert(b)
        let entry = try #require(try await store.cleanupEntries().first)
        let driver = ProfileCleanupDriver(profileStore: store, credentialStore: CredentialStore(backend: InMemoryCredentialBackend()), helper: ScriptedHelperLeaseService())
        #expect(await driver.drive(entry, includingPermanentFailures: false) == nil)
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
        #expect(try await store.cleanupEntries().isEmpty)
        // Re-driving a stale snapshot remains safe and keeps the live owner's copy.
        #expect(await driver.drive(entry, includingPermanentFailures: true) != nil)
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
        #expect(try await store.removeUnreferencedClientIdentities().isEmpty)
        let coordinator = RuntimeCoordinator(profileStore: store, credentialStore: CredentialStore(backend: InMemoryCredentialBackend()), helper: ScriptedHelperLeaseService())
        try await coordinator.deleteProfile(id: b.id)
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(identity).path))
    }

    @Test func aFilesystemFailureIsDurableRetryableAndAnAbsentFileCompletes() async throws {
        let base = RuntimeFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: base) }
        let paths = ProfileStorePaths(baseDirectory: base)
        let store = ProfileStore(paths: paths)
        try await store.load()
        let identity = ClientIdentityID()
        let a = try profile(RuntimeFixtures.idA, identity: identity)
        try await store.upsert(a)
        try FileManager.default.createDirectory(at: paths.identityFile(identity), withIntermediateDirectories: true)
        try await store.deleteProfile(id: a.id, cleanupSteps: [.removeClientIdentity(identity: identity, status: .pending)])
        let driver = ProfileCleanupDriver(profileStore: store, credentialStore: CredentialStore(backend: InMemoryCredentialBackend()), helper: ScriptedHelperLeaseService())
        let entry = try #require(try await store.cleanupEntries().first)
        let failed = try #require(await driver.drive(entry, includingPermanentFailures: false))
        #expect(failed.retryable)
        #expect(failed.failures.contains { if case .clientIdentity = $0 { true } else { false } })
        let saved = try #require(try await store.cleanupEntries().first)
        if case .failed(retryable: true, _) = saved.steps[0].status {} else { Issue.record("failure not persisted") }
        try FileManager.default.removeItem(at: paths.identityFile(identity))
        #expect(await driver.drive(saved, includingPermanentFailures: false) == nil)
        #expect(try await store.cleanupEntries().isEmpty)
    }
}

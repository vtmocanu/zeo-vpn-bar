import CredentialStore
import CredentialStoreTestSupport
import Foundation
import os
@testable import ProfileStore
import Testing
import VPNCore
import VPNRuntime

@Suite("Runtime: deletion of a profile that needs a newer version", .timeLimit(.minutes(1)))
struct NewerProfileDeletionTests {
    private static func json(_ id: ProfileID, name: String, identity: ClientIdentityID) -> String {
        #"{"backend":"openConnect","backendExtension":null,"displayName":"\#(name)","#
            + #""endpoints":[{"host":"vpn.example.com","port":443}],"id":"\#(id.rawValue)","#
            + #""networkPolicyExtension":{"payload":{"later":"\#(identity.rawValue)"},"schemaVersion":99}}"#
    }

    private static func root(_ profiles: [String]) -> Data {
        Data(#"{"profiles":[\#(profiles.joined(separator: ","))],"schemaVersion":1}"#.utf8)
    }

    @Test("a file that another copy writes during the deletion stays, with the sign-in and the approval")
    func writtenDuringTheDeletion() async throws {
        let paths = ProfileStorePaths(baseDirectory: RuntimeFixtures.makeBase())
        let directory = paths.profilesFile.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let a = Self.json(RuntimeFixtures.idA, name: RuntimeFixtures.nameA, identity: ClientIdentityID())
        try Self.root([a]).write(to: paths.profilesFile)
        let theirs = Self.root([a.replacingOccurrences(of: ":99}", with: ":100}")])
        // The first write is the cleanup record, the second the profiles.
        let file = paths.profilesFile
        let writes = OSAllocatedUnfairLock(initialState: 0)
        let writer = AtomicFileWriter { phase in
            guard phase == .afterTempWrite, writes.withLock({ $0 += 1; return $0 }) == 2 else { return }
            try theirs.write(to: file)
        }
        let backend = InMemoryCredentialBackend()
        let credentials = CredentialStore(backend: backend)
        let slot = try CredentialSlotDescriptor(id: login, kind: .password, persistencePolicy: .allowed, label: "Secret")
        try await credentials.save(
            profileID: RuntimeFixtures.idA, descriptor: slot,
            binding: CredentialBinding(profile: RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)),
            secret: SecretBytes(copying: RuntimeFixtures.secretA))
        let store = ProfileStore(paths: paths, migrators: [], writer: writer)
        try await store.load()
        let takenBack = OSAllocatedUnfairLock(initialState: 0)
        let coordinator = RuntimeCoordinator(
            profileStore: store, credentialStore: credentials, helper: ScriptedHelperLeaseService(),
            takeBackApproval: { _ in
                takenBack.withLock { $0 += 1 }
                return true
            })
        await #expect(throws: RuntimeError.profileStore(.profilesFileChanged)) { try await coordinator.deleteProfile(id: RuntimeFixtures.idA) }

        #expect(try Data(contentsOf: file) == theirs)
        #expect(backend.storedAccounts.count == 1)
        #expect(takenBack.withLock { $0 } == 0)
        // Nor at the next start.
        let next = ProfileStore(paths: paths)
        try await next.load()
        #expect(try await next.cleanupEntries().isEmpty)
        #expect(await next.listing().newer.count == 1)
    }

    @Test("one of two goes with its sign-in and approval; the other keeps its record, sign-in, approval and certificate")
    func oneOfTwo() async throws {
        let paths = ProfileStorePaths(baseDirectory: RuntimeFixtures.makeBase())
        let directory = paths.profilesFile.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let (certificateA, certificateB) = (ClientIdentityID(), ClientIdentityID())
        let a = Self.json(RuntimeFixtures.idA, name: RuntimeFixtures.nameA, identity: certificateA)
        let b = Self.json(RuntimeFixtures.idB, name: RuntimeFixtures.nameB, identity: certificateB)
        try Self.root([a, b]).write(to: paths.profilesFile)
        try FileManager.default.createDirectory(at: paths.identityFile(certificateA).deletingLastPathComponent(), withIntermediateDirectories: true)
        for certificate in [certificateA, certificateB] { try Data([1]).write(to: paths.identityFile(certificate)) }

        let backend = InMemoryCredentialBackend()
        let credentials = CredentialStore(backend: backend)
        let slot = try CredentialSlotDescriptor(id: login, kind: .password, persistencePolicy: .allowed, label: "Secret")
        for (id, name) in [(RuntimeFixtures.idA, RuntimeFixtures.nameA), (RuntimeFixtures.idB, RuntimeFixtures.nameB)] {
            try await credentials.save(profileID: id, descriptor: slot, binding: CredentialBinding(profile: RuntimeFixtures.profile(id, name: name)),
                                       secret: SecretBytes(copying: RuntimeFixtures.secretA))
        }

        let store = ProfileStore(paths: paths)
        try await store.load()
        let takenBack = OSAllocatedUnfairLock<[ProfileID]>(initialState: [])
        let coordinator = RuntimeCoordinator(
            profileStore: store, credentialStore: credentials, helper: ScriptedHelperLeaseService(),
            takeBackApproval: { id in
                takenBack.withLock { $0.append(id) }
                return true
            })
        // Another copy of the app changed it after it was read: nothing goes.
        let changed = Self.root([a.replacingOccurrences(of: ":99}", with: ":100}"), b])
        try changed.write(to: paths.profilesFile)
        await #expect(throws: RuntimeError.profileStore(.profilesFileChanged)) { try await coordinator.deleteProfile(id: RuntimeFixtures.idA) }
        #expect(try Data(contentsOf: paths.profilesFile) == changed)
        #expect(try await store.cleanupEntries().isEmpty)
        #expect(backend.storedAccounts.count == 2)
        #expect(takenBack.withLock { $0 }.isEmpty)
        try Self.root([a, b]).write(to: paths.profilesFile)

        try await coordinator.deleteProfile(id: RuntimeFixtures.idA)

        #expect(try Data(contentsOf: paths.profilesFile) == Self.root([b]))
        #expect(try await store.cleanupEntries().isEmpty)
        #expect(backend.storedAccounts == ["\(RuntimeFixtures.idB.rawValue):\(login.rawValue)"])
        #expect(takenBack.withLock { $0 } == [RuntimeFixtures.idA])
        #expect(FileManager.default.fileExists(atPath: paths.identityFile(certificateB).path))

        // With the last one gone, nothing keeps the files of either any more.
        try await coordinator.deleteProfile(id: RuntimeFixtures.idB)
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(certificateA).path))
        #expect(!FileManager.default.fileExists(atPath: paths.identityFile(certificateB).path))
        await #expect(throws: RuntimeError.profileNotFound) { try await coordinator.deleteProfile(id: RuntimeFixtures.idB) }
    }
}

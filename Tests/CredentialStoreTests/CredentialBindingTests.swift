import CredentialStoreTestSupport
import Foundation
import Testing
import VPNCore
@testable import CredentialStore

/// A saved credential belongs to the servers and pins it was saved for.
@Suite("Saved credentials and their servers")
struct CredentialBindingTests {
    private enum Read: Equatable { case found([UInt8]), absent, otherServer, withoutServer, waiting }

    private static func read(_ store: CredentialStore, _ binding: CredentialBinding, profile: ProfileID? = nil) async throws -> Read {
        let outcome = try await store.loadSecret(
            profileID: profile ?? Fixtures.profileID(), slotID: Fixtures.slotID(), binding: binding)
        switch consume outcome {
        case .found(let secret): return .found(secret.withUnsafeBytes { Array($0) })
        case .absent: return .absent
        case .savedForOtherServer: return .otherServer
        case .savedWithoutServer: return .withoutServer
        case .waitingForCredentialAccess: return .waiting
        }
    }

    private static func state(_ store: CredentialStore, _ binding: CredentialBinding) async throws -> CredentialState {
        try await store.currentState(profileID: Fixtures.profileID(), slotID: Fixtures.slotID(), binding: binding)
    }

    @Test("name, user name and order do not change the binding; a host, port, pin or added server does")
    func whatCounts() throws {
        let base = try Fixtures.binding(servers: [("vpn.example.com", 443), ("backup.example.com", 443)], pins: ["A", "B"])
        #expect(base.fingerprint.count == 32)
        #expect(try base == Fixtures.binding(
            servers: [("backup.example.com", 443), ("vpn.example.com", 443)], pins: ["B", "A"], name: "Other", user: "someone"))
        let others = try [
            Fixtures.binding(servers: [("vpn.example.net", 443), ("backup.example.com", 443)], pins: ["A", "B"]),
            Fixtures.binding(servers: [("vpn.example.com", 8443), ("backup.example.com", 443)], pins: ["A", "B"]),
            Fixtures.binding(servers: [("vpn.example.com", 443)], pins: ["A", "B"]),
            Fixtures.binding(
                servers: [("vpn.example.com", 443), ("backup.example.com", 443), ("third.example.com", 443)], pins: ["A", "B"]),
            Fixtures.binding(servers: [("vpn.example.com", 443), ("backup.example.com", 443)], pins: ["A"]),
            Fixtures.binding(servers: [("vpn.example.com", 443), ("backup.example.com", 443)], pins: ["A", "C"]),
        ]
        #expect(Set(others.map(\.fingerprint)).count == others.count)
        #expect(!others.contains(base))
    }

    @Test("a saved secret is given only for the servers it was saved for, and stays stored")
    func onlyForItsServers() async throws {
        let backend = InMemoryCredentialBackend(), store = CredentialStore(backend: backend)
        let mine = try Fixtures.binding(), other = try Fixtures.binding(servers: [("vpn.example.net", 443)])
        try await store.save(
            profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: mine, secret: SentinelSecret.make())

        #expect(try await Self.read(store, other) == .otherServer)
        #expect(try await Self.state(store, other) == .savedForOtherServer)
        #expect(try backend.storedBytes(Fixtures.key()) == SentinelSecret.bytes)
        // Back to the old settings: the saved value is right again.
        #expect(try await Self.read(store, mine) == .found(SentinelSecret.bytes))
        #expect(try await Self.state(store, mine) == .saved)
    }

    @Test("an item without a fingerprint, or with a damaged one, gives no secret")
    func unusableFingerprint() async throws {
        let backend = InMemoryCredentialBackend(), store = CredentialStore(backend: backend)
        let binding = try Fixtures.binding(), key = try Fixtures.key()
        try await store.save(
            profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: binding, secret: SentinelSecret.make())
        for missing in [nil, Data()] {
            backend.setFingerprint(missing, for: key)
            #expect(try await Self.read(store, binding) == .withoutServer)
            #expect(try await Self.state(store, binding) == .savedWithoutServer)
        }
        for damaged in [binding.fingerprint.dropLast(), binding.fingerprint + [0], Data([1])] {
            backend.setFingerprint(Data(damaged), for: key)
            #expect(try await Self.read(store, binding) == .otherServer)
            #expect(try await Self.state(store, binding) == .savedForOtherServer)
        }
        // Saving again repairs it in place.
        try await store.save(profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: binding, secret: secret("new"))
        #expect(try await Self.read(store, binding) == .found(Array("new".utf8)))
        #expect(backend.itemCount == 1)
    }

    @Test("a staged secret is saved for the servers it was staged with, also on a retry; a failed save keeps the old item")
    func stagedBindingAndFailedSave() async throws {
        let backend = InMemoryCredentialBackend(), store = CredentialStore(backend: backend)
        let old = try Fixtures.binding(), new = try Fixtures.binding(pins: ["B"]), key = try Fixtures.key()
        try await store.save(profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: old, secret: secret("old"))
        try await store.stageCandidate(
            profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), attemptID: Fixtures.attemptID(),
            binding: new, secret: secret("new"), remember: true)
        backend.setWriteFailure(injectedFailureStatus)
        #expect(try await store.commitOnAuthenticationSuccess(
            profileID: Fixtures.profileID(), slotID: Fixtures.slotID(), attemptID: Fixtures.attemptID())
            == .persistenceWarning(status: injectedFailureStatus))
        #expect(backend.fingerprint(key) == old.fingerprint)
        #expect(backend.storedBytes(key) == Array("old".utf8))

        backend.setWriteFailure(nil)
        #expect(try await store.retryPersistence(
            profileID: Fixtures.profileID(), slotID: Fixtures.slotID(), attemptID: Fixtures.attemptID()) == .saved)
        #expect(try await Self.read(store, new) == .found(Array("new".utf8)))
        #expect(try await Self.read(store, old) == .otherServer)
    }

    @Test("two profiles with the same servers and pins keep their own passwords")
    func profilesStayApart() async throws {
        let store = CredentialStore(backend: InMemoryCredentialBackend())
        let binding = try Fixtures.binding()
        let a = try Fixtures.profileID(), b = try Fixtures.profileID(Fixtures.profileB)
        try await store.save(profileID: a, descriptor: Fixtures.descriptor(), binding: binding, secret: secret("a"))
        #expect(try await Self.read(store, binding, profile: b) == .absent)
        try await store.save(profileID: b, descriptor: Fixtures.descriptor(), binding: binding, secret: secret("b"))
        #expect(try await Self.read(store, binding, profile: a) == .found(Array("a".utf8)))
        #expect(try await Self.read(store, binding, profile: b) == .found(Array("b".utf8)))
    }

    @Test("Forget and deleting the profile remove an item that is saved for other servers", arguments: [true, false])
    func removal(forget: Bool) async throws {
        let backend = InMemoryCredentialBackend(), store = CredentialStore(backend: backend)
        try await store.save(
            profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: Fixtures.binding(), secret: secret("old"))
        let outcome = forget
            ? try await store.forget(profileID: Fixtures.profileID(), slotID: Fixtures.slotID())
            : try await store.purge(profileID: Fixtures.profileID())
        #expect(outcome == .removed)
        #expect(backend.itemCount == 0)
        #expect(try await Self.state(store, Fixtures.binding(pins: ["B"])) == .absent)
    }

    @Test("a locked Keychain waits, whatever the item was saved for")
    func locked() async throws {
        let backend = InMemoryCredentialBackend(), store = CredentialStore(backend: backend)
        try await store.save(
            profileID: Fixtures.profileID(), descriptor: Fixtures.descriptor(), binding: Fixtures.binding(), secret: secret("old"))
        backend.setReadLocked(true)
        #expect(try await Self.read(store, Fixtures.binding(pins: ["B"])) == .waiting)
    }
}

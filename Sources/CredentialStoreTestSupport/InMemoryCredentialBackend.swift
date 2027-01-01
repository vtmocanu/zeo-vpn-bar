import CredentialStore
import Foundation
import VPNCore

/// A deterministic, in-memory ``CredentialStore/CredentialBackend`` for tests.
///
/// It never touches the real Keychain, so it is safe to run headless in CI where
/// the real Keychain prompts or hangs (PRD Risks: "Keychain integration prompts
/// or hangs CI"). It records an ordered operation log and supports injecting
/// locked reads and write/delete failures so the full state machine can be
/// exercised, including the "update in place, never delete-and-re-add" invariant
/// and persistence-warning recovery.
///
/// This is a test double. It holds secret bytes in the clear so tests can assert,
/// as a positive control, that a real leak would be detected. It lives in the
/// test-only `CredentialStoreTestSupport` target, which no product or app target
/// depends on, so it never ships.
public final class InMemoryCredentialBackend: CredentialBackend, @unchecked Sendable {
    /// One recorded backend call. Accounts and profile IDs are non-secret
    /// identifiers (UUIDs and slot IDs), never credential material.
    public enum Operation: Equatable, Sendable {
        /// A query for existence or attributes, without the secret.
        case exists(account: String)
        case copy(account: String)
        case add(account: String)
        case update(account: String)
        case delete(account: String)
        case deleteAll(profile: String)
    }

    private let lock = NSLock()
    private var storage: [CredentialItemKey: [UInt8]] = [:]
    /// The fingerprint attribute of each item; none for an item from before
    /// items had one.
    private var fingerprints: [CredentialItemKey: Data] = [:]
    private var log: [Operation] = []

    /// When true, ``copy(_:for:)`` throws
    /// ``CredentialStore/CredentialStoreError/interactionNotAllowed`` to simulate a
    /// locked Keychain. Existence checks are unaffected, matching a
    /// data-less query that does not require unlock.
    private var readLocked = false
    /// When set, ``match(_:_:)`` throws it.
    private var matchFailure: CredentialStoreError?
    /// When set, ``add(_:secret:binding:)`` and ``update(_:secret:binding:)`` throw
    /// ``CredentialStore/CredentialStoreError/keychainFailure(status:)`` with this status.
    private var writeFailure: Int32?
    /// How many more items ``add(_:secret:binding:)`` stores before every
    /// write and deletion fails, as if the app had ended there.
    private var addsBeforeTheEnd: Int?
    public enum Change: Sendable { case add, delete }
    private var beforeNext: [Change: @Sendable () -> Void] = [:]
    /// When set, ``delete(_:)`` and ``deleteAll(forProfile:)`` throw
    /// ``CredentialStore/CredentialStoreError/keychainFailure(status:)`` with this status.
    private var deleteFailure: Int32?

    public init() {}

    // MARK: CredentialBackend

    public func exists(_ key: CredentialItemKey) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        log.append(.exists(account: key.account))
        return storage[key] != nil
    }

    public func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch? {
        lock.lock()
        defer { lock.unlock() }
        log.append(.exists(account: key.account))
        if let matchFailure { throw matchFailure }
        guard storage[key] != nil else { return nil }
        return CredentialBindingMatch(stored: fingerprints[key], wanted: binding)
    }

    public func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome {
        lock.lock()
        defer { lock.unlock() }
        log.append(.copy(account: key.account))
        if readLocked { throw CredentialStoreError.interactionNotAllowed }
        guard let bytes = storage[key] else { return .absent }
        switch CredentialBindingMatch(stored: fingerprints[key], wanted: binding) {
        case .same: return .found(SecretBytes(copying: bytes))
        case .otherServer: return .savedForOtherServer
        case .withoutServer: return .savedWithoutServer
        }
    }

    public func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        lock.withLock { beforeNext.removeValue(forKey: .add) }?()
        lock.lock()
        defer { lock.unlock() }
        log.append(.add(account: key.account))
        if let writeFailure { throw CredentialStoreError.keychainFailure(status: writeFailure) }
        guard storage[key] == nil else { throw CredentialStoreError.duplicateItem }
        storage[key] = secret.withUnsafeBytes { Array($0) }
        fingerprints[key] = binding.fingerprint
        guard let left = addsBeforeTheEnd else { return }
        addsBeforeTheEnd = left - 1
        if left <= 1 { (writeFailure, deleteFailure) = (-1, -1) }
    }

    public func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        lock.lock()
        defer { lock.unlock() }
        log.append(.update(account: key.account))
        if let writeFailure { throw CredentialStoreError.keychainFailure(status: writeFailure) }
        guard storage[key] != nil else { throw CredentialStoreError.itemNotFound }
        storage[key] = secret.withUnsafeBytes { Array($0) }
        fingerprints[key] = binding.fingerprint
    }

    public func delete(_ key: CredentialItemKey) throws -> Bool {
        lock.withLock { beforeNext.removeValue(forKey: .delete) }?()
        lock.lock()
        defer { lock.unlock() }
        log.append(.delete(account: key.account))
        if let deleteFailure { throw CredentialStoreError.keychainFailure(status: deleteFailure) }
        fingerprints[key] = nil
        return storage.removeValue(forKey: key) != nil
    }

    public func deleteAll(forProfile profileID: ProfileID) throws -> Int {
        lock.withLock { beforeNext.removeValue(forKey: .delete) }?()
        lock.lock()
        defer { lock.unlock() }
        log.append(.deleteAll(profile: profileID.rawValue))
        if let deleteFailure { throw CredentialStoreError.keychainFailure(status: deleteFailure) }
        let matching = storage.keys.filter { $0.profileID == profileID }
        for key in matching {
            storage.removeValue(forKey: key)
            fingerprints[key] = nil
        }
        return matching.count
    }

    public func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID] {
        lock.lock()
        defer { lock.unlock() }
        return storage.keys.filter { $0.profileID == profileID }.map(\.slotID)
    }

    // MARK: Fault injection (tests only)

    public func setReadLocked(_ locked: Bool) {
        lock.lock()
        defer { lock.unlock() }
        readLocked = locked
    }

    public func setMatchFailure(_ error: CredentialStoreError?) {
        lock.lock()
        defer { lock.unlock() }
        matchFailure = error
    }

    public func setWriteFailure(_ status: Int32?) {
        lock.lock()
        defer { lock.unlock() }
        writeFailure = status
    }

    /// Runs once, before the next item or profile is added or deleted, while other calls
    /// go on.
    public func setBeforeNext(_ change: Change, _ body: @escaping @Sendable () -> Void) {
        lock.lock()
        defer { lock.unlock() }
        beforeNext[change] = body
    }

    /// Nil takes the limit away; failures that it set stay.
    public func setEnd(afterAdds count: Int?) {
        lock.lock()
        defer { lock.unlock() }
        addsBeforeTheEnd = count
    }

    public func setDeleteFailure(_ status: Int32?) {
        lock.lock()
        defer { lock.unlock() }
        deleteFailure = status
    }

    /// Replaces an item's fingerprint attribute; nil is an item from before
    /// items had one.
    public func setFingerprint(_ fingerprint: Data?, for key: CredentialItemKey) {
        lock.lock()
        defer { lock.unlock() }
        fingerprints[key] = fingerprint
    }

    // MARK: Inspection (tests only)

    /// The fingerprint attribute of an item.
    public func fingerprint(_ key: CredentialItemKey) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return fingerprints[key]
    }

    /// A snapshot of the recorded operations in call order.
    public var operations: [Operation] {
        lock.lock()
        defer { lock.unlock() }
        return log
    }

    /// The accounts currently stored.
    public var storedAccounts: [String] {
        lock.lock()
        defer { lock.unlock() }
        return storage.keys.map(\.account).sorted()
    }

    /// The number of stored items.
    public var itemCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return storage.count
    }

    public func contains(_ key: CredentialItemKey) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return storage[key] != nil
    }

    /// The stored plaintext bytes for a key, exposed so a leak test can prove its
    /// scan is non-vacuous (the secret provably exists somewhere). Not for
    /// production use.
    public func storedBytes(_ key: CredentialItemKey) -> [UInt8]? {
        lock.lock()
        defer { lock.unlock() }
        return storage[key]
    }
}

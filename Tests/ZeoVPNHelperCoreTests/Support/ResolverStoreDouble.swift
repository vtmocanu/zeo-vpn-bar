import Foundation
@testable import ZeoVPNHelperCore

/// A dynamic store with temporary-key lifetimes. A session's temporary keys
/// go away when it closes, unless another session updated them (the
/// documented exception), and a temporary add never replaces a key. A
/// configd restart drops every value and invalidates every session; a
/// single failed call leaves the session and its values in place.
final class ResolverStoreDouble: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [ResolverKey: ResolverStoreValue] = [:]
    /// The session that added each temporary key; nil once another session
    /// updated it, so it outlives its creator.
    private var owners: [ResolverKey: ObjectIdentifier] = [:]
    private var generation = 0
    private var readCount = 0

    /// Reads of one key, over all sessions.
    var reads: Int { lock.withLock { readCount } }
    var keys: Set<ResolverKey> { lock.withLock { Set(values.keys) } }
    func value(_ key: ResolverKey) -> ResolverStoreValue { lock.withLock { values[key] ?? .absent } }

    /// Another process writes the key (it stops being temporary), or removes
    /// it with `.absent`.
    func foreignUpdate(_ key: ResolverKey, to value: ResolverStoreValue) {
        lock.withLock {
            if value == .absent { values[key] = nil } else { values[key] = value }
            owners[key] = nil
        }
    }

    /// configd restarted: every value is gone and every existing session is
    /// invalid.
    func restartConfigd() {
        lock.withLock { values = [:]; owners = [:]; generation += 1 }
    }

    func session() -> Session { lock.withLock { Session(store: self, generation: generation) } }

    final class Session: ResolverStoreSession, @unchecked Sendable {
        private let store: ResolverStoreDouble
        private let generation: Int
        private var closed = false
        /// The next call fails with this, once; the session stays usable.
        @Guarded var failNext: ResolverStoreError? = nil
        /// The next add takes effect and then reports this error, once: the
        /// caller cannot tell from the error whether the add happened.
        @Guarded var failAfterAdd: ResolverStoreError? = nil
        private var addCount = 0, removeCount = 0
        /// Removes attempted through this session.
        var removes: Int { store.lock.withLock { removeCount } }
        /// Adds attempted through this session.
        var adds: Int { store.lock.withLock { addCount } }
        /// Runs after each add, outside the store lock.
        @Guarded var onAdd: (@Sendable () -> Void)? = nil
        /// Runs at the start of every close call, outside the store lock.
        @Guarded var onClose: (@Sendable () -> Void)? = nil

        init(store: ResolverStoreDouble, generation: Int) {
            self.store = store
            self.generation = generation
        }

        /// Called with the store lock held: the error this call fails with, if any.
        private func refusal() -> ResolverStoreError? {
            if closed { return .closed }
            if generation != store.generation { return .sessionInvalid }
            if let failure = failNext { failNext = nil; return failure }
            return nil
        }

        func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError) {
            let result: ResolverStoreError? = store.lock.withLock {
                addCount += 1
                if let refusal = refusal() { return refusal }
                if store.values[key] != nil { return .exists }
                store.values[key] = .entry(entry)
                store.owners[key] = ObjectIdentifier(self)
                if let failure = failAfterAdd { failAfterAdd = nil; return failure }
                return nil
            }
            onAdd?()
            if let result { throw result }
        }

        func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue {
            let result: Result<ResolverStoreValue, ResolverStoreError> = store.lock.withLock {
                store.readCount += 1
                if let refusal = refusal() { return .failure(refusal) }
                return .success(store.values[key] ?? .absent)
            }
            return try result.get()
        }

        func remove(_ key: ResolverKey) throws(ResolverStoreError) {
            let result: ResolverStoreError? = store.lock.withLock {
                removeCount += 1
                if let refusal = refusal() { return refusal }
                store.values[key] = nil
                store.owners[key] = nil
                return nil
            }
            if let result { throw result }
        }

        func helperKeys() throws(ResolverStoreError) -> [ResolverKey] {
            let result: Result<[ResolverKey], ResolverStoreError> = store.lock.withLock {
                if let refusal = refusal() { return .failure(refusal) }
                return .success(Array(store.values.keys))
            }
            return try result.get()
        }

        func close() {
            onClose?()
            store.lock.withLock {
                guard !closed else { return }
                closed = true
                let mine = ObjectIdentifier(self)
                for (key, owner) in store.owners where owner == mine {
                    store.values[key] = nil
                    store.owners[key] = nil
                }
            }
        }
    }
}

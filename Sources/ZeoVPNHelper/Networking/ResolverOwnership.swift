import Foundation

/// Route slice: the ownership and recovery contract for one helper
/// resolver key. Startup recovery uses it on journal v6 records with the
/// system store (M3 D2a); publication stays held in every route-slice build.
///
/// The contract:
/// - A record (key, value digest, phase) is committed before every store
///   mutation: `intent` before the add, `removing` before the delete. A
///   failed commit stops the operation and leaves the last committed state.
/// - A digest proves equality with what was written, never ownership. Only a
///   key this operation added and read back equal in the same live session is
///   `published`.
/// - Pruning a record needs proven absence: a successful read returning
///   `absent`. A present key with an equal value, a changed value, an
///   unreadable value or a failed read all hold the record and report it.
/// - Deletion authority is live only: a `ResolverPublication` handle, which
///   only a successful `publish` creates, is bound to the publishing session
///   and never persisted. A record read from disk, or another session, cannot
///   delete. The removal's read and delete are sequential calls, not atomic.
///   Once the key was seen absent or changed, or a delete was attempted, the
///   handle can no longer delete: a later value may be a replacement.
/// - Startup trusts nothing about a present key: every committed phase is
///   ambiguous after a crash, so a present key is preserved and reported,
///   and only an absent key is pruned. Recovery never deletes.
/// - Helper-prefixed keys with no record are reported, never deleted.
struct ResolverRecord: Equatable, Sendable {
    enum Phase: String, Codable, Equatable, Sendable { case intent, published, removing }
    let key: ResolverKey
    let digest: String
    let phase: Phase

    func with(_ phase: Phase) -> ResolverRecord { .init(key: key, digest: digest, phase: phase) }
}

/// The live authority to remove one published key: created only by a
/// successful `publish`, bound to that session, never persisted. Not
/// Sendable: it stays confined to the engine's serial owner, so removals
/// on one handle never run concurrently.
final class ResolverPublication: Equatable {
    fileprivate(set) var record: ResolverRecord
    let entry: ResolverEntry
    fileprivate let session: ResolverStoreSession
    /// Set once removal pruned the record; the handle then authorizes nothing.
    fileprivate(set) var spent = false
    /// Cleared for good once the key was seen absent or changed, or a delete
    /// was attempted; later retries may only read and prune.
    fileprivate(set) var deletable = true

    /// Ends deletion authority for good (M3 D2c-2): the owner observed drift
    /// (the key absent, changed or unreadable), so a value seen later may be
    /// a replacement, even one with identical bytes.
    func revokeDeletion() { deletable = false }

    fileprivate init(record: ResolverRecord, entry: ResolverEntry, session: ResolverStoreSession) {
        self.record = record; self.entry = entry; self.session = session
    }

    static func == (lhs: ResolverPublication, rhs: ResolverPublication) -> Bool { lhs === rhs }
}

enum ResolverOwnership {
    /// Commits the record's next state (nil prunes it). Throwing means the
    /// state was not committed.
    typealias Commit = (ResolverRecord?) throws -> Void

    /// Why a record is held rather than advanced or pruned.
    enum Hold: Equatable, Sendable {
        /// The key existed before our add: never ours.
        case collision
        /// The key is present with a value equal to ours: equality, not ownership.
        case presentEqual
        /// The key is present with a different exact entry.
        case changed
        /// The key is present but not an exact helper entry.
        case unreadable
        /// The store call failed or its session is gone; nothing is known.
        case storeUnavailable(ResolverStoreError)
        /// The record's next state could not be committed.
        case commitFailed
        /// Removal was asked with a spent handle or from another session.
        case notPublished
        /// The caller's pre-add check refused after the intent commit; no add
        /// was attempted.
        case addRefused
    }

    enum Outcome: Equatable {
        /// The key was added and read back equal; the record is `published`.
        case published(ResolverPublication)
        /// Absence was proven and the record is pruned.
        case pruned
        /// The record stays at its last committed state, for reporting.
        case held(ResolverRecord?, Hold)
    }

    /// Publishes `entry` under a fresh `key`. Collision prunes the intent
    /// only when absence of our value is not in question: the key held a
    /// foreign value before the add, so ours was never written.
    /// `beforeAdd` runs once, after the intent commit and immediately before
    /// the add; returning false skips the add and clears the unused intent
    /// (held if that commit fails). `onAdded` runs once, right after the add
    /// returns without an error and before the readback, so a caller can
    /// start a deadline at the add's return.
    static func publish(_ key: ResolverKey, _ entry: ResolverEntry, session: ResolverStoreSession, commit: Commit,
                        beforeAdd: () -> Bool = { true }, onAdded: () -> Void = {}) -> Outcome {
        let intent = ResolverRecord(key: key, digest: entry.digest, phase: .intent)
        do { try commit(intent) } catch { return .held(nil, .commitFailed) }
        guard beforeAdd() else {
            // Nothing was added, so the intent is ours to drop.
            do { try commit(nil) } catch { return .held(intent, .commitFailed) }
            return .held(nil, .addRefused)
        }
        do {
            try session.addTemporary(key, entry)
        } catch .exists {
            // The add never replaces, so our value is not there; the intent is ours to drop.
            do { try commit(nil) } catch { return .held(intent, .commitFailed) }
            return .held(nil, .collision)
        } catch {
            // The add may or may not have happened: decide by a fresh read.
            return settle(intent, session: session, commit: commit)
        }
        onAdded()
        let value: ResolverStoreValue
        do { value = try session.read(key) } catch { return .held(intent, .storeUnavailable(error)) }
        // Gone again after our add: absence is proven, so the intent is dropped.
        if value == .absent { return prune(intent, commit: commit) }
        guard value == .entry(entry) else { return hold(intent, value) }
        let published = intent.with(.published)
        do { try commit(published) } catch { return .held(intent, .commitFailed) }
        return .published(ResolverPublication(record: published, entry: entry, session: session))
    }

    /// Removes a live publication's key from its own session. `removing` is
    /// committed once, then the key is read immediately before the delete.
    /// Deletion authority ends for good once the key was seen absent or
    /// changed, or a delete was attempted, whatever its result: a value seen
    /// later may be a replacement, even one with our bytes. After that a
    /// retry only reads, and prunes on proven absence. Only a failed
    /// pre-delete read (nothing observed) keeps the authority for a retry.
    static func remove(_ publication: ResolverPublication, session: ResolverStoreSession, commit: Commit) -> Outcome {
        let record = publication.record
        guard !publication.spent, publication.session === session else { return .held(record, .notPublished) }
        let entry = publication.entry
        let removing = record.with(.removing)
        if record.phase != .removing {
            do { try commit(removing) } catch { return .held(record, .commitFailed) }
            publication.record = removing
        }
        let outcome = removeCommitted(publication, removing, entry: entry, session: session, commit: commit)
        if outcome == .pruned { publication.spent = true }
        return outcome
    }

    private static func removeCommitted(_ publication: ResolverPublication, _ removing: ResolverRecord, entry: ResolverEntry,
                                        session: ResolverStoreSession, commit: Commit) -> Outcome {
        let before: ResolverStoreValue
        do { before = try session.read(removing.key) } catch { return .held(removing, .storeUnavailable(error)) }
        guard publication.deletable, before == .entry(entry) else {
            publication.deletable = false
            return before == .absent ? prune(removing, commit: commit) : hold(removing, before)
        }
        // Sequential, not atomic: a change between the read and the delete is
        // not excluded. Authority ends here whatever the delete returns.
        publication.deletable = false
        do { try session.remove(removing.key) } catch { return .held(removing, .storeUnavailable(error)) }
        let after: ResolverStoreValue
        do { after = try session.read(removing.key) } catch { return .held(removing, .storeUnavailable(error)) }
        guard after == .absent else { return hold(removing, after) }
        return prune(removing, commit: commit)
    }

    /// Startup, for one committed record of any phase: an absent key prunes
    /// it; anything else preserves and reports it. Never deletes.
    static func recover(_ record: ResolverRecord, session: ResolverStoreSession, commit: Commit) -> Outcome {
        let value: ResolverStoreValue
        do { value = try session.read(record.key) } catch { return .held(record, .storeUnavailable(error)) }
        switch value {
        case .absent: return prune(record, commit: commit)
        case .entry(let present) where present.digest == record.digest: return .held(record, .presentEqual)
        default: return hold(record, value)
        }
    }

    /// Helper-prefixed keys no record names: reported, never deleted.
    static func unrecorded(session: ResolverStoreSession, records: [ResolverRecord]) throws(ResolverStoreError) -> [ResolverKey] {
        let known = Set(records.map(\.key))
        return try session.helperKeys().filter { !known.contains($0) }.sorted { $0.token < $1.token }
    }

    private static func settle(_ intent: ResolverRecord, session: ResolverStoreSession, commit: Commit) -> Outcome {
        let value: ResolverStoreValue
        // A failed follow-up read reports its own error, so a lost session is visible.
        do { value = try session.read(intent.key) } catch { return .held(intent, .storeUnavailable(error)) }
        if value == .absent { return prune(intent, commit: commit) }
        return hold(intent, value)
    }

    private static func prune(_ record: ResolverRecord, commit: Commit) -> Outcome {
        do { try commit(nil) } catch { return .held(record, .commitFailed) }
        return .pruned
    }

    /// For a present key only; callers handle `.absent` first.
    private static func hold(_ record: ResolverRecord, _ value: ResolverStoreValue) -> Outcome {
        switch value {
        case .entry(let present): .held(record, present.digest == record.digest ? .presentEqual : .changed)
        case .absent, .unreadable: .held(record, .unreadable)
        }
    }
}

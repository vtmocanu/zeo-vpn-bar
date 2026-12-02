import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// The offline resolver ownership and recovery contract against the fake
/// store: commit before every mutation, prune only on proven absence, and
/// preserve and report every ambiguous present key.
struct ResolverOwnershipTests {
    private struct CommitFailure: Error {}

    /// The committed record, as a journal would hold it; `failAt` fails the
    /// commit with that index (0-based) once.
    private final class Journal {
        var record: ResolverRecord?
        var history: [ResolverRecord?] = []
        var failAt: Int?
        func commit(_ next: ResolverRecord?) throws {
            if failAt == history.count { failAt = nil; history.append(record); throw CommitFailure() }
            record = next
            history.append(next)
        }
    }

    private func entry(_ server: String = "198.51.100.53", _ domain: String = "a.test") throws -> ResolverEntry {
        try ResolverEntry(servers: [IPAddressLiteral(rawValue: server)!], matchDomains: [DNSDomain(rawValue: domain)!], interfaceName: nil)
    }

    @Test("publish commits intent, adds, reads back equal and commits published")
    func publishes() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let (key, value) = (ResolverKey.random(), try entry())
        let outcome = ResolverOwnership.publish(key, value, session: session, commit: journal.commit)
        let published = ResolverRecord(key: key, digest: value.digest, phase: .published)
        guard case .published(let handle) = outcome else { Issue.record("not published"); return }
        #expect(handle.record == published && handle.entry == value)
        #expect(journal.history == [published.with(.intent), published] && store.value(key) == .entry(value))
    }

    @Test("a failed intent commit mutates nothing; a failed published commit leaves the intent")
    func commitFailuresStop() throws {
        let store = ResolverStoreDouble(), session = store.session()
        let (key, value) = (ResolverKey.random(), try entry())
        let first = Journal(); first.failAt = 0
        #expect(ResolverOwnership.publish(key, value, session: session, commit: first.commit) == .held(nil, .commitFailed))
        #expect(store.keys.isEmpty && first.record == nil)
        let second = Journal(); second.failAt = 1
        let intent = ResolverRecord(key: key, digest: value.digest, phase: .intent)
        #expect(ResolverOwnership.publish(key, value, session: session, commit: second.commit) == .held(intent, .commitFailed))
        #expect(second.record == intent && store.value(key) == .entry(value))
    }

    @Test("onAdded runs once after an add that returned, before the readback; never after a refused or failed add")
    func onAddedHook() throws {
        let store = ResolverStoreDouble(), session = store.session()
        let value = try entry()
        var calls = 0, valueAtHook: ResolverStoreValue?
        let key = ResolverKey.random()
        _ = ResolverOwnership.publish(key, value, session: session, commit: Journal().commit,
                                      onAdded: { calls += 1; valueAtHook = store.value(key) })
        #expect(calls == 1 && valueAtHook == .entry(value))

        let taken = ResolverKey.random()
        store.foreignUpdate(taken, to: .entry(try entry("198.51.100.54")))
        _ = ResolverOwnership.publish(taken, value, session: session, commit: Journal().commit, onAdded: { calls += 1 })
        session.failAfterAdd = .unavailable
        _ = ResolverOwnership.publish(ResolverKey.random(), value, session: session, commit: Journal().commit, onAdded: { calls += 1 })
        session.failNext = .unavailable
        _ = ResolverOwnership.publish(ResolverKey.random(), value, session: session, commit: Journal().commit, onAdded: { calls += 1 })
        #expect(calls == 1)
    }

    @Test("beforeAdd runs after the intent commit; refusing skips the add and clears the intent, held if the clear fails")
    func beforeAddHook() throws {
        let store = ResolverStoreDouble(), session = store.session()
        let value = try entry()

        // The default lets the add happen.
        let plain = Journal(), key = ResolverKey.random()
        guard case .published = ResolverOwnership.publish(key, value, session: session, commit: plain.commit) else {
            Issue.record("not published"); return
        }

        let refused = Journal(), refusedKey = ResolverKey.random()
        let intent = ResolverRecord(key: refusedKey, digest: value.digest, phase: .intent)
        var seen: [ResolverRecord?] = []
        var added = 0
        let outcome = ResolverOwnership.publish(refusedKey, value, session: session, commit: refused.commit,
                                                beforeAdd: { seen.append(refused.record); return false }, onAdded: { added += 1 })
        #expect(outcome == .held(nil, .addRefused) && seen == [intent] && added == 0)
        #expect(refused.history == [intent, nil] && store.value(refusedKey) == .absent)

        let failing = Journal(); failing.failAt = 1
        let failingKey = ResolverKey.random()
        let held = ResolverOwnership.publish(failingKey, value, session: session, commit: failing.commit, beforeAdd: { false })
        #expect(held == .held(ResolverRecord(key: failingKey, digest: value.digest, phase: .intent), .commitFailed))
        #expect(store.value(failingKey) == .absent && store.keys == [key])
    }

    @Test("a key that already exists is a collision: nothing is replaced and our intent is dropped")
    func collision() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let (key, foreign, value) = (ResolverKey.random(), try entry("198.51.100.54"), try entry())
        store.foreignUpdate(key, to: .entry(foreign))
        #expect(ResolverOwnership.publish(key, value, session: session, commit: journal.commit) == .held(nil, .collision))
        #expect(journal.record == nil && store.value(key) == .entry(foreign))
    }

    @Test("a failed add is settled by a fresh read: absent prunes, present (even equal) is held, unreadable read holds")
    func ambiguousAdd() throws {
        let value = try entry()
        // The add did not happen.
        do {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            session.failNext = .unavailable
            #expect(ResolverOwnership.publish(ResolverKey.random(), value, session: session, commit: journal.commit) == .pruned)
            #expect(journal.record == nil && store.keys.isEmpty)
        }
        // The add happened but reported failure: equality is not ownership.
        do {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            session.failAfterAdd = .unavailable
            let intent = ResolverRecord(key: key, digest: value.digest, phase: .intent)
            #expect(ResolverOwnership.publish(key, value, session: session, commit: journal.commit) == .held(intent, .presentEqual))
            #expect(journal.record == intent && store.value(key) == .entry(value))
        }
    }

    @Test("readback: unavailable, a changed value and an unreadable value hold the intent; absence after the add prunes it")
    func readback() throws {
        let value = try entry()
        let store = ResolverStoreDouble(), session = store.session()
        let key = ResolverKey.random()
        let journal = Journal()
        let wrapped = FailingRead(session)
        wrapped.readError = .unavailable
        let intent = ResolverRecord(key: key, digest: value.digest, phase: .intent)
        #expect(ResolverOwnership.publish(key, value, session: wrapped, commit: journal.commit) == .held(intent, .storeUnavailable(.unavailable)))
        for (seen, hold) in [(ResolverStoreValue.entry(try entry("198.51.100.54")), ResolverOwnership.Hold.changed), (.unreadable, .unreadable)] {
            let other = ResolverKey.random(), log = Journal()
            wrapped.readError = nil; wrapped.readValue = seen
            let pending = ResolverRecord(key: other, digest: value.digest, phase: .intent)
            #expect(ResolverOwnership.publish(other, value, session: wrapped, commit: log.commit) == .held(pending, hold))
        }
        let gone = ResolverKey.random(), log = Journal()
        wrapped.readValue = .absent
        #expect(ResolverOwnership.publish(gone, value, session: wrapped, commit: log.commit) == .pruned && log.record == nil)
    }

    @Test("remove commits removing, re-reads, deletes, and prunes only after a fresh read proves absence")
    func removes() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let (key, value) = (ResolverKey.random(), try entry())
        guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
            Issue.record("not published"); return
        }
        let record = handle.record
        #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .pruned)
        #expect(journal.history.suffix(2) == [record.with(.removing), nil] && store.keys.isEmpty)
        // A spent handle authorizes nothing more.
        store.foreignUpdate(key, to: .entry(value))
        #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(record.with(.removing), .notPublished))
        #expect(store.value(key) == .entry(value))
    }

    @Test("deletion needs the live handle from its own session: another session and a persisted record cannot delete an equal key")
    func removalAuthority() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let (key, value) = (ResolverKey.random(), try entry())
        guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
            Issue.record("not published"); return
        }
        let other = store.session()
        #expect(ResolverOwnership.remove(handle, session: other, commit: journal.commit) == .held(handle.record, .notPublished))
        #expect(store.value(key) == .entry(value) && journal.record == handle.record)
        // A record as read back from disk only reaches the read-only recovery path.
        let persisted = ResolverRecord(key: key, digest: value.digest, phase: .published)
        #expect(ResolverOwnership.recover(persisted, session: other, commit: journal.commit) == .held(persisted, .presentEqual))
        #expect(store.value(key) == .entry(value))
    }

    @Test("remove holds a changed or unreadable value without deleting it, holds on store failure, and refuses an unpublished record")
    func removeHolds() throws {
        let value = try entry()
        for (foreign, hold) in [(ResolverStoreValue.entry(try entry("198.51.100.54")), ResolverOwnership.Hold.changed), (.unreadable, .unreadable)] {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
                Issue.record("not published"); return
            }
            let record = handle.record
            store.foreignUpdate(key, to: foreign)
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(record.with(.removing), hold))
            #expect(store.value(key) == foreign && journal.record == record.with(.removing))
        }
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let key = ResolverKey.random()
        guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
            Issue.record("not published"); return
        }
        let record = handle.record
        session.failNext = .unavailable
        #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit)
                == .held(record.with(.removing), .storeUnavailable(.unavailable)))
        #expect(store.value(key) == .entry(value))
        // A retry with the same handle does not recommit removing; an already absent key prunes without a delete.
        let commits = journal.history.count
        store.foreignUpdate(key, to: .absent)
        #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .pruned)
        #expect(journal.history.count == commits + 1 && journal.record == nil)
    }

    @Test("deletion authority ends once a changed or absent key was seen or a delete was tried: a replacement with our bytes survives the retry")
    func authorityIsIrreversible() throws {
        let value = try entry(), other = try entry("198.51.100.54")
        // Seen changed, then a foreign writer restores our exact value.
        do {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
                Issue.record("not published"); return
            }
            store.foreignUpdate(key, to: .entry(other))
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(handle.record, .changed))
            store.foreignUpdate(key, to: .entry(value))
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(handle.record, .presentEqual))
            #expect(store.value(key) == .entry(value))
        }
        // Seen absent but the prune commit failed; a replacement with our bytes appears.
        do {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
                Issue.record("not published"); return
            }
            store.foreignUpdate(key, to: .absent)
            journal.failAt = journal.history.count + 1
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(handle.record, .commitFailed))
            store.foreignUpdate(key, to: .entry(value))
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(handle.record, .presentEqual))
            #expect(store.value(key) == .entry(value))
            // Proven absence still prunes.
            store.foreignUpdate(key, to: .absent)
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .pruned && journal.record == nil)
        }
        // A delete whose result is uncertain is never repeated.
        do {
            let store = ResolverStoreDouble(), journal = Journal()
            let wrapped = FailingRead(store.session())
            let key = ResolverKey.random()
            guard case .published(let handle) = ResolverOwnership.publish(key, value, session: wrapped, commit: journal.commit) else {
                Issue.record("not published"); return
            }
            wrapped.removeError = .unavailable
            #expect(ResolverOwnership.remove(handle, session: wrapped, commit: journal.commit) == .held(handle.record, .storeUnavailable(.unavailable)))
            wrapped.removeError = nil
            #expect(ResolverOwnership.remove(handle, session: wrapped, commit: journal.commit) == .held(handle.record, .presentEqual))
            #expect(wrapped.removes == 1 && store.value(key) == .entry(value))
        }
        // A failed pre-delete read observes nothing and keeps the authority.
        do {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            guard case .published(let handle) = ResolverOwnership.publish(key, value, session: session, commit: journal.commit) else {
                Issue.record("not published"); return
            }
            session.failNext = .unavailable
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .held(handle.record, .storeUnavailable(.unavailable)))
            #expect(ResolverOwnership.remove(handle, session: session, commit: journal.commit) == .pruned && store.keys.isEmpty)
        }
    }

    @Test("a failed add followed by a failed read reports the read's error")
    func settleReportsReadError() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let (key, value) = (ResolverKey.random(), try entry())
        let wrapped = FailingRead(session)
        session.failAfterAdd = .unavailable
        wrapped.readError = .sessionInvalid
        let intent = ResolverRecord(key: key, digest: value.digest, phase: .intent)
        #expect(ResolverOwnership.publish(key, value, session: wrapped, commit: journal.commit) == .held(intent, .storeUnavailable(.sessionInvalid)))
    }

    @Test("startup: every phase is pruned only when absent; a present key, equal or not, is preserved; a failed read holds")
    func recovery() throws {
        let (value, other) = (try entry(), try entry("198.51.100.54"))
        for phase in [ResolverRecord.Phase.intent, .published, .removing] {
            let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
            let key = ResolverKey.random()
            let record = ResolverRecord(key: key, digest: value.digest, phase: phase)
            journal.record = record
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .pruned && journal.record == nil)
            journal.record = record
            store.foreignUpdate(key, to: .entry(value))
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .held(record, .presentEqual))
            store.foreignUpdate(key, to: .entry(other))
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .held(record, .changed))
            store.foreignUpdate(key, to: .unreadable)
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .held(record, .unreadable))
            #expect(store.keys == [key] && journal.record == record)
            session.failNext = .unavailable
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .held(record, .storeUnavailable(.unavailable)))
            store.restartConfigd()
            #expect(ResolverOwnership.recover(record, session: session, commit: journal.commit) == .held(record, .storeUnavailable(.sessionInvalid)))
            let fresh = store.session(), failing = Journal()
            failing.record = record; failing.failAt = 0
            #expect(ResolverOwnership.recover(record, session: fresh, commit: failing.commit) == .held(record, .commitFailed))
        }
    }

    @Test("helper keys without a record are reported, never deleted")
    func unrecordedKeys() throws {
        let store = ResolverStoreDouble(), session = store.session(), journal = Journal()
        let value = try entry()
        guard case .published(let handle) = ResolverOwnership.publish(ResolverKey.random(), value, session: session, commit: journal.commit) else {
            Issue.record("not published"); return
        }
        let record = handle.record
        let orphan = ResolverKey.random()
        store.foreignUpdate(orphan, to: .unreadable)
        #expect(try ResolverOwnership.unrecorded(session: session, records: [record]) == [orphan])
        #expect(store.keys == [record.key, orphan])
        session.failNext = .unavailable
        #expect(throws: ResolverStoreError.unavailable) { try ResolverOwnership.unrecorded(session: session, records: [record]) }
    }
}

/// A session whose reads can be forced to fail or return a value.
private final class FailingRead: ResolverStoreSession, @unchecked Sendable {
    let inner: ResolverStoreSession
    var readValue: ResolverStoreValue?
    var readError: ResolverStoreError?
    var removeError: ResolverStoreError?
    var removes = 0
    init(_ inner: ResolverStoreSession) { self.inner = inner }
    func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError) { try inner.addTemporary(key, entry) }
    func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue {
        if let readError { throw readError }
        if let readValue { return readValue }
        return try inner.read(key)
    }
    func remove(_ key: ResolverKey) throws(ResolverStoreError) {
        removes += 1
        if let removeError { throw removeError }
        try inner.remove(key)
    }
    func helperKeys() throws(ResolverStoreError) -> [ResolverKey] { try inner.helperKeys() }
    func close() { inner.close() }
}

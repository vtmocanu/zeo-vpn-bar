#if ZEOVPN_ROUTE_SLICE
import Foundation
import SystemConfiguration

/// M3 D1: the production resolver store session, the helper's only dynamic
/// store writer. One `SCDynamicStore` session per engine's resolver, so its
/// temporary value goes away with the session (and with the helper, if it
/// dies) unless another session updated the key.
///
/// Errors map onto `ResolverStoreError`: a key that already exists is
/// `.exists`; a lost configd connection is `.sessionInvalid`, after which the
/// session refuses every call (the restart dropped every temporary value, so
/// the caller revalidates and publishes under a fresh session and key); any
/// other failure is `.unavailable` and leaves the session usable. Whether a
/// real configd restart surfaces as a call failure or only as an absent key
/// is not measured; readback catches the second case either way.
///
/// The `SCDynamicStore` object is not `Sendable`; every call runs under one
/// lock, so the error that `SCError()` reads belongs to the call just made.
final class SystemResolverStoreSession: ResolverStoreSession, @unchecked Sendable {
    /// More helper keys than this fails closed as `.unavailable`: one key per
    /// engine, at most 128 engines, so a longer list is not ours to act on.
    static let maximumListedKeys = 1_024

    private let lock = NSLock()
    private var store: SCDynamicStore?
    private var invalid = false

    /// Nil when the session cannot be created.
    init?() {
        guard let store = SCDynamicStoreCreate(nil, "io.github.vtmocanu.zeo-vpn-bar.resolver" as CFString, nil, nil)
        else { return nil }
        self.store = store
    }

    func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError) {
        try withStore { store throws(ResolverStoreError) in
            guard SCDynamicStoreAddTemporaryValue(store, key.rawValue as CFString, entry.storeValue as CFDictionary) else {
                let status = SCError()
                throw status == kSCStatusKeyExists ? .exists : failure(status)
            }
        }
    }

    func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue {
        try withStore { store throws(ResolverStoreError) in
            guard let value = SCDynamicStoreCopyValue(store, key.rawValue as CFString) else {
                let status = SCError()
                if status == kSCStatusNoKey { return .absent }
                throw failure(status)
            }
            guard let dictionary = value as? [String: Any], let entry = ResolverEntry(storeValue: dictionary) else {
                return .unreadable
            }
            return .entry(entry)
        }
    }

    func remove(_ key: ResolverKey) throws(ResolverStoreError) {
        try withStore { store throws(ResolverStoreError) in
            guard SCDynamicStoreRemoveValue(store, key.rawValue as CFString) else {
                let status = SCError()
                // Already gone is the outcome asked for; the caller verifies.
                if status == kSCStatusNoKey { return }
                throw failure(status)
            }
        }
    }

    func helperKeys() throws(ResolverStoreError) -> [ResolverKey] {
        try withStore { store throws(ResolverStoreError) in
            let pattern = NSRegularExpression.escapedPattern(for: ResolverKey.prefix) + ".*"
            guard let listed = SCDynamicStoreCopyKeyList(store, pattern as CFString) else { throw failure(SCError()) }
            guard let keys = listed as? [String], keys.count <= Self.maximumListedKeys else { throw .unavailable }
            // A key under the prefix that is not a well-formed helper key is
            // not one this helper wrote; it is not listed, so never acted on.
            return keys.compactMap(ResolverKey.init(rawValue:))
        }
    }

    func close() {
        lock.withLock { store = nil }
    }

    private func withStore<T>(_ body: (SCDynamicStore) throws(ResolverStoreError) -> T) throws(ResolverStoreError) -> T {
        lock.lock()
        defer { lock.unlock() }
        guard let store else { throw .closed }
        guard !invalid else { throw .sessionInvalid }
        do {
            return try body(store)
        } catch .sessionInvalid {
            invalid = true
            throw .sessionInvalid
        }
    }

    private func failure(_ status: Int32) -> ResolverStoreError {
        status == kSCStatusNoStoreSession || status == kSCStatusNoStoreServer ? .sessionInvalid : .unavailable
    }
}
#endif

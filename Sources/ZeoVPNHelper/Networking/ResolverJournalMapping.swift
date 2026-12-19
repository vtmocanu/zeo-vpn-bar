import VPNCore

/// M3 D1d: one engine's DNS cleanup records as the journal stores them
/// (schema v6) and as `ResolverLifecycle` recovers them.
enum DNSRecordsRead: Equatable, Sendable {
    /// Confirmed: the matching attempt's record holds no resolver or guard.
    case absent
    case records(ResolverLifecycleRecord)
    /// No engine record for this lease and attempt: nothing can be
    /// confirmed, so the caller keeps cleanup pending.
    case attemptMismatch
    /// A stored member does not map (it cannot after the decoder's checks):
    /// kept as it is, never treated as absent.
    case unmappable
}

enum ResolverJournalMapping {
    static func read(_ network: LeaseJournalSnapshot.Network?) -> DNSRecordsRead {
        guard let network, network.carriesDNS else { return .absent }
        var resolver: ResolverRecord?
        switch network.resolvers ?? [] {
        case []: resolver = nil
        case let stored where stored.count == 1:
            guard let key = ResolverKey(token: stored[0].token) else { return .unmappable }
            resolver = ResolverRecord(key: key, digest: stored[0].digest, phase: stored[0].phase)
        default: return .unmappable
        }
        var guards: [GuardRecord] = []
        for stored in network.guards ?? [] {
            guard let prefix = IPPrefix(rawValue: stored.prefix),
                  let route = GuardRoute(prefix: prefix, loopbackIndex: stored.loopbackIndex)
            else { return .unmappable }
            guards.append(GuardRecord(route: route, phase: stored.phase))
        }
        let record = ResolverLifecycleRecord(guards: guards, resolver: resolver)
        return record.isEmpty ? .absent : .records(record)
    }

    /// The journal members for a committed record; nil clears both.
    static func journal(_ record: ResolverLifecycleRecord?)
        -> (resolvers: [LeaseJournalSnapshot.Resolver]?, guards: [LeaseJournalSnapshot.Guard]?) {
        guard let record, !record.isEmpty else { return (nil, nil) }
        let resolvers = record.resolver.map { [LeaseJournalSnapshot.Resolver(token: $0.key.token, digest: $0.digest, phase: $0.phase)] }
        let guards = record.guards.isEmpty ? nil : record.guards.map {
            LeaseJournalSnapshot.Guard(prefix: $0.route.prefix.rawValue, loopbackIndex: $0.route.loopbackIndex, phase: $0.phase)
        }
        return (resolvers, guards)
    }
}

/// The default store session: every call fails as unavailable, so a
/// recorded resolver is held, never pruned.
final class UnavailableResolverStoreSession: ResolverStoreSession, @unchecked Sendable {
    func addTemporary(_ key: ResolverKey, _ entry: ResolverEntry) throws(ResolverStoreError) { throw .unavailable }
    func read(_ key: ResolverKey) throws(ResolverStoreError) -> ResolverStoreValue { throw .unavailable }
    func remove(_ key: ResolverKey) throws(ResolverStoreError) { throw .unavailable }
    func helperKeys() throws(ResolverStoreError) -> [ResolverKey] { throw .unavailable }
    func close() {}
}

/// The default guard table: no dump and no write, so a recorded guard is
/// held as unobservable, never assumed absent.
struct UnavailableGuardTable: ResolverGuardTable {
    struct Unavailable: Error {}
    func readRoutes() throws -> [KernelRoute] { throw Unavailable() }
    func install(_ route: GuardRoute) throws(GuardTableError) { throw .refused }
    func remove(_ route: GuardRoute) throws(GuardTableError) { throw .refused }
}

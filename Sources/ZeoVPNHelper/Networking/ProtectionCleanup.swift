import Darwin
import Foundation
import VPNCore

extension LeaseJournalSnapshot.ProtectionRoute {
    /// The kernel request this record names. Nil only for a record the
    /// journal validator would refuse.
    var request: RouteRequest? {
        guard let prefix = IPPrefix(rawValue: destination) else { return nil }
        let gateway: RouteRequest.Gateway
        switch gatewayKind {
        case .link:
            guard let index = gatewayIndex, self.gateway == nil else { return nil }
            gateway = .link(index: index)
        case .address:
            guard let text = self.gateway, let address = IPAddressLiteral(rawValue: text), gatewayIndex == nil else { return nil }
            gateway = .address(address, scope: gatewayScope)
        }
        return RouteRequest(prefix: prefix, gateway: gateway, interfaceIndex: interfaceIndex, scoped: scoped)
    }

    /// The previous identity's request of a `changing` record; nil for
    /// every other record.
    var previousRequest: RouteRequest? { previous?.request }

    /// Every identity the helper may have written at this record's key: the
    /// record's own, and a `changing` record's previous one.
    var writtenRequests: [RouteRequest] { [request, previousRequest].compactMap { $0 } }
}

extension [LeaseJournalSnapshot.ProtectionRoute] {
    /// Keys of records whose removal did not finish. No route of ours may go
    /// there, also when the key is empty: the record could then not be told
    /// from it, and would never be pruned.
    var openRemovals: Set<IPPrefix> { Set(filter { $0.phase == .removing }.compactMap { IPPrefix(rawValue: $0.destination) }) }
}

/// What one complete family dump shows at a protection route's exact kernel
/// key (prefix, plus the interface scope when scoped).
enum ProtectionRouteObservation: Equatable, Sendable {
    case absent
    /// Exactly one row at the key, with the helper's gateway, interface and
    /// semantic flags.
    case matching
    /// Anything else at the key, including more than one row.
    case foreign
}

enum ProtectionRouteMatcher {
    /// Flags whose value must equal what the helper writes. Others (for
    /// example reference or message bookkeeping) are not compared.
    static let semanticFlags = UInt32(RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_REJECT | RTF_DYNAMIC | RTF_MODIFIED
        | RTF_STATIC | RTF_BLACKHOLE | RTF_PROTO1 | RTF_IFSCOPE | RTF_LOCAL | RTF_WASCLONED | RTF_LLINFO
        | RTF_BROADCAST | RTF_MULTICAST | RTF_CLONING | RTF_PRCLONING)

    static func expectedFlags(_ request: RouteRequest) -> UInt32 {
        var flags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1)
        if request.prefix.length == request.prefix.address.bitWidth { flags |= UInt32(RTF_HOST) }
        if case .address = request.gateway { flags |= UInt32(RTF_GATEWAY) }
        if request.scoped { flags |= UInt32(RTF_IFSCOPE) }
        return flags
    }

    /// Flags the kernel adds to a network (non-host) interface route on its
    /// own: measurement 7 observed `RTF_PRCLONING` ("c") on such a route.
    static let kernelAddedTunnelNetworkFlags = UInt32(RTF_PRCLONING)

    /// A tunnel route's identity: as strict as a protection, except that the
    /// kernel-added flags may be present on a network route. Host
    /// protections never use this.
    static func observeTunnelRoute(_ request: RouteRequest, in rows: [KernelRoute]) -> ProtectionRouteObservation {
        let host = request.prefix.length == request.prefix.address.bitWidth
        guard !host else { return observe(request, in: rows) }
        let normalized = rows.map { row in
            atKey(request, row)
                ? KernelRoute(prefix: row.prefix, gateway: row.gateway, interfaceIndex: row.interfaceIndex,
                              flags: row.flags & ~kernelAddedTunnelNetworkFlags)
                : row
        }
        return observe(request, in: normalized)
    }

    static func atKey(_ request: RouteRequest, _ row: KernelRoute) -> Bool {
        row.prefix == request.prefix && row.isScoped == request.scoped
            && (!request.scoped || row.interfaceIndex == request.interfaceIndex)
    }

    static func observe(_ request: RouteRequest, in rows: [KernelRoute]) -> ProtectionRouteObservation {
        let keyed = rows.filter { atKey(request, $0) }
        guard let row = keyed.first else { return .absent }
        guard keyed.count == 1, row.flags & semanticFlags == expectedFlags(request),
              request.interfaceIndex == 0 || row.interfaceIndex == request.interfaceIndex else { return .foreign }
        switch (request.gateway, row.gateway) {
        case let (.link(expected), .link(actual)) where expected == actual: return .matching
        case let (.address(expected, expectedScope), .address(actual, actualScope))
            where expected == actual && expectedScope == actualScope: return .matching
        default: return .foreign
        }
    }
}

/// Guarded removal of one engine's protection routes. Every journal change
/// is committed before the kernel call it covers; a route is pruned only
/// after a fresh complete dump proves its key empty. Only an `applied`
/// record whose route still matches may be deleted. An `intent` or
/// `removing` record is ambiguous whoever calls (a crash may have followed
/// the add or delete, and a matching route may be a replacement), so it is
/// pruned when absent and otherwise held. A `changing` record (a re-point
/// that did not finish) names both identities the helper wrote at the key:
/// pruned when absent, deleted through the same guarded path when exactly
/// one row stands there matching either identity exactly, held otherwise.
/// Callers run this only once every tunnel route that may cover the record
/// is proven gone (the release barrier). The list is validated as the
/// journal would validate it before any kernel call; an operational error
/// (an unreadable dump, a route that changed after `removing` was committed,
/// a refused delete, a failed commit) stops the run with the committed list.
enum ProtectionCleanup {
    typealias Route = LeaseJournalSnapshot.ProtectionRoute

    enum Hold: Equatable, Sendable {
        /// An `intent` or `removing` record with something at its key.
        case ambiguous
        /// An `applied` record whose key holds a route the helper did not
        /// write, or a `changing` record whose key holds anything but exactly
        /// one row matching one of its two identities.
        case foreign
        /// A dump could not be read or parsed, or the route changed between
        /// journaling `removing` and the delete.
        case unobservable
        /// The kernel refused the delete, or the key was not empty after it.
        case notRemoved
        /// A journal write did not commit; nothing further was attempted.
        case notPersisted
        /// The list fails journal validation; nothing was attempted.
        case invalid
        /// Not reached: an earlier route's operational error stopped the run.
        case notAttempted
    }

    struct Outcome: Equatable, Sendable {
        /// The last committed list.
        let remaining: [Route]
        /// Why each remaining route was kept, by its journal key.
        let holds: [String: Hold]
        var isClean: Bool { remaining.isEmpty }
    }

    /// `persist` commits the whole list for the engine and returns whether it
    /// committed.
    static func run(_ routes: [Route], table: any RouteTable, persist: ([Route]) -> Bool) -> Outcome {
        var committed = routes
        var holds: [String: Hold] = [:]
        func commit(_ next: [Route]) -> Bool {
            guard persist(next) else { return false }
            committed = next
            return true
        }
        func observe(_ request: RouteRequest) -> ProtectionRouteObservation? {
            observe([request])?.first
        }
        /// Several identities at one key, from one dump.
        func observe(_ requests: [RouteRequest]) -> [ProtectionRouteObservation]? {
            guard let family = requests.first?.prefix.address.family, let rows = try? table.routes(of: family) else { return nil }
            return requests.map { ProtectionRouteMatcher.observe($0, in: rows) }
        }
        func stop(_ key: String, _ reason: Hold) -> Outcome {
            holds[key] = reason
            for route in committed where holds[route.key] == nil { holds[route.key] = .notAttempted }
            return Outcome(remaining: committed, holds: holds)
        }
        let requests = routes.map(\.request)
        guard (try? LeaseJournalCodec.validateNetwork(.init(protectionRoutes: routes))) != nil, !requests.contains(nil) else {
            return Outcome(remaining: routes, holds: Dictionary(routes.map { ($0.key, Hold.invalid) }, uniquingKeysWith: { first, _ in first }))
        }
        for route in routes {
            let key = route.key
            // Validated above: a `changing` record has both identities.
            let identities = route.writtenRequests
            guard let seen = observe(identities) else { return stop(key, .unobservable) }
            // Both identities share the key: absent for one is absent for both.
            if seen[0] == .absent {
                guard commit(committed.filter { $0.key != key }) else { return stop(key, .notPersisted) }
                continue
            }
            let request: RouteRequest
            let removing: Route
            switch route.phase {
            case .intent, .removing:
                holds[key] = .ambiguous
                continue
            case .applied:
                guard seen[0] == .matching else { holds[key] = .foreign; continue }
                request = identities[0]
                removing = route.settled(.removing)
            case .changing:
                // Either identity was written by the helper: the target, or
                // the previous one last verified as applied.
                guard let index = seen.firstIndex(of: .matching), let identity = index == 0 ? route : route.previous else {
                    holds[key] = .foreign
                    continue
                }
                request = identities[index]
                removing = identity.settled(.removing)
            }
            guard commit(committed.map { $0.key == key ? removing : $0 }) else { return stop(key, .notPersisted) }
            guard observe(request) == .matching else { return stop(key, .unobservable) }
            do { try table.delete(request) } catch RouteTableError.notFound {} catch {
                return stop(key, .notRemoved)
            }
            guard let after = observe(request) else { return stop(key, .unobservable) }
            guard after == .absent else { return stop(key, .notRemoved) }
            guard commit(committed.filter { $0.key != key }) else { return stop(key, .notPersisted) }
        }
        return Outcome(remaining: committed, holds: holds)
    }

    /// The same guarded removal for the records of `routes` whose key is in
    /// `keys`; the others are kept as they are, in place. `persist` still
    /// commits the engine's whole list. The outcome describes the subset.
    static func run(_ routes: [Route], keys: Set<String>, table: any RouteTable, persist: ([Route]) -> Bool) -> Outcome {
        run(routes.filter { keys.contains($0.key) }, table: table) { next in
            let byKey = Dictionary(next.map { ($0.key, $0) }, uniquingKeysWith: { first, _ in first })
            return persist(routes.compactMap { keys.contains($0.key) ? byKey[$0.key] : $0 })
        }
    }
}

import PrivilegedIPC
import VPNCore

/// Route slice S3: the single-lease route plan. Pure: every system read is
/// done by the caller and passed in, an unknown read as nil, distinct from a
/// known empty one. Nothing here touches the kernel; S4 executes the plan
/// after freshly validating the underlying routes it names.
enum RouteSlicePlan {
    static let maximumTunnelRoutes = 512
    static let maximumKernelRoutes = 16_384
    static let preprocessingWorkLimit = 200_000
    static let operationLimit = 4_000_000
    /// Fixed context bounds, checked before any scan.
    static let maximumJournaledProtections = LeaseJournalSnapshot.maximumLeases * LeaseJournalSnapshot.maximumProtectionRoutesPerEngine
    static let maximumHelperTunnels = 64
    static let maximumHelperTunnelHosts = 128
    static let maximumLocalNetworks = 256
    static let maximumSystemResolvers = 64

    enum Refusal: Error, Equatable, Sendable {
        case localNetworksUnknown, resolversUnknown, routesUnknown
        /// The engine truncated a split include or exclude list: a dropped
        /// exclude could send excluded traffic into the tunnel. DNS and
        /// search-domain overflow never refuse routes.
        case metadataOverflow
        /// The caller's tunnel facts are inconsistent (for example the
        /// lease's own addresses are missing from the helper's host list).
        case invalidInput
        /// More protections than one engine record may journal.
        case tooManyProtections
        /// An input or computation bound was exceeded.
        case limitExceeded
    }

    enum SkipReason: Equatable, Sendable {
        case requiresFullTunnel, specialPurpose, excluded, localNetwork, familyUnavailable
        /// Covers the gateway or a system resolver that cannot be protected,
        /// or this Mac's router (`routerCapturing`).
        case unprotectable
        /// Beyond `maximumTunnelRoutes`.
        case overCap
    }

    struct Skipped: Equatable, Sendable {
        let prefix: IPPrefix
        let reason: SkipReason
    }

    struct Input: Sendable {
        let leaseID: LeaseID
        let metadata: EngineNetworkMetadata
        /// The ranges the user leaves out, fixed when the attempt started.
        /// Kept apart from the gateway's own facts in `metadata`, and without
        /// a default: no plan may forget them.
        let leftOutRoutes: [IPPrefix]
        /// The ranges the user adds, by the same rules.
        let addedRoutes: [IPPrefix]

        /// What to route: what the gateway reported, then what the user adds
        /// to it. A range in both counts once.
        var includes: [IPPrefix] {
            let reported = metadata.ipv4SplitInclude + metadata.ipv6SplitInclude
            return reported + addedRoutes.filter { !reported.contains($0) }
        }
        /// Routes a local network took out of the attempt: never planned again.
        var withheld: Set<IPPrefix> = []
        let tunnelIndex: UInt32
        /// Every helper tunnel, including retained or stale ones; contains
        /// `tunnelIndex`.
        let helperTunnelInterfaces: Set<UInt32>
        /// Every helper tunnel host address, this lease's included.
        let helperTunnelHosts: [IPAddressLiteral]
        let localNetworks: [IPPrefix]?
        let systemResolvers: [IPAddressLiteral]?
        /// Both families in one array, so snapshot-local IDs never collide.
        let kernelRoutes: [KernelRoute]?
        /// Every journaled protection route of every engine. A kernel row
        /// matching one is excluded from the underlying table; that is a
        /// conservative exclusion, never an ownership claim.
        let journaledProtections: [LeaseJournalSnapshot.ProtectionRoute]
        /// The other live leases and what they hold (M2). Nil plans this
        /// lease alone, exactly as the single-lease slice does.
        var crossLease: CrossLeaseContext? = nil
    }

    struct Plan: Equatable, Sendable {
        enum Outcome: Equatable, Sendable {
            /// The gateway reported no split includes and the user adds none.
            case noSplitRoutes
            /// Includes were received; `tunnelRoutes` may still be empty when
            /// every prefix was skipped.
            case planned
        }
        let outcome: Outcome
        /// Interface routes through the tunnel, unscoped, in input order.
        let tunnelRoutes: [RouteRequest]
        /// Host protections to install first, as `intent` records.
        let protections: [LeaseJournalSnapshot.ProtectionRoute]
        /// Protected addresses whose existing foreign host route is reused,
        /// never acquired or mutated.
        let reusedHostRoutes: [IPAddressLiteral]
        let skipped: [Skipped]
        let dnsServersNotApplied: Int
        let dnsDomainsNotApplied: Int
        /// Present when the input carried a cross-lease context and split
        /// includes (a `noSplitRoutes` plan has none).
        var crossLease: CrossLeasePlan? = nil

        /// The exact routes left out because a local network holds them.
        var localRanges: Set<IPPrefix> { Set(skipped.filter { $0.reason == .localNetwork }.map(\.prefix)) }
    }

    /// `helperRouteLimit` applies only with a cross-lease context: a connect
    /// beyond the helper-wide bound is refused; a takeover skips instead.
    static func make(_ input: Input, maximumTunnelRoutes cap: Int = maximumTunnelRoutes,
                     operationLimit: Int = operationLimit,
                     helperRouteLimit: HelperRouteLimit = .refuse) throws(Refusal) -> Plan {
        guard (0...maximumTunnelRoutes).contains(cap), operationLimit >= 0 else { throw .invalidInput }
        let metadata = input.metadata
        guard !metadata.overflow.contains(.routePrefixes) else { throw .metadataOverflow }
        let (dnsServers, dnsDomains) = dnsNotApplied(metadata)
        let includes = input.includes
        guard !includes.isEmpty else {
            return Plan(outcome: .noSplitRoutes, tunnelRoutes: [], protections: [], reusedHostRoutes: [], skipped: [],
                        dnsServersNotApplied: dnsServers, dnsDomainsNotApplied: dnsDomains)
        }
        guard let localNetworks = input.localNetworks else { throw .localNetworksUnknown }
        guard let resolvers = input.systemResolvers else { throw .resolversUnknown }
        guard let kernelRoutes = input.kernelRoutes else { throw .routesUnknown }
        guard kernelRoutes.count <= maximumKernelRoutes, input.journaledProtections.count <= maximumJournaledProtections,
              input.helperTunnelInterfaces.count <= maximumHelperTunnels, input.helperTunnelHosts.count <= maximumHelperTunnelHosts,
              localNetworks.count <= maximumLocalNetworks, resolvers.count <= maximumSystemResolvers else { throw .limitExceeded }
        let ownHosts = [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 }
        let validIndex = 1...UInt32(UInt16.max)
        guard validIndex.contains(input.tunnelIndex), input.helperTunnelInterfaces.allSatisfy(validIndex.contains),
              input.helperTunnelInterfaces.contains(input.tunnelIndex),
              ownHosts.allSatisfy(input.helperTunnelHosts.contains) else { throw .invalidInput }
        if let context = input.crossLease { try context.validate(for: input) }
        let requests = try journaledRequests(input.journaledProtections)

        // 1. Preprocessing: families, broad, special, excludes, tunnel hosts, LAN.
        let decisions: [RoutePreprocessing.Decision]
        do {
            decisions = try RoutePreprocessing.preprocess(
                includes: includes, excludes: LeftOutRoutes.excludes(metadata, leftOut: input.leftOutRoutes),
                families: .init(ipv4: metadata.ipv4 != nil, ipv6: metadata.ipv6 != nil),
                tunnelHosts: input.helperTunnelHosts, localNetworks: localNetworks, workLimit: preprocessingWorkLimit)
        } catch { throw .limitExceeded }
        var skipped: [Skipped] = []
        var candidates: [IPPrefix] = []
        var seen: Set<IPPrefix> = []
        for decision in decisions {
            for skip in decision.skipped { skipped.append(Skipped(prefix: skip.prefix, reason: reason(skip.reason))) }
            // Different includes can leave identical fragments: keep the first.
            for route in decision.routes where !input.withheld.contains(route) && seen.insert(route).inserted { candidates.append(route) }
        }
        /// Cutting a range out of a wide route makes several, which can push
        /// routes the user kept over the cap. Dropping those would send their
        /// addresses outside the VPN, so a plan with user ranges is refused
        /// when anything is over the cap. The same goes for added routes,
        /// which could themselves be the ones dropped, also when the gateway
        /// reported the same range.
        func checked(_ plan: Plan) throws(Refusal) -> Plan {
            guard input.leftOutRoutes.isEmpty && input.addedRoutes.isEmpty || !plan.skipped.contains(where: { $0.reason == .overCap }) else { throw .limitExceeded }
            return plan
        }

        // 2. Protection of the gateway and covered system resolvers.
        let rows = KernelRouteSnapshot.routes(kernelRoutes)
        // Matching and both evaluations share one operation budget.
        var budget: ProtectedRouteModel.OperationBudget
        do { budget = try .init(limit: operationLimit) } catch { throw .invalidInput }
        let owned = try helperOwnedRowIDs(kernelRoutes, rows: rows, requests: requests, budget: &budget)
        let physical = rows.filter { !owned.contains($0.id) && !input.helperTunnelInterfaces.contains($0.interfaceIndex ?? 0) }
        let capturing = Set(routerCapturing(candidates, rows: physical))
        skipped += candidates.filter(capturing.contains).map { Skipped(prefix: $0, reason: .unprotectable) }
        candidates.removeAll(where: capturing.contains)
        if let context = input.crossLease {
            return try checked(crossLeasePlan(
                input, context: context, candidates: candidates, skipped: skipped,
                facts: .init(kernelRoutes: kernelRoutes, rows: rows, owned: owned, resolvers: resolvers),
                cap: cap, helperRouteLimit: helperRouteLimit, budget: &budget))
        }
        let snapshot = ProtectedRouteModel.Snapshot(
            routes: rows, helperOwnedRouteIDs: owned, helperTunnelInterfaces: input.helperTunnelInterfaces,
            gateways: [.init(leaseID: input.leaseID, address: metadata.gatewayAddress)], systemResolvers: resolvers)
        let inputLimit = rows.count + owned.count + input.helperTunnelInterfaces.count + resolvers.count + candidates.count + 1
        func evaluate(_ prefixes: [IPPrefix]) throws(Refusal) -> ProtectedRouteModel.Result {
            do {
                return try ProtectedRouteModel.evaluate(prefixes.map { .init(leaseID: input.leaseID, prefix: $0) }, snapshot: snapshot,
                                                        inputLimit: inputLimit, budget: &budget)
            } catch { throw .limitExceeded }
        }
        let first = try evaluate(candidates)
        for candidate in first.unprotectable { skipped.append(Skipped(prefix: candidate.prefix, reason: .unprotectable)) }
        let survivors = first.routes.map(\.prefix)
        let capped = Array(survivors.prefix(cap))
        for prefix in survivors.dropFirst(cap) { skipped.append(Skipped(prefix: prefix, reason: .overCap)) }
        // Protections only for what will actually be installed.
        let final = try evaluate(capped)
        guard final.routes.map(\.prefix) == capped, final.unprotectable.isEmpty else { throw .invalidInput }

        var protections: [LeaseJournalSnapshot.ProtectionRoute] = []
        var reused: [IPAddressLiteral] = []
        for protection in final.protections {
            if protection.reusesForeignHost { reused.append(protection.address); continue }
            protections.append(try record(protection))
        }
        do { try LeaseJournalCodec.validateNetwork(.init(protectionRoutes: protections)) } catch {
            throw protections.count > LeaseJournalSnapshot.maximumProtectionRoutesPerEngine ? .tooManyProtections : .invalidInput
        }
        let tunnelRoutes = capped.map { RouteRequest(prefix: $0, gateway: .link(index: input.tunnelIndex), interfaceIndex: input.tunnelIndex, scoped: false) }
        return try checked(Plan(outcome: .planned, tunnelRoutes: tunnelRoutes, protections: protections, reusedHostRoutes: reused, skipped: skipped,
                                dnsServersNotApplied: dnsServers, dnsDomainsNotApplied: dnsDomains))
    }

    /// The candidates that would take the way to this Mac's router into the
    /// tunnel. One covering the router is safe only when a more specific
    /// on-link route to it stands on the default route's own interface: the
    /// local network's, or the system's host route. A learned neighbour entry
    /// can expire, so it proves nothing. A candidate with exactly the key of
    /// that route is left to the add, which refuses it as foreign.
    /// `rows` holds none of the helper's; at most one unscoped default route
    /// exists per family, so the scan is not charged.
    static func routerCapturing(_ candidates: [IPPrefix], rows: [ProtectedRouteModel.Route]) -> [IPPrefix] {
        let unscoped = rows.filter { $0.scope == nil && $0.nextHop != .link }
        let routers = unscoped.compactMap { row -> (address: IPAddressLiteral, interface: UInt32?)? in
            guard row.prefix.length == 0, case .address(let address) = row.nextHop else { return nil }
            return (address, row.interfaceIndex)
        }
        return candidates.filter { candidate in
            routers.contains { router in
                guard RoutePrefixArithmetic.contains(candidate, address: router.address) else { return false }
                let covering = unscoped.filter { RoutePrefixArithmetic.contains($0.prefix, address: router.address) }
                let length = covering.map(\.prefix.length).max() ?? 0
                return length < candidate.length || !covering.allSatisfy {
                    $0.prefix.length < length || ($0.onLink && $0.state == .forwarding && $0.interfaceIndex == router.interface)
                }
            }
        }
    }

    /// Each journaled record as the journal would validate it (one record at
    /// a time, so one engine's bound is not applied to the whole list).
    static func journaledRequests(_ journaled: [LeaseJournalSnapshot.ProtectionRoute]) throws(Refusal) -> [RouteRequest] {
        var requests: [RouteRequest] = []
        for protection in journaled {
            guard (try? LeaseJournalCodec.validateNetwork(.init(protectionRoutes: [protection]))) != nil,
                  protection.request != nil else { throw .invalidInput }
            // A re-point that did not finish: either identity is the helper's.
            requests += protection.writtenRequests
        }
        return requests
    }

    /// Snapshot IDs of kernel rows matching a journaled protection, charged
    /// one operation per row and record compared.
    static func helperOwnedRowIDs(_ kernelRoutes: [KernelRoute], rows: [ProtectedRouteModel.Route], requests: [RouteRequest],
                                  budget: inout ProtectedRouteModel.OperationBudget) throws(Refusal) -> Set<UInt64> {
        var owned: Set<UInt64> = []
        for (index, row) in kernelRoutes.enumerated() {
            for request in requests {
                do { try budget.consume() } catch { throw .limitExceeded }
                if ProtectionRouteMatcher.observe(request, in: [row]) == .matching { owned.insert(rows[index].id); break }
            }
        }
        return owned
    }

    /// The pushed DNS values this slice does not apply: servers, and split
    /// domains plus the default domain.
    static func dnsNotApplied(_ metadata: EngineNetworkMetadata) -> (servers: Int, domains: Int) {
        (metadata.dnsServers.count, metadata.splitDNSDomains.count + (metadata.defaultDomain == nil ? 0 : 1))
    }

    /// An unscoped host route to the protected address over its selected
    /// underlying route, so it wins over the tunnel's routes globally.
    static func record(_ protection: ProtectedRouteModel.Protection) throws(Refusal) -> LeaseJournalSnapshot.ProtectionRoute {
        let underlying = protection.underlying
        guard let interface = underlying.interfaceIndex, interface != 0 else { throw .invalidInput }
        let host = "\(protection.address.rawValue)/\(protection.address.bitWidth)"
        switch underlying.nextHop {
        case .address(let gateway):
            let linkLocal = gateway.family == .ipv6 && gateway.bytes.count == 16 && gateway.bytes[0] == 0xfe && gateway.bytes[1] & 0xc0 == 0x80
            return .init(destination: host, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil,
                         gatewayScope: linkLocal ? interface : 0, interfaceIndex: interface, scoped: false, phase: .intent)
        case .link, .interface:
            return .init(destination: host, gatewayKind: .link, gateway: nil, gatewayIndex: interface, gatewayScope: 0,
                         interfaceIndex: interface, scoped: false, phase: .intent)
        }
    }

    private static func reason(_ reason: RoutePreprocessing.SkipReason) -> SkipReason {
        switch reason {
        case .requiresFullTunnel: .requiresFullTunnel
        case .specialPurpose: .specialPurpose
        case .excluded: .excluded
        case .localNetwork: .localNetwork
        case .familyUnavailable: .familyUnavailable
        }
    }
}

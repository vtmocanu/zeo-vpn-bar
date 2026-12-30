import PrivilegedIPC
import VPNCore

/// Provisional whole-request calculations, never installed ownership or an OS
/// transaction. Callers supply chosen policy values and complete snapshots.
enum RequestedNetworkComposition {
    static let maximumLeases = 128
    static let maximumPrefixWork = 4_096
    static let maximumLeaseRoutes = 512
    static let maximumGlobalRoutes = 2_048

    enum Failure: Error, Equatable {
        case invalidLimit, inputLimitExceeded, invalidSnapshot, duplicateLease, invalidInterface
    }

    enum RequestFailure: Error, Equatable {
        case prefixWorkLimitExceeded, operationLimitExceeded, tooManySearchDomains
        case invalidServers(DNSCandidateSelection.Failure)
        case leaseRouteLimitExceeded(LeaseID), globalRouteLimitExceeded
    }

    struct Request: Sendable {
        let leaseID: LeaseID
        let interfaceIndex: UInt32
        let families: RoutePreprocessing.Families
        let includes: [IPPrefix]
        let excludes: [IPPrefix]
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
        let searchDomains: [DNSDomain]
    }

    struct Context: Sendable {
        let network: ProtectedRouteModel.Snapshot
        let localNetworks: [IPPrefix]
        /// Complete host table for every helper tunnel, supplied independently
        /// of which requested policies ultimately succeed.
        let tunnelHosts: [IPAddressLiteral]
    }

    enum RouteReason: Equatable, Sendable {
        case policy(RoutePreprocessing.SkipReason), foreignRoute
        case ownedByOtherProfile(LeaseID), unprotectable
    }

    struct RouteSkip: Equatable, Sendable {
        let prefix: IPPrefix
        let reason: RouteReason
    }

    enum DomainReason: Equatable, Sendable {
        case policy(RequestedPolicyClaims.DomainReason), serversUnreachable, noMatchDomains
    }

    struct DomainSkip: Equatable, Sendable {
        let domain: DNSDomain
        let reason: DomainReason
    }

    struct Lease: Equatable, Sendable {
        let leaseID: LeaseID
        let baseRoutes: [IPPrefix]
        let dnsHostRoutes: [IPPrefix]
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
        let searchDomains: [DNSDomain]
        let routeSkips: [RouteSkip]
        let domainSkips: [DomainSkip]
        /// Separate from match-domain skips: explicit search suffixes never
        /// acquire match ownership or silently become a global DNS policy.
        let searchDomainSkips: [DomainSkip]
        let locallyRejectedServers: [DNSCandidateSelection.Rejected]
        let unreachableServers: [IPAddressLiteral]
    }

    struct Plan: Equatable, Sendable {
        let leases: [Lease]
        let protections: [ProtectedRouteModel.Protection]
        let nested: [RequestedPolicyClaims.Nested]
    }

    struct Failed: Equatable, Sendable {
        let leaseID: LeaseID
        let requestIndex: Int
        let reason: RequestFailure
    }

    struct Result: Equatable, Sendable {
        let plan: Plan
        let failure: Failed?
        let notEvaluatedFrom: Int?
    }

    private struct Prepared {
        let request: Request
        let routes: [IPPrefix]
        let skips: [RouteSkip]
        let dns: DNSCandidateSelection.Result
        let canRequestHosts: Bool
    }

    /// The input bound covers all raw arrays/sets before derived allocation.
    /// Each lease is preprocessed once, with its own prefix budget and static
    /// host reservations. Global passes share one operation allowance; bounded
    /// LAN scans are conservatively prepaid at 4,096 * LAN rows per lease with
    /// includes. Other composition/lookup comparisons are charged as executed.
    /// A failure at k returns the STORED k-1 plan, never a recomputed substitute.
    /// Caller-contract errors (limits, identifiers, interfaces, snapshot/model
    /// input errors) throw for the whole call. RequestFailure is attributed to
    /// the evaluated lease and returned with the completed prefix and cursor.
    static func compose(_ requests: [Request], context: Context, inputLimit: Int, operationLimit: Int) throws -> Result {
        guard inputLimit >= 0, operationLimit >= 0 else { throw Failure.invalidLimit }
        var remaining = inputLimit
        func chargeInput(_ count: Int) throws {
            guard count <= remaining else { throw Failure.inputLimitExceeded }
            remaining -= count
        }
        guard requests.count <= maximumLeases else { throw Failure.inputLimitExceeded }
        for count in [requests.count, context.network.routes.count, context.network.helperOwnedRouteIDs.count,
                      context.network.helperTunnelInterfaces.count, context.network.gateways.count,
                      context.network.systemResolvers.count, context.localNetworks.count, context.tunnelHosts.count] {
            try chargeInput(count)
        }
        for request in requests {
            for count in [request.includes.count, request.excludes.count, request.servers.count,
                          request.domains.count, request.searchDomains.count] { try chargeInput(count) }
        }
        var identifiers: Set<LeaseID> = []
        var interfaces = context.network.helperTunnelInterfaces
        var requestInterfaces: Set<UInt32> = []
        for request in requests {
            guard identifiers.insert(request.leaseID).inserted else { throw Failure.duplicateLease }
            guard request.interfaceIndex > 0, requestInterfaces.insert(request.interfaceIndex).inserted else {
                throw Failure.invalidInterface
            }
            interfaces.insert(request.interfaceIndex)
        }
        guard !interfaces.contains(0), Set(context.network.routes.map(\.id)).count == context.network.routes.count,
              Set(context.network.gateways.map(\.leaseID)).count == context.network.gateways.count,
              identifiers.union(context.network.gateways.map(\.leaseID)).count <= maximumLeases
        else { throw Failure.invalidSnapshot }
        var operations = try ProtectedRouteModel.OperationBudget(limit: operationLimit)
        var prepared: [Prepared] = []
        var completed = Plan(leases: [], protections: [], nested: [])
        for (index, request) in requests.enumerated() {
            do {
                prepared.append(try prepare(request, context: context, inputLimit: inputLimit, operations: &operations))
                let candidate = try combine(prepared, context: context, interfaces: interfaces,
                    inputLimit: inputLimit, operations: &operations)
                completed = candidate
            } catch let reason as RequestFailure {
                return Result(plan: completed, failure: Failed(leaseID: request.leaseID, requestIndex: index, reason: reason),
                    notEvaluatedFrom: index + 1 < requests.count ? index + 1 : nil)
            } catch ProtectedRouteModel.Failure.operationLimitExceeded {
                return Result(plan: completed, failure: Failed(leaseID: request.leaseID, requestIndex: index,
                    reason: .operationLimitExceeded), notEvaluatedFrom: index + 1 < requests.count ? index + 1 : nil)
            }
        }
        return Result(plan: completed, failure: nil, notEvaluatedFrom: nil)
    }

    private static func prepare(_ request: Request, context: Context, inputLimit: Int,
                                operations: inout ProtectedRouteModel.OperationBudget) throws -> Prepared {
        try operations.consume()
        guard request.searchDomains.count <= RequestedPolicyClaims.maximumSearchDomains else { throw RequestFailure.tooManySearchDomains }
        if !request.includes.isEmpty {
            guard context.localNetworks.count <= operations.remaining / maximumPrefixWork else {
                throw RequestFailure.operationLimitExceeded
            }
            try operations.consume(context.localNetworks.count * maximumPrefixWork)
        }
        var budget = try RoutePrefixArithmetic.WorkBudget(limit: maximumPrefixWork)
        do {
            let decisions = try RoutePreprocessing.preprocess(includes: request.includes, excludes: request.excludes,
                families: request.families, tunnelHosts: context.tunnelHosts, localNetworks: context.localNetworks, budget: &budget)
            let routes = decisions.flatMap(\.routes)
            let dns: DNSCandidateSelection.Result
            do {
                dns = try DNSCandidateSelection.select(servers: request.servers, families: request.families,
                    systemResolvers: context.network.systemResolvers, excludes: request.excludes,
                    localNetworks: context.localNetworks, inputLimit: inputLimit)
            } catch let reason as DNSCandidateSelection.Failure { throw RequestFailure.invalidServers(reason) }
            try budget.consume(dns.candidates.count)
            var reserved: Set<IPAddressLiteral> = []
            for gateway in context.network.gateways {
                try operations.consume()
                if gateway.leaseID == request.leaseID { reserved.insert(gateway.address) }
            }
            for resolver in context.network.systemResolvers.prefix(8) {
                for route in routes {
                    try operations.consume()
                    if RoutePrefixArithmetic.contains(route, address: resolver) { reserved.insert(resolver); break }
                }
            }
            try budget.consume(reserved.count)
            var canRequestHosts = false
            for domain in request.domains {
                try operations.consume()
                if RequestedPolicyClaims.specialDomainReason(domain) == nil { canRequestHosts = true }
            }
            return Prepared(request: request, routes: routes,
                skips: decisions.flatMap(\.skipped).map { RouteSkip(prefix: $0.prefix, reason: .policy($0.reason)) },
                dns: dns, canRequestHosts: canRequestHosts)
        } catch RoutePrefixArithmetic.Failure.workLimitExceeded { throw RequestFailure.prefixWorkLimitExceeded }
    }

    private static func claims(_ requests: [RequestedPolicyClaims.Request],
                               operations: inout ProtectedRouteModel.OperationBudget) throws -> RequestedPolicyClaims.Result {
        let result = try RequestedPolicyClaims.resolveMetered(requests, operationLimit: operations.remaining)
        try operations.consume(operations.remaining - result.remainingOperations)
        if let failure = result.result.failure {
            if failure.reason == .tooManySearchDomains { throw RequestFailure.tooManySearchDomains }
            throw RequestFailure.operationLimitExceeded
        }
        return result.result
    }

    private static func combine(_ prepared: [Prepared], context: Context, interfaces: Set<UInt32>, inputLimit: Int,
                                operations: inout ProtectedRouteModel.OperationBudget) throws -> Plan {
        var foreign: [ProtectedRouteModel.Route] = []
        for row in context.network.routes {
            try operations.consume()
            if row.scope == nil && !context.network.helperOwnedRouteIDs.contains(row.id)
                && !interfaces.contains(row.interfaceIndex ?? 0) { foreign.append(row) }
        }
        let foreignKeys = Set(foreign.map(\.prefix))
        var skips = prepared.map(\.skips)
        var baseRequests: [RequestedPolicyClaims.Request] = []
        for (index, item) in prepared.enumerated() {
            var routes: [IPPrefix] = []
            for prefix in item.routes {
                try operations.consume()
                if foreignKeys.contains(prefix) { skips[index].append(RouteSkip(prefix: prefix, reason: .foreignRoute)) }
                else { routes.append(prefix) }
            }
            baseRequests.append(.init(leaseID: item.request.leaseID, routes: routes, domains: [], searchDomains: []))
        }
        let base = try claims(baseRequests, operations: &operations)
        var candidates: [ProtectedRouteModel.Candidate] = []
        for (index, selection) in base.selections.enumerated() {
            skips[index] += selection.routeConflicts.map { RouteSkip(prefix: $0.prefix, reason: .ownedByOtherProfile($0.earlierLease)) }
            candidates += selection.routes.map { .init(leaseID: selection.leaseID, prefix: $0) }
        }
        // Dependencies remain live even when their policy request is pending or
        // fails. Never turn a later gateway into an earlier DNS host fallback.
        let gateways = context.network.gateways
        try operations.consume(context.network.gateways.count)
        let snapshot = ProtectedRouteModel.Snapshot(routes: context.network.routes,
            helperOwnedRouteIDs: context.network.helperOwnedRouteIDs, helperTunnelInterfaces: interfaces,
            gateways: gateways, systemResolvers: context.network.systemResolvers)
        // Derived fragments are bounded by the per-lease prefix work, not by
        // the raw snapshot-input allowance already enforced at entry.
        let (phaseLimit, overflow) = inputLimit.addingReportingOverflow(candidates.count + interfaces.count)
        let protection = try ProtectedRouteModel.evaluate(candidates, snapshot: snapshot,
            inputLimit: overflow ? Int.max : phaseLimit, budget: &operations)
        var survivors: [LeaseID: [IPPrefix]] = [:]
        for candidate in protection.routes { survivors[candidate.leaseID, default: []].append(candidate.prefix) }
        for candidate in protection.unprotectable {
            let index = try indexOf(candidate.leaseID, prepared: prepared, operations: &operations)
            skips[index].append(RouteSkip(prefix: candidate.prefix, reason: .unprotectable))
        }
        let localTunnelHosts = Set(context.tunnelHosts)
        let protectedAddresses = Set(gateways.map(\.address)).union(context.network.systemResolvers).union(localTunnelHosts)
        var hostProposals: [LeaseID: [IPPrefix]] = [:]
        for item in prepared where item.canRequestHosts {
            for server in item.dns.candidates {
                try operations.consume()
                guard !protectedAddresses.contains(server) else { continue }
                let effective = try lookup(server, routes: protection.routes, protections: protection.protections,
                    foreign: foreign, operations: &operations)
                let eligible: Bool
                switch effective {
                case .absent: eligible = true
                case .foreign(let row):
                    if row.prefix.length == 0 {
                        eligible = try ProtectedRouteModel.lookup(server, routes: [row], budget: &operations) != nil
                    } else { eligible = false }
                default: eligible = false
                }
                if eligible {
                    try operations.consume()
                    let host = try RoutePrefixArithmetic.prefix(bytes: server.bytes, length: Int(server.bitWidth), family: server.family)
                    hostProposals[item.request.leaseID, default: []].append(host)
                }
            }
        }
        let combined = try claims(prepared.map { item in
            .init(leaseID: item.request.leaseID, routes: (survivors[item.request.leaseID] ?? []) + (hostProposals[item.request.leaseID] ?? []),
                domains: [], searchDomains: [])
        }, operations: &operations)
        let finalRoutes = combined.selections.flatMap { selection in
            selection.routes.map { ProtectedRouteModel.Candidate(leaseID: selection.leaseID, prefix: $0) }
        }
        let ownedProtections = protection.protections.filter { !$0.reusesForeignHost }.count
        guard finalRoutes.count + ownedProtections <= maximumGlobalRoutes else { throw RequestFailure.globalRouteLimitExceeded }
        var usable: [[IPAddressLiteral]] = []
        for item in prepared {
            var servers: [IPAddressLiteral] = []
            for server in item.dns.candidates {
                try operations.consume()
                guard !localTunnelHosts.contains(server) else { continue }
                if try lookup(server, routes: finalRoutes, protections: protection.protections,
                    foreign: foreign, operations: &operations) == .tunnel(item.request.leaseID) { servers.append(server) }
            }
            usable.append(servers)
        }
        let domains = try claims(prepared.enumerated().map { index, item in
            .init(leaseID: item.request.leaseID, routes: [], domains: usable[index].isEmpty ? [] : item.request.domains,
                searchDomains: item.request.searchDomains)
        }, operations: &operations)
        var leases: [Lease] = []
        for (index, item) in prepared.enumerated() {
            let selected = combined.selections[index]
            let hostSet = Set(hostProposals[item.request.leaseID] ?? [])
            let hosts = selected.routes.filter { hostSet.contains($0) }
            let baseRoutes = selected.routes.filter { !hostSet.contains($0) }
            try operations.consume(protection.protections.reduce(0) { $0 + $1.references.count + 1 })
            let references = protection.protections.filter { !$0.reusesForeignHost && $0.references.contains(item.request.leaseID) }.count
            guard selected.routes.count + references <= maximumLeaseRoutes else {
                throw RequestFailure.leaseRouteLimitExceeded(item.request.leaseID)
            }
            skips[index] += selected.routeConflicts.map { RouteSkip(prefix: $0.prefix, reason: .ownedByOtherProfile($0.earlierLease)) }
            var domainSkips = domains.selections[index].domainSkips.map { DomainSkip(domain: $0.domain, reason: .policy($0.reason)) }
            if usable[index].isEmpty {
                var seen: Set<DNSDomain> = []
                for domain in item.request.domains where seen.insert(domain).inserted {
                    try operations.consume()
                    let reason = RequestedPolicyClaims.specialDomainReason(domain).map { DomainReason.policy($0) } ?? .serversUnreachable
                    domainSkips.append(DomainSkip(domain: domain, reason: reason))
                }
            }
            var searchSkips: [DomainSkip] = []
            if domains.selections[index].domains.isEmpty {
                try operations.consume(domains.selections[index].searchDomains.count)
                let reason: DomainReason = usable[index].isEmpty ? .serversUnreachable : .noMatchDomains
                searchSkips = domains.selections[index].searchDomains.map { DomainSkip(domain: $0, reason: reason) }
            }
            leases.append(Lease(leaseID: item.request.leaseID, baseRoutes: baseRoutes, dnsHostRoutes: hosts,
                servers: usable[index], domains: domains.selections[index].domains,
                searchDomains: domains.selections[index].domains.isEmpty ? [] : domains.selections[index].searchDomains,
                routeSkips: skips[index], domainSkips: domainSkips, searchDomainSkips: searchSkips, locallyRejectedServers: item.dns.rejected,
                unreachableServers: item.dns.candidates.filter { !usable[index].contains($0) }))
        }
        return Plan(leases: leases, protections: protection.protections, nested: combined.nested + domains.nested)
    }

    private enum Effective: Equatable {
        case absent, unusable, tunnel(LeaseID), protection, foreign(ProtectedRouteModel.Route)
    }

    private static func lookup(_ address: IPAddressLiteral, routes: [ProtectedRouteModel.Candidate],
                               protections: [ProtectedRouteModel.Protection], foreign: [ProtectedRouteModel.Route],
                               operations: inout ProtectedRouteModel.OperationBudget) throws -> Effective {
        var best: Int = -1
        var result = Effective.absent
        func consider(_ prefix: IPPrefix, _ value: Effective) throws {
            try operations.consume()
            guard RoutePrefixArithmetic.contains(prefix, address: address) else { return }
            if Int(prefix.length) > best { best = Int(prefix.length); result = value }
            else if Int(prefix.length) == best { result = .unusable }
        }
        for route in routes { try consider(route.prefix, .tunnel(route.leaseID)) }
        for row in foreign { try consider(row.prefix, .foreign(row)) }
        for protection in protections where !protection.reusesForeignHost {
            try operations.consume()
            if protection.address == address {
                if Int(address.bitWidth) > best { best = Int(address.bitWidth); result = .protection }
                else if Int(address.bitWidth) == best { result = .unusable }
            }
        }
        return result
    }

    private static func indexOf(_ leaseID: LeaseID, prepared: [Prepared],
                                operations: inout ProtectedRouteModel.OperationBudget) throws -> Int {
        for (index, item) in prepared.enumerated() {
            try operations.consume()
            if item.request.leaseID == leaseID { return index }
        }
        throw Failure.invalidSnapshot
    }
}

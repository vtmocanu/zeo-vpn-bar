import PrivilegedIPC
import VPNCore

/// Logical requests only. Selected keys are not installed ownership, resolver
/// publication authority, or proof of server reachability. All types/reasons are
/// internal and provisional; lease order is supplied by the trusted caller.
enum RequestedPolicyClaims {
    static let maximumDomains = 64
    static let maximumSearchDomains = 8

    enum Failure: Error, Equatable, Sendable {
        case invalidOperationLimit, operationLimitExceeded, duplicateLease, tooManySearchDomains
    }

    struct Request: Sendable {
        let leaseID: LeaseID
        let routes: [IPPrefix]
        let domains: [DNSDomain]
        let searchDomains: [DNSDomain]
    }

    struct RouteConflict: Equatable, Sendable {
        let prefix: IPPrefix
        let earlierLease: LeaseID
    }

    enum DomainReason: Equatable, Sendable {
        case specialPurpose, requiresVPNWideDNS, tooMany, ownedByOtherProfile(LeaseID)
    }

    struct DomainSkip: Equatable, Sendable {
        let domain: DNSDomain
        let reason: DomainReason
    }

    struct Selection: Equatable, Sendable {
        let leaseID: LeaseID
        let routes: [IPPrefix]
        let domains: [DNSDomain]
        let searchDomains: [DNSDomain]
        let routeConflicts: [RouteConflict]
        let domainSkips: [DomainSkip]
    }

    enum Nested: Equatable, Sendable {
        case route(LeaseID, IPPrefix, LeaseID, IPPrefix)
        case domain(LeaseID, DNSDomain, LeaseID, DNSDomain)
    }

    struct LeaseFailure: Equatable, Sendable {
        let leaseID: LeaseID
        let requestIndex: Int
        let reason: Failure
    }

    struct Result: Equatable, Sendable {
        let selections: [Selection]
        let nested: [Nested]
        let failure: LeaseFailure?
        /// Index into the original input. Later requests were not inspected.
        let notEvaluatedFrom: Int?

        init(selections: [Selection], nested: [Nested], failure: LeaseFailure? = nil, notEvaluatedFrom: Int? = nil) {
            self.selections = selections
            self.nested = nested
            self.failure = failure
            self.notEvaluatedFrom = notEvaluatedFrom
        }
    }

    /// Exact duplicates within one lease are collapsed in first-input order.
    /// Earlier leases win identical requests; nested requests remain selected
    /// and only produce information. Recompute without a released lease for
    /// takeover; this says nothing about effective global routes/resolver choice.
    ///
    /// Request failure preserves the completed earlier prefix, drops all partial
    /// current-lease claims/info, and stops. Later input is explicitly unevaluated,
    /// not silently accepted. Stop rather than letting later requests claim past
    /// an unresolved earlier request or resetting a spent budget. The future
    /// caller handles the failed request separately and recomputes without it;
    /// lifecycle actions/error mapping do not belong in this pure helper.
    /// Duplicate evaluated lease IDs and a negative limit are caller errors
    /// that still throw for the whole call.
    ///
    /// The limit counts raw rows/values, all-pairs comparisons against earlier
    /// leases, and info records. It bounds quadratic relationship work, not the
    /// planner's 4,096-prefix budget. Stopping avoids an unbounded failure list.
    static func resolve(_ requests: [Request], operationLimit: Int) throws -> Result {
        try resolveMetered(requests, operationLimit: operationLimit).result
    }

    /// Lets composition retain one operation allowance across repeated phases.
    /// The existing resolve entry point and its failure isolation are unchanged.
    static func resolveMetered(_ requests: [Request], operationLimit: Int) throws -> (result: Result, remainingOperations: Int) {
        var budget = try OperationBudget(limit: operationLimit)
        var seenLeases: Set<LeaseID> = []
        var routeOwners: [IPPrefix: LeaseID] = [:]
        var domainOwners: [DNSDomain: LeaseID] = [:]
        var priorRoutes: [(LeaseID, RoutePrefixArithmetic.PreparedPrefix)] = []
        var priorDomains: [(LeaseID, DNSDomain)] = []
        var selections: [Selection] = []
        var nested: [Nested] = []
        for (index, request) in requests.enumerated() {
            guard seenLeases.insert(request.leaseID).inserted else { throw Failure.duplicateLease }
            let completedInfoCount = nested.count
            do {
                try budget.consume()
                guard request.searchDomains.count <= maximumSearchDomains else { throw Failure.tooManySearchDomains }
                try budget.consume(request.routes.count)
                try budget.consume(request.domains.count)
                try budget.consume(request.searchDomains.count)
                let earlierRoutes = priorRoutes
                let earlierLengths = earlierRoutes.map { $0.1.prefix.length }
                let earlierDomains = priorDomains
                var routes: [IPPrefix] = []
                var domains: [DNSDomain] = []
                var routeConflicts: [RouteConflict] = []
                var domainSkips: [DomainSkip] = []
                for prefix in unique(request.routes) {
                    if let owner = routeOwners[prefix] {
                        routeConflicts.append(RouteConflict(prefix: prefix, earlierLease: owner))
                        continue
                    }
                    let prepared = RoutePrefixArithmetic.PreparedPrefix(prefix)
                    // Preserve logical comparison charges. Distinct canonical
                    // equal-length prefixes cannot nest; identical keys already
                    // took the ownership branch. Avoid interval work for them.
                    if earlierRoutes.count > budget.remaining {
                        try budget.consume(budget.remaining)
                        throw Failure.operationLimitExceeded
                    }
                    try budget.consume(earlierRoutes.count)
                    for index in earlierRoutes.indices where earlierLengths[index] != prefix.length {
                        let (lease, previous) = earlierRoutes[index]
                        if previous.contains(prepared) || prepared.contains(previous) {
                            try budget.consume()
                            nested.append(.route(lease, previous.prefix, request.leaseID, prefix))
                        }
                    }
                    routeOwners[prefix] = request.leaseID
                    routes.append(prefix)
                    priorRoutes.append((request.leaseID, prepared))
                }
                for domain in unique(request.domains) {
                    if let reason = specialDomainReason(domain) {
                        domainSkips.append(DomainSkip(domain: domain, reason: reason))
                    } else if let owner = domainOwners[domain] {
                        domainSkips.append(DomainSkip(domain: domain, reason: .ownedByOtherProfile(owner)))
                    } else if domains.count == maximumDomains {
                        domainSkips.append(DomainSkip(domain: domain, reason: .tooMany))
                    } else {
                        for (lease, previous) in earlierDomains {
                            try budget.consume()
                            if domain.rawValue.hasSuffix("." + previous.rawValue) || previous.rawValue.hasSuffix("." + domain.rawValue) {
                                try budget.consume()
                                nested.append(.domain(lease, previous, request.leaseID, domain))
                            }
                        }
                        domainOwners[domain] = request.leaseID
                        domains.append(domain)
                        priorDomains.append((request.leaseID, domain))
                    }
                }
                // Search suffixes remain explicitly supplied user values; they
                // are not inherited from match domains or promoted into claims.
                selections.append(Selection(leaseID: request.leaseID, routes: routes, domains: domains,
                    searchDomains: unique(request.searchDomains), routeConflicts: routeConflicts, domainSkips: domainSkips))
            } catch let failure as Failure where failure == .operationLimitExceeded || failure == .tooManySearchDomains {
                nested.removeSubrange(completedInfoCount..<nested.count)
                // Owner maps and record arrays are local and die here. No
                // partial current selection was appended or can escape.
                return (Result(selections: selections, nested: nested,
                    failure: LeaseFailure(leaseID: request.leaseID, requestIndex: index, reason: failure),
                    notEvaluatedFrom: index + 1 < requests.count ? index + 1 : nil), budget.remaining)
            }
        }
        return (Result(selections: selections, nested: nested), budget.remaining)
    }

    private struct OperationBudget {
        var remaining: Int

        init(limit: Int) throws {
            guard limit >= 0 else { throw Failure.invalidOperationLimit }
            remaining = limit
        }

        mutating func consume(_ count: Int = 1) throws {
            guard count >= 0, count <= remaining else { throw Failure.operationLimitExceeded }
            remaining -= count
        }
    }

    private static func unique<Value: Hashable>(_ values: [Value]) -> [Value] {
        var seen: Set<Value> = []
        return values.filter { seen.insert($0).inserted }
    }

    static func specialDomainReason(_ domain: DNSDomain) -> DomainReason? {
        let name = domain.rawValue
        if name == "local" || name.hasSuffix(".local") || name == "localhost" || name.hasSuffix(".localhost")
            || name == "home.arpa" || name.hasSuffix(".home.arpa") || name == "arpa"
            || name == "in-addr.arpa" || name == "ip6.arpa" {
            return .specialPurpose
        }
        if !name.contains(".") { return .requiresVPNWideDNS }
        return nil
    }
}

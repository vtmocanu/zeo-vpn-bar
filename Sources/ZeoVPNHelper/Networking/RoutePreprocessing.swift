import VPNCore

/// Offline single-lease policy preprocessing. These internal results and reason
/// values are provisional, not a NetworkPlan or a frozen status/wire contract.
enum RoutePreprocessing {
    struct Families: Sendable {
        let ipv4: Bool
        let ipv6: Bool

        func supports(_ prefix: IPPrefix) -> Bool {
            prefix.address.family == .ipv4 ? ipv4 : ipv6
        }
    }

    enum SkipReason: Equatable, Sendable {
        case requiresFullTunnel, specialPurpose, excluded, localNetwork, familyUnavailable
    }

    struct Skipped: Equatable, Sendable {
        let prefix: IPPrefix
        let reason: SkipReason
    }

    struct Decision: Equatable, Sendable {
        let include: IPPrefix
        let routes: [IPPrefix]
        let skipped: [Skipped]
    }

    /// Inputs are canonical values already merged by the caller. LAN entries
    /// must already represent eligible connected subnets, not raw interfaces.
    /// All tunnel host addresses are supplied, not only this lease's hosts.
    ///
    /// Order: exact dedupe, family, original broad check, special ranges,
    /// excludes, exact tunnel hosts, LAN. Unsupported families are rejected on
    /// the original include before expansion. Partial subtraction is visible in
    /// routes, not an `excluded` reason; that reason applies only when an
    /// original include is fully removed.
    /// Raw inputs/context and new split fragments share one budget; unchanged
    /// values pass through without rematerialization. Scans of the fixed special
    /// table and eligible LANs are uncharged; LAN checks cost O(F*L), for F final
    /// candidates and L input subnets, both bounded by the supplied budget.
    static func preprocess(
        includes: [IPPrefix], excludes: [IPPrefix], families: Families,
        tunnelHosts: [IPAddressLiteral], localNetworks: [IPPrefix], workLimit: Int
    ) throws -> [Decision] {
        var budget = try RoutePrefixArithmetic.WorkBudget(limit: workLimit)
        return try preprocess(includes: includes, excludes: excludes, families: families,
            tunnelHosts: tunnelHosts, localNetworks: localNetworks, budget: &budget)
    }

    /// Composition retains this lease's remaining budget for static host
    /// reservations; the original workLimit entry point keeps its semantics.
    static func preprocess(
        includes: [IPPrefix], excludes: [IPPrefix], families: Families,
        tunnelHosts: [IPAddressLiteral], localNetworks: [IPPrefix],
        budget: inout RoutePrefixArithmetic.WorkBudget
    ) throws -> [Decision] {
        try budget.consume(includes.count)
        try budget.consume(excludes.count)
        try budget.consume(tunnelHosts.count)
        try budget.consume(localNetworks.count)
        guard !includes.isEmpty else { return [] }
        let specials = try specialPrefixes()
        let exclusions = unique(excludes).filter { $0.rawValue != "0.0.0.0/32" }
        let hosts = Set(tunnelHosts)
        let lans = unique(localNetworks)
        var decisions: [Decision] = []
        for include in unique(includes) {
            if !families.supports(include) {
                decisions.append(skipping(include, reason: .familyUnavailable))
                continue
            }
            if include.length < (include.address.family == .ipv4 ? 8 : 16) {
                decisions.append(skipping(include, reason: .requiresFullTunnel))
                continue
            }
            if specials.contains(where: { RoutePrefixArithmetic.contains($0, prefix: include) }) {
                decisions.append(skipping(include, reason: .specialPurpose))
                continue
            }
            var candidates = try RoutePrefixArithmetic.subtractChargedInputs(
                includes: [include], excluding: specials, budget: &budget).flatMap(\.fragments)
            if candidates.isEmpty {
                decisions.append(skipping(include, reason: .specialPurpose))
                continue
            }
            if !exclusions.isEmpty {
                candidates = try RoutePrefixArithmetic.subtractChargedInputs(
                    includes: candidates, excluding: exclusions, budget: &budget).flatMap(\.fragments)
                if candidates.isEmpty {
                    decisions.append(skipping(include, reason: .excluded))
                    continue
                }
            }
            var routes: [IPPrefix] = []
            var skipped: [Skipped] = []
            for candidate in candidates {
                if candidate.length == candidate.address.bitWidth && hosts.contains(candidate.address) {
                    skipped.append(Skipped(prefix: candidate, reason: .specialPurpose))
                } else if lans.contains(where: { RoutePrefixArithmetic.contains($0, prefix: candidate) }) {
                    skipped.append(Skipped(prefix: candidate, reason: .localNetwork))
                } else {
                    routes.append(candidate)
                }
            }
            decisions.append(Decision(include: include, routes: routes, skipped: skipped))
        }
        return decisions
    }

    private static func skipping(_ prefix: IPPrefix, reason: SkipReason) -> Decision {
        Decision(include: prefix, routes: [], skipped: [Skipped(prefix: prefix, reason: reason)])
    }

    private static func unique<Value: Hashable>(_ values: [Value]) -> [Value] {
        var seen: Set<Value> = []
        return values.filter { seen.insert($0).inserted }
    }

    /// Static reserved ranges only; dynamic tunnel-host/LAN rules remain
    /// separate. Sharing this table prevents DNS candidates from drifting.
    static func isSpecialDestination(_ address: IPAddressLiteral) throws -> Bool {
        try specialPrefixes().contains { RoutePrefixArithmetic.contains($0, address: address) }
    }

    private static func specialPrefixes() throws -> [IPPrefix] {
        // Mathematical exclusions, not routes to install. These trusted fixed
        // constants are not raw per-lease inputs; their output fragments count.
        try [
            "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
            "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fe80::/10",
            "ff00::/8", "::ffff:0.0.0.0/96",
        ].map {
            guard let prefix = IPPrefix(rawValue: $0) else { throw RoutePrefixArithmetic.Failure.invalidPrefix }
            return prefix
        }
    }
}

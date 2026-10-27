import VPNCore

/// Local rejection checks only. A candidate is not a usable resolver: final
/// global-route/protection feasibility must still pass before any publication.
/// Inputs are already chosen canonical values, not pushed/override mapping.
enum DNSCandidateSelection {
    static let maximumServers = 3

    enum Failure: Error, Equatable {
        case invalidInputLimit, inputLimitExceeded, tooManyServers, invalidServerAddress
    }

    enum Reason: Equatable, Sendable {
        case familyUnavailable, linkLocal, specialPurpose, systemResolver, excluded, localNetwork
    }

    struct Rejected: Equatable, Sendable {
        let server: IPAddressLiteral
        let reason: Reason
    }

    struct Result: Equatable, Sendable {
        let candidates: [IPAddressLiteral]
        let rejected: [Rejected]
    }

    /// Raw server count is validated, never silently truncated. Exact duplicate
    /// values are collapsed after validation. The caller supplies an input-size
    /// bound distinct from the planner's prefix-work bound. At most three unique
    /// servers scan the supplied excluded/LAN prefixes; no OS lookup is made.
    static func select(
        servers: [IPAddressLiteral], families: RoutePreprocessing.Families,
        systemResolvers: [IPAddressLiteral], excludes: [IPPrefix], localNetworks: [IPPrefix], inputLimit: Int
    ) throws -> Result {
        guard inputLimit >= 0 else { throw Failure.invalidInputLimit }
        guard servers.count <= maximumServers else { throw Failure.tooManyServers }
        var remaining = inputLimit
        for count in [servers.count, systemResolvers.count, excludes.count, localNetworks.count] {
            guard count <= remaining else { throw Failure.inputLimitExceeded }
            remaining -= count
        }
        // Match the existing engine-metadata literal validity rule without
        // constructing metadata or pretending it proves tunnel reachability.
        guard servers.allSatisfy(isValidServerLiteral) else { throw Failure.invalidServerAddress }
        let system = Set(systemResolvers)
        let exclusions = excludes.filter { $0.rawValue != "0.0.0.0/32" }
        var seen: Set<IPAddressLiteral> = []
        var candidates: [IPAddressLiteral] = []
        var rejected: [Rejected] = []
        for server in servers where seen.insert(server).inserted {
            let bytes = server.bytes
            let supported = server.family == .ipv4 ? families.ipv4 : families.ipv6
            let linkLocal = server.family == .ipv4 ? bytes[0] == 169 && bytes[1] == 254
                : bytes[0] == 0xFE && bytes[1] & 0xC0 == 0x80
            let reason: Reason?
            if !supported { reason = .familyUnavailable }
            else if linkLocal { reason = .linkLocal }
            else if try RoutePreprocessing.isSpecialDestination(server) { reason = .specialPurpose }
            else if system.contains(server) { reason = .systemResolver }
            else if exclusions.contains(where: { RoutePrefixArithmetic.contains($0, address: server) }) { reason = .excluded }
            else if localNetworks.contains(where: { RoutePrefixArithmetic.contains($0, address: server) }) { reason = .localNetwork }
            else { reason = nil }
            if let reason { rejected.append(Rejected(server: server, reason: reason)) }
            else { candidates.append(server) }
        }
        return Result(candidates: candidates, rejected: rejected)
    }

    private static func isValidServerLiteral(_ address: IPAddressLiteral) -> Bool {
        let bytes = address.bytes
        switch address.family {
        case .ipv4:
            return bytes != [0, 0, 0, 0] && bytes != [255, 255, 255, 255] && !(224...239).contains(bytes[0])
        case .ipv6:
            return bytes.contains(where: { $0 != 0 }) && bytes[0] != 0xFF
        }
    }
}

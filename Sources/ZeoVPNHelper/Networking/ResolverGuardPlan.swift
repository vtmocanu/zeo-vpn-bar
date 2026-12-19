import PrivilegedIPC
import VPNCore

/// M3 D1c: the loopback reject guards one attempt's resolver needs, or why
/// publication stays held. Pure: every system read is passed in.
///
/// Each published IPv4 server gets the `/31` that covers it (the most
/// specific covering prefix that coexists with the tunnel's `/32`,
/// measurement 13). The `/31` also covers the server's partner address, so a
/// guard is admitted only when that partner is positively known unused: the
/// fixture activation declares it, and no fact passed in contradicts it. A
/// complete dump and the deny facts can only find conflicts; they never prove
/// a partner unused on their own.
///
/// Any skipped server, an incomplete dump or an unusable loopback index holds
/// publication for the whole attempt: the exact authorized server set either
/// gets every guard or nothing is published. Two servers sharing a `/31` are
/// each other's partner, so neither is admitted.
enum ResolverGuardPlan {
    struct Facts: Sendable {
        /// Partners the fixture activation declares unassigned.
        let declaredUnused: Set<IPAddressLiteral>
        let localNetworks: [IPPrefix]
        let localAddresses: [IPAddressLiteral]
        let gateway: IPAddressLiteral?
        let systemResolvers: [IPAddressLiteral]
        /// Addresses any lease's protections keep on the physical path.
        let protectedAddresses: [IPAddressLiteral]
        let helperTunnelHosts: [IPAddressLiteral]
        /// Servers other leases publish or plan to publish.
        let otherLeaseServers: [IPAddressLiteral]
        /// Guards other leases hold, journaled or installed.
        let otherLeaseGuards: [IPPrefix]
        /// The IPv4 kernel routes; nil when the dump was incomplete.
        let kernelRoutes: [KernelRoute]?
    }

    enum Reason: Equatable, Sendable {
        case notIPv4
        /// Another published server is this server's partner.
        case sharedPrefix
        /// The activation does not declare the partner unused.
        case partnerNotDeclared
        /// A fact passed in shows the partner, or the `/31`, in use.
        case partnerInUse
        /// Another lease already guards this `/31`.
        case guardHeldElsewhere
    }

    struct Skipped: Equatable, Sendable {
        let server: IPAddressLiteral
        let reason: Reason
    }

    enum Outcome: Equatable, Sendable {
        /// One guard per server, in server order.
        case ready([GuardRoute])
        /// Nothing may be published for this attempt.
        case held(Hold)
    }

    enum Hold: Equatable, Sendable {
        case noServers
        case tooManyServers
        case loopbackUnusable
        case tableIncomplete
        case skipped([Skipped])
    }

    static func make(servers: [IPAddressLiteral], loopbackIndex: UInt32, facts: Facts) -> Outcome {
        guard !servers.isEmpty else { return .held(.noServers) }
        guard servers.count <= LeaseJournalSnapshot.maximumGuardsPerEngine, Set(servers).count == servers.count else {
            return .held(.tooManyServers)
        }
        guard (1...UInt32(UInt16.max)).contains(loopbackIndex) else { return .held(.loopbackUnusable) }
        guard let rows = facts.kernelRoutes else { return .held(.tableIncomplete) }

        var guards: [GuardRoute] = []
        var skipped: [Skipped] = []
        for server in servers {
            guard server.family == .ipv4, let prefix = covering(server), let partner = partner(of: server),
                  let route = GuardRoute(prefix: prefix, loopbackIndex: loopbackIndex)
            else {
                skipped.append(.init(server: server, reason: .notIPv4))
                continue
            }
            if servers.contains(partner) {
                skipped.append(.init(server: server, reason: .sharedPrefix))
            } else if facts.otherLeaseGuards.contains(prefix) {
                skipped.append(.init(server: server, reason: .guardHeldElsewhere))
            } else if !facts.declaredUnused.contains(partner) {
                skipped.append(.init(server: server, reason: .partnerNotDeclared))
            } else if inUse(partner, prefix: prefix, facts: facts, rows: rows) {
                skipped.append(.init(server: server, reason: .partnerInUse))
            } else {
                guards.append(route)
            }
        }
        return skipped.isEmpty ? .ready(guards) : .held(.skipped(skipped))
    }

    /// The `/31` covering an IPv4 address.
    static func covering(_ address: IPAddressLiteral) -> IPPrefix? {
        guard address.family == .ipv4 else { return nil }
        var bytes = address.bytes
        bytes[3] &= 0xfe
        return IPPrefix(rawValue: bytes.map(String.init).joined(separator: ".") + "/31")
    }

    /// The other address in the covering `/31`.
    static func partner(of address: IPAddressLiteral) -> IPAddressLiteral? {
        guard address.family == .ipv4 else { return nil }
        var bytes = address.bytes
        bytes[3] ^= 0x01
        return IPAddressLiteral(rawValue: bytes.map(String.init).joined(separator: "."))
    }

    /// Whether any fact shows the partner in use. Covering prefixes such as a
    /// default or a pushed tunnel route are not use, and neither is the
    /// server's own host route (the tunnel route the guard coexists with); a
    /// host route to the partner, any route at the `/31` itself, or a next hop
    /// at the partner is.
    private static func inUse(_ partner: IPAddressLiteral, prefix: IPPrefix, facts: Facts, rows: [KernelRoute]) -> Bool {
        let named = facts.localAddresses + facts.systemResolvers + facts.protectedAddresses + facts.helperTunnelHosts
            + facts.otherLeaseServers + [facts.gateway].compactMap { $0 }
        if named.contains(partner) { return true }
        if facts.localNetworks.contains(where: { RoutePrefixArithmetic.contains($0, address: partner) }) { return true }
        return rows.contains { row in
            if case .address(let hop, _) = row.gateway, hop == partner { return true }
            return row.prefix == prefix || (row.prefix.length == 32 && row.prefix.address == partner)
        }
    }
}

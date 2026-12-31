import Darwin
import PrivilegedIPC
import VPNCore
import FixtureDNSRecord

/// M3 D1c: the loopback reject guards one attempt's resolver needs, or why
/// publication stays held. Pure: every system read is passed in.
///
/// Each published IPv4 server gets the `/31` that covers it (the most
/// specific covering prefix that coexists with the tunnel's `/32`,
/// measurement 13). The `/31` also covers the server's partner address, so a
/// guard is admitted in one of two ways. Either the partner is positively
/// known unused: the fixture activation declares it, and no fact passed in
/// contradicts it. Or, where the caller allows it, this attempt's installed
/// tunnel routes already carry the partner: it then gets a tunnel host route
/// of its own (a pin), which keeps that path while the guard stands. A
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
        /// The local networks that may take a range from a VPN.
        let localNetworks: [IPPrefix]
        /// Every attached network. A declaration alone does not show who
        /// carries the partner, so there any of them counts as use. A pinned
        /// partner is proven in this attempt's tunnel (`carries`) instead.
        let attachedSubnets: [IPPrefix]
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
        /// Nil refuses every partner that is not declared unused.
        var carrier: Carrier?
    }

    /// What pinning a partner needs to know about this attempt's tunnel.
    struct Carrier: Sendable {
        let tunnelIndex: UInt32
        /// The tunnel routes this attempt installed.
        let tunnelRoutes: [RouteRequest]
        /// Pins this attempt already installed; empty when planning.
        var installedPins: [RouteRequest] = []
        /// Host routes left under the caps after the servers' own.
        let remainingCapacity: Int
    }

    enum Reason: Equatable, Sendable {
        case notIPv4
        /// Another published server is this server's partner.
        case sharedPrefix
        /// The partner is not declared unused, and pinning is not allowed.
        case partnerNotDeclared
        /// A fact passed in shows the partner, or the `/31`, in use.
        case partnerInUse
        /// Not declared unused, and this attempt's tunnel is not what carries
        /// the partner now: a pin would override another path.
        case partnerRoutedElsewhere
        /// No capacity left for the partner's pin.
        case partnerOverCap
        /// Another lease already guards this `/31`.
        case guardHeldElsewhere
    }

    struct Skipped: Equatable, Sendable {
        let server: IPAddressLiteral
        let reason: Reason
    }

    enum Outcome: Equatable, Sendable {
        /// One guard per server, in server order, and the tunnel host routes
        /// partners need before any guard is installed.
        case ready([GuardRoute], partnerPins: [RouteRequest] = [])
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
        var pins: [RouteRequest] = []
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
                guard let carrier = facts.carrier else {
                    skipped.append(.init(server: server, reason: .partnerNotDeclared))
                    continue
                }
                if named(partner, facts: facts) {
                    skipped.append(.init(server: server, reason: .partnerInUse))
                } else if !carries(carrier, partner: partner, guardPrefix: prefix, rows: rows) {
                    skipped.append(.init(server: server, reason: .partnerRoutedElsewhere))
                } else if pins.count >= carrier.remainingCapacity {
                    skipped.append(.init(server: server, reason: .partnerOverCap))
                } else if let pin = pin(partner, tunnelIndex: carrier.tunnelIndex) {
                    pins.append(pin)
                    guards.append(route)
                } else {
                    skipped.append(.init(server: server, reason: .notIPv4))
                }
            } else if inUse(partner, prefix: prefix, facts: facts, rows: rows) {
                skipped.append(.init(server: server, reason: .partnerInUse))
            } else {
                guards.append(route)
            }
        }
        return skipped.isEmpty ? .ready(guards, partnerPins: pins) : .held(.skipped(skipped))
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
        FixtureDNSActivation.partner(of: address)
    }

    /// Whether any fact shows the partner in use. Covering prefixes such as a
    /// default or a pushed tunnel route are not use, and neither is the
    /// server's own host route (the tunnel route the guard coexists with); a
    /// host route to the partner, any route at the `/31` itself, or a next hop
    /// at the partner is.
    private static func inUse(_ partner: IPAddressLiteral, prefix: IPPrefix, facts: Facts, rows: [KernelRoute]) -> Bool {
        if named(partner, facts: facts) { return true }
        if facts.attachedSubnets.contains(where: { RoutePrefixArithmetic.contains($0, address: partner) }) { return true }
        return rows.contains { row in
            if case .address(let hop, _) = row.gateway, hop == partner { return true }
            return row.prefix == prefix || (row.prefix.length == 32 && row.prefix.address == partner)
        }
    }

    /// Whether a fact other than the route table gives the partner a role.
    private static func named(_ partner: IPAddressLiteral, facts: Facts) -> Bool {
        let named = facts.localAddresses + facts.systemResolvers + facts.protectedAddresses + facts.helperTunnelHosts
            + facts.otherLeaseServers + [facts.gateway].compactMap { $0 }
        return named.contains(partner) || facts.localNetworks.contains { RoutePrefixArithmetic.contains($0, address: partner) }
    }

    /// Whether this attempt's tunnel is the partner's path now: the most
    /// specific unscoped row covering it is one row, usable, and exactly a
    /// route this attempt installed on its tunnel, with the tunnel's own link
    /// as gateway: the pin then forwards the same way, bypassing no next hop. Any row at the partner's own key
    /// or at the guard's, scoped or not, refuses, as does the partner being a
    /// next hop. A host row the kernel cloned from the tunnel's own route is
    /// that route in use, not another path.
    private static func carries(_ carrier: Carrier, partner: IPAddressLiteral, guardPrefix: IPPrefix, rows: [KernelRoute]) -> Bool {
        let installed = Set(carrier.installedPins.map(\.prefix))
        let others = rows.filter { row in
            guard row.interfaceIndex == carrier.tunnelIndex, !row.isScoped, row.prefix.length == 32,
                  row.prefix.address == partner else { return true }
            return !installed.contains(row.prefix) && row.flags & UInt32(RTF_WASCLONED) == 0
        }
        for row in others {
            if case .address(let hop, _) = row.gateway, hop == partner { return false }
            if row.prefix == guardPrefix || (row.prefix.length == 32 && row.prefix.address == partner) { return false }
        }
        let covering = others.filter {
            !$0.isScoped && $0.prefix.address.family == .ipv4 && RoutePrefixArithmetic.contains($0.prefix, address: partner)
        }
        guard let longest = covering.map(\.prefix.length).max() else { return false }
        let best = covering.filter { $0.prefix.length == longest }
        let link = RouteRequest.Gateway.link(index: carrier.tunnelIndex)
        guard best.count == 1, let row = best.first, row.interfaceIndex == carrier.tunnelIndex,
              case .link(let index) = row.gateway, index == carrier.tunnelIndex,
              row.flags & UInt32(RTF_UP) != 0, row.flags & UInt32(RTF_REJECT | RTF_BLACKHOLE) == 0 else { return false }
        return carrier.tunnelRoutes.contains {
            $0.prefix == row.prefix && $0.gateway == link && $0.interfaceIndex == carrier.tunnelIndex && !$0.scoped
        }
    }

    private static func pin(_ partner: IPAddressLiteral, tunnelIndex: UInt32) -> RouteRequest? {
        IPPrefix(rawValue: "\(partner.rawValue)/32").map {
            RouteRequest(prefix: $0, gateway: .link(index: tunnelIndex), interfaceIndex: tunnelIndex, scoped: false)
        }
    }
}

import Darwin
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Route slice S9a: which pushed servers and domains a lease may publish, the
// resolver value and its key. Synthetic documentation values; the physical
// interface is index 4 and the tunnel index 9.

private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func domain(_ text: String) -> DNSDomain { DNSDomain(rawValue: text)! }
private let gateway = address("203.0.113.50")
private let defaultV4 = KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                                    flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
private func tunnelRoute(_ text: String) -> RouteRequest {
    RouteRequest(prefix: prefix(text), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
}

private func metadata(servers: [String], domains: [String] = ["a.test"], defaultDomain: String? = nil,
                      excludes: [String] = [], ipv6: Bool = false, overflow: EngineNetworkOverflow = [],
                      unused: [String] = [], more: Bool = false, offers: (AllTrafficOffer, AllTrafficOffer) = (.unclear, .unclear)) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")),
        ipv6: ipv6 ? IPv6Assignment(address: address("2001:db8:9::2"), prefixLength: 64) : nil, mtu: 1_400,
        dnsServers: servers.map(address), defaultDomain: defaultDomain.map(domain), splitDNSDomains: domains.map(domain),
        ipv4SplitInclude: [prefix("198.51.100.0/24")], ipv4SplitExclude: excludes.map(prefix), ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: gateway, overflow: overflow, unusedSearchDomains: unused.map(domain), moreUnusedSearchDomains: more,
        allTrafficIPv4: offers.0, allTrafficIPv6: offers.1)
}

private let defaultV6 = KernelRoute(prefix: prefix("::/0"), gateway: .address(address("fe80::1"), scope: 4), interfaceIndex: 4,
                                    flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))

private func input(_ metadata: EngineNetworkMetadata, tunnel: [RouteRequest] = [tunnelRoute("198.51.100.0/24")],
                   protected: [String] = [], resolvers: [String] = [], lans: [String] = [],
                   kernel: [KernelRoute] = [defaultV4], capacity: Int = 10, tunnelIndex: UInt32 = 9,
                   hosts: [String] = ["198.51.100.200", "2001:db8:9::2"], helperTunnels: Set<UInt32> = [9],
                   leftOut: [String] = [], names: [String] = []) -> RouteSliceDNSPlan.Input {
    .init(metadata: metadata, addedDomains: names.map(domain), leftOutRoutes: leftOut.map(prefix), tunnelIndex: tunnelIndex, tunnelRoutes: tunnel, protectedAddresses: protected.map(address),
          helperTunnelHosts: hosts.map(address), systemResolvers: resolvers.map(address), localNetworks: lans.map(prefix),
          kernelRoutes: kernel, helperTunnelInterfaces: helperTunnels, remainingRouteCapacity: capacity)
}

private func foreignRoute(_ text: String, flags: Int32 = RTF_UP | RTF_STATIC) -> KernelRoute {
    KernelRoute(prefix: prefix(text), gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(flags))
}

@Suite("Route slice: DNS plan and resolver value")
struct RouteSliceDNSPlanTests {
    @Test("a server inside a broader installed tunnel route is usable with its own host route; the default domain is a match domain")
    func coveredServer() throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], domains: [], defaultDomain: "a.test")))
        #expect(plan.servers == [address("198.51.100.53")] && plan.serverRoutes.isEmpty)
        #expect(plan.pinnedRoutes == [tunnelRoute("198.51.100.53/32")])
        #expect(plan.matchDomains == [domain("a.test")] && plan.publishes)
    }

    @Test("a server with an installed host route needs no second one; a pinned route is charged to the cap")
    func pinnedRoutes() throws {
        let exact = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"]),
                                                     tunnel: [tunnelRoute("198.51.100.0/24"), tunnelRoute("198.51.100.53/32")], capacity: 0))
        #expect(exact.servers == [address("198.51.100.53")] && exact.pinnedRoutes.isEmpty && exact.serverRoutes.isEmpty)
        let capped = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53", "198.51.100.77"]), capacity: 1))
        #expect(capped.servers == [address("198.51.100.53")] && capped.pinnedRoutes == [tunnelRoute("198.51.100.53/32")])
        #expect(capped.skippedServers == [.init(server: address("198.51.100.77"), reason: .overCap)])
        let tied = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"]), kernel: [defaultV4, foreignRoute("198.51.100.0/24")]))
        #expect(tied.pinnedRoutes.isEmpty && tied.skippedServers == [.init(server: address("198.51.100.53"), reason: .routedElsewhere)])
    }

    @Test("a server no tunnel route covers gets a tunnel host route over a default route, charged to the cap")
    func hostRouteFallback() throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["203.0.113.53", "203.0.113.54"]), capacity: 1))
        #expect(plan.servers == [address("203.0.113.53")])
        #expect(plan.serverRoutes == [tunnelRoute("203.0.113.53/32")])
        #expect(plan.skippedServers == [.init(server: address("203.0.113.54"), reason: .overCap)])
    }

    @Test("a more specific foreign route, or a foreign route at our key, wins: no route overrides it")
    func foreignPolicyWins() throws {
        let nested = KernelRoute(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(RTF_UP | RTF_STATIC))
        let sameKey = KernelRoute(prefix: prefix("198.51.100.0/24"), gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(RTF_UP | RTF_STATIC))
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["203.0.113.53", "198.51.100.53"]), kernel: [defaultV4, nested, sameKey]))
        #expect(plan.servers.isEmpty && plan.serverRoutes.isEmpty && !plan.publishes)
        #expect(plan.skippedServers.map(\.reason) == [.routedElsewhere, .routedElsewhere])
        // A foreign route on a helper tunnel interface is ours, not foreign.
        let ownTunnel = KernelRoute(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, flags: UInt32(RTF_UP | RTF_STATIC))
        #expect(try RouteSliceDNSPlan.make(input(try metadata(servers: ["203.0.113.53"]), kernel: [defaultV4, ownTunnel])).servers.count == 1)
    }

    @Test("every exclusion refuses the server", arguments: [
        ("203.0.113.50", RouteSliceDNSPlan.ServerReason.gateway), ("198.51.100.200", .helperHost),
        ("198.51.100.77", .protected), ("192.0.2.53", .systemResolver), ("198.51.100.9", .excluded),
        ("203.0.113.153", .localNetwork), ("169.254.1.53", .linkLocal), ("127.0.0.53", .specialPurpose),
        ("2001:db8::53", .familyUnavailable),
    ])
    func exclusions(server: String, reason: RouteSliceDNSPlan.ServerReason) throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: [server], excludes: ["198.51.100.9/32"]),
                                                    protected: ["198.51.100.77"], resolvers: ["192.0.2.53"], lans: ["203.0.113.128/25"]))
        #expect(plan.skippedServers == [.init(server: address(server), reason: reason)])
        #expect(plan.servers.isEmpty && plan.serverRoutes.isEmpty)
    }

    @Test("the user's names: apart from the gateway's, once each, up to the limit, and enough to publish without any of the gateway's")
    func addedNames() throws {
        let both = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], domains: ["b.test"]), names: ["a.test", "b.test"]))
        #expect(both.matchDomains == [domain("b.test")] && both.profileDomains == [domain("a.test")] && both.skippedDomains.isEmpty)
        let alone = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], domains: ["corp"]), names: ["a.test"]))
        #expect(alone.publishes && alone.matchDomains.isEmpty && alone.profileDomains == [domain("a.test")] && alone.servers == [address("198.51.100.53")])
        let unreachable = try RouteSliceDNSPlan.make(input(try metadata(servers: ["192.0.2.53"], domains: []), resolvers: ["192.0.2.53"], names: ["a.test"]))
        #expect(!unreachable.publishes && unreachable.profileDomains.isEmpty)
        #expect(unreachable.skippedDomains == [.init(domain: domain("a.test"), reason: .serversUnreachable)])
        // 33 of the gateway's leave room for 31 more.
        let own = (10..<42).map { domain("u\($0).test") }
        let full = RouteSliceDNSPlan.domains(try metadata(servers: [], domains: (0..<32).map { "d\($0).test" }, defaultDomain: "corp.test"), added: own)
        #expect(full.pushed.count == 33 && full.added == Array(own.prefix(31)))
        #expect(full.skipped == [.init(domain: domain("u41.test"), reason: .tooMany)])
    }

    @Test("domains: split then default, deduplicated; special and single-label names are skipped; a cap applies")
    func domains() throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], domains: ["b.test", "printer.local", "corp"],
                                                                  defaultDomain: "b.test")))
        #expect(plan.matchDomains == [domain("b.test")])
        #expect(plan.skippedDomains == [.init(domain: domain("printer.local"), reason: .specialPurpose),
                                        .init(domain: domain("corp"), reason: .requiresVPNWideDNS)])
        // No accepted domain: no server is considered and no route proposed,
        // even for a server that would need a host route.
        let noDomain = try RouteSliceDNSPlan.make(input(try metadata(servers: ["203.0.113.53"], domains: ["corp"])))
        #expect(!noDomain.publishes && noDomain.serverRoutes.isEmpty && noDomain.skippedServers.isEmpty && noDomain.servers.isEmpty)
        // Accepted domains with no usable server are skipped serversUnreachable.
        let noServer = try RouteSliceDNSPlan.make(input(try metadata(servers: ["192.0.2.53"], domains: ["a.test", "b.test"]), resolvers: ["192.0.2.53"]))
        #expect(!noServer.publishes && noServer.matchDomains.isEmpty)
        #expect(noServer.skippedDomains == [.init(domain: domain("a.test"), reason: .serversUnreachable),
                                            .init(domain: domain("b.test"), reason: .serversUnreachable)])
    }

    @Test("selection is longest prefix first, then forwarding: down, reject and ambiguous rows block, bad defaults never get a host route")
    func conservativeSelection() throws {
        let server = try metadata(servers: ["198.51.100.53"])
        // A down or reject row more specific than our /24 blocks it.
        for flags in [RTF_STATIC, RTF_UP | RTF_STATIC | RTF_REJECT] {
            let plan = try RouteSliceDNSPlan.make(input(server, kernel: [defaultV4, foreignRoute("198.51.100.0/25", flags: flags)]))
            #expect(plan.skippedServers == [.init(server: address("198.51.100.53"), reason: .routedElsewhere)])
        }
        let fallback = try metadata(servers: ["203.0.113.53"])
        let reject = KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                                 flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC | RTF_REJECT))
        let second = KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.9"), scope: 0), interfaceIndex: 5,
                                 flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        for kernel in [[], [reject], [defaultV4, second]] {
            let plan = try RouteSliceDNSPlan.make(input(fallback, kernel: kernel))
            #expect(plan.serverRoutes.isEmpty && plan.skippedServers == [.init(server: address("203.0.113.53"), reason: .noUsableRoute)])
        }
        // A down row more specific than the default is still foreign policy.
        let downNested = try RouteSliceDNSPlan.make(input(fallback, kernel: [defaultV4, foreignRoute("203.0.113.0/24", flags: RTF_STATIC)]))
        #expect(downNested.skippedServers == [.init(server: address("203.0.113.53"), reason: .routedElsewhere)])
        // A scoped row never selects.
        let scoped = KernelRoute(prefix: prefix("203.0.113.0/24"), gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(RTF_UP | RTF_STATIC | RTF_IFSCOPE))
        #expect(try RouteSliceDNSPlan.make(input(fallback, kernel: [defaultV4, scoped])).serverRoutes == [tunnelRoute("203.0.113.53/32")])
    }

    @Test("this Mac's router is never used as the VPN's DNS server, with or without a tunnel route around it")
    func router() throws {
        let server = try metadata(servers: ["192.0.2.1"]), wide = foreignRoute("192.0.0.0/8")
        for (tunnel, kernel) in [([tunnelRoute("198.51.100.0/24")], [defaultV4]), ([tunnelRoute("198.51.100.0/24")], [defaultV4, wide]),
                                 ([tunnelRoute("192.0.0.0/16")], [defaultV4, wide]), ([tunnelRoute("192.0.2.1/32")], [defaultV4])] {
            let plan = try RouteSliceDNSPlan.make(input(server, tunnel: tunnel, kernel: kernel))
            #expect(!plan.publishes && plan.serverRoutes.isEmpty && plan.pinnedRoutes.isEmpty)
            #expect(plan.skippedServers == [.init(server: address("192.0.2.1"), reason: .routedElsewhere)])
        }
    }

    @Test("a server in a range the user leaves out is not used, though a wider tunnel route is there")
    func leftOutServer() throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53", "198.51.100.130"]), leftOut: ["198.51.100.0/25"]))
        #expect(plan.servers == [address("198.51.100.130")])
        #expect(plan.skippedServers == [.init(server: address("198.51.100.53"), reason: .excluded)])
    }

    @Test("IPv6 servers: covered by a v6 tunnel route, or a v6 host route over a usable v6 default")
    func ipv6Servers() throws {
        let plan = try RouteSliceDNSPlan.make(input(try metadata(servers: ["2001:db8:5::53", "2001:db8:6::53"], ipv6: true),
                                                    tunnel: [tunnelRoute("2001:db8:5::/48")], kernel: [defaultV4, defaultV6]))
        #expect(plan.servers == [address("2001:db8:5::53"), address("2001:db8:6::53")])
        #expect(plan.serverRoutes == [tunnelRoute("2001:db8:6::53/128")])
    }

    /// M2a of PRD #5: what the server offers is only passed on.
    @Test("an offer of all traffic changes no plan, and a reconnect with another one is no change")
    func offers() throws {
        let none = try metadata(servers: ["198.51.100.53"], ipv6: true, offers: (.none, .none))
        for ipv4 in AllTrafficOffer.allCases {
            for ipv6 in AllTrafficOffer.allCases {
                let offered = try metadata(servers: ["198.51.100.53"], ipv6: true, offers: (ipv4, ipv6))
                #expect(try RouteSliceDNSPlan.make(input(offered)) == RouteSliceDNSPlan.make(input(none)))
                #expect(EngineSupervisor.sameRoutePolicy(none, offered) && EngineSupervisor.sameDNSPolicy(none, offered))
            }
        }
    }

    @Test("invalid tunnel facts, non-search overflow and out-of-range capacity are refused")
    func invariants() throws {
        let m = try metadata(servers: ["198.51.100.53"])
        // Truncated routes (server routes use the pushed excludes), split DNS
        // domains or servers refuse; only an extra search suffix does not.
        for kinds: EngineNetworkOverflow in [.routePrefixes, .splitDNSDomains, .dnsServers, [.dnsServers, .searchDomains]] {
            #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], overflow: kinds))) }
        }
        let searchOnly = try RouteSliceDNSPlan.make(input(try metadata(servers: ["198.51.100.53"], overflow: .searchDomains)))
        #expect(searchOnly == (try RouteSliceDNSPlan.make(input(m))))
        #expect(searchOnly.publishes)
        // The names that are only shown, and their mark, refuse no plan and change none.
        let shown = try metadata(servers: ["198.51.100.53"], overflow: .searchDomains, unused: (0..<32).map { "n\($0).test" }, more: true)
        #expect(try RouteSliceDNSPlan.make(input(shown)) == searchOnly)
        #expect(EngineSupervisor.sameDNSPolicy(shown, try metadata(servers: ["198.51.100.53"], overflow: .searchDomains, unused: ["other.test"])))
        #expect(EngineSupervisor.sameRoutePolicy(shown, try metadata(servers: ["198.51.100.53"], overflow: .searchDomains)))
        // Nor do they come or go as a change of the names in use; a name that was cut off does.
        #expect(EngineSupervisor.sameDNSPolicy(shown, m) && EngineSupervisor.sameDNSPolicy(m, shown))
        #expect(!EngineSupervisor.sameDNSPolicy(shown, try metadata(servers: ["198.51.100.53"], overflow: [.searchDomains, .splitDNSDomains])))
        #expect(!EngineSupervisor.sameDNSPolicy(shown, try metadata(servers: ["198.51.100.53"], domains: ["b.test"], overflow: .searchDomains)))
        #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, helperTunnels: [8])) }
        #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, tunnelIndex: 0, helperTunnels: [0])) }
        #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, hosts: ["198.51.100.201"])) }
        let scoped = RouteRequest(prefix: prefix("198.51.100.0/24"), gateway: .link(index: 9), interfaceIndex: 9, scoped: true)
        let elsewhere = RouteRequest(prefix: prefix("198.51.100.0/24"), gateway: .link(index: 8), interfaceIndex: 8, scoped: false)
        for bad in [scoped, elsewhere] {
            #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, tunnel: [bad])) }
        }
        #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, capacity: -1)) }
        #expect(throws: RouteSliceDNSPlan.Refusal.invalidInput) { try RouteSliceDNSPlan.make(input(m, capacity: 512)) }
        _ = try RouteSliceDNSPlan.make(input(m, capacity: 511))
    }

    @Test("the resolver value round-trips exactly; foreign members, values and orders are unreadable")
    func entryRoundTrip() throws {
        let entry = try ResolverEntry(servers: [address("198.51.100.53"), address("2001:db8::53")], matchDomains: [domain("a.test"), domain("b.test")],
                                      interfaceName: TunnelInterfaceName(rawValue: "utun256"))
        let value = entry.storeValue
        #expect(value["ServerAddresses"] as? [String] == ["198.51.100.53", "2001:db8::53"])
        #expect(value["SupplementalMatchDomains"] as? [String] == ["a.test", "b.test"])
        #expect(value["SupplementalMatchOrders"] as? [Int] == [ResolverEntry.matchOrder, ResolverEntry.matchOrder])
        #expect(value["SearchDomains"] == nil && value["InterfaceName"] as? String == "utun256")
        #expect(ResolverEntry(storeValue: value) == entry)
        let plain = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        #expect(plain.storeValue["InterfaceName"] == nil && ResolverEntry(storeValue: plain.storeValue) == plain)
        var extra = value; extra["SearchDomains"] = ["a.test"]
        var order = value; order["SupplementalMatchOrders"] = [1, 1]
        var spelling = value; spelling["ServerAddresses"] = ["2001:DB8::53"]
        var interface = value; interface["InterfaceName"] = "en0"
        for bad in [extra, order, spelling, interface] { #expect(ResolverEntry(storeValue: bad) == nil) }
        // Hostile sizes and types are refused before parsing.
        var servers = value; servers["ServerAddresses"] = Array(repeating: "198.51.100.53", count: 10_000)
        var domains = value; domains["SupplementalMatchDomains"] = Array(repeating: "a.test", count: 10_000)
        domains["SupplementalMatchOrders"] = Array(repeating: ResolverEntry.matchOrder, count: 10_000)
        var orders = value; orders["SupplementalMatchOrders"] = [ResolverEntry.matchOrder]
        var types = value; types["ServerAddresses"] = [53]
        var long = value; long["SupplementalMatchDomains"] = [String(repeating: "a", count: 100_000), "b.test"]
        var named = value; named["InterfaceName"] = String(repeating: "u", count: 10_000)
        var many = value; many["Extra1"] = 1
        for bad in [servers, domains, orders, types, long, named, many] { #expect(ResolverEntry(storeValue: bad) == nil) }
        #expect(throws: ResolverEntryError.invalid) { try ResolverEntry(servers: [], matchDomains: [domain("a.test")], interfaceName: nil) }
        #expect(throws: ResolverEntryError.invalid) {
            try ResolverEntry(servers: [address("198.51.100.53"), address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        }
    }

    @Test("the digest is stable for equal values and differs for any change")
    func digest() throws {
        let a = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        let b = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        let c = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("b.test")], interfaceName: nil)
        let d = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: TunnelInterfaceName(rawValue: "utun256"))
        #expect(a.digest == b.digest && a.digest != c.digest && a.digest != d.digest && a.digest.count == 64)
    }

    @Test("keys carry only the helper prefix and an opaque token")
    func keys() {
        let key = ResolverKey.random()
        #expect(key.rawValue.hasPrefix("State:/Network/Service/io.github.vtmocanu.zeo-vpn-bar.dns.") && key.rawValue.hasSuffix("/DNS"))
        #expect(ResolverKey(rawValue: key.rawValue) == key && ResolverKey.random() != key)
        for bad in ["State:/Network/Service/other/DNS", key.rawValue + "x", ResolverKey.prefix + "ABCDEF0123456789ABCDEF0123456789/DNS"] {
            #expect(ResolverKey(rawValue: bad) == nil)
        }
    }

    @Test("the fake store: add never replaces; close is terminal and idempotent; another session's update survives the close")
    func storeLifetimes() throws {
        let store = ResolverStoreDouble()
        let entry = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        let (kept, dropped, removed) = (ResolverKey.random(), ResolverKey.random(), ResolverKey.random())
        let session = store.session()
        for key in [kept, dropped, removed] { try session.addTemporary(key, entry) }
        #expect(throws: ResolverStoreError.exists) { try session.addTemporary(kept, entry) }
        store.foreignUpdate(kept, to: .unreadable)
        store.foreignUpdate(removed, to: .absent)
        #expect(store.keys == [kept, dropped])
        session.close()
        session.close()
        #expect(store.keys == [kept] && store.value(kept) == .unreadable)
        #expect(throws: ResolverStoreError.closed) { try session.addTemporary(ResolverKey.random(), entry) }
        #expect(throws: ResolverStoreError.closed) { try session.read(kept) }
        #expect(throws: ResolverStoreError.closed) { try session.remove(kept) }
    }

    @Test("the fake store: a failed call keeps the session and values; a configd restart drops every value and invalidates sessions")
    func storeFailures() throws {
        let store = ResolverStoreDouble()
        let entry = try ResolverEntry(servers: [address("198.51.100.53")], matchDomains: [domain("a.test")], interfaceName: nil)
        let key = ResolverKey.random()
        let session = store.session()
        try session.addTemporary(key, entry)
        session.failNext = .unavailable
        #expect(throws: ResolverStoreError.unavailable) { try session.read(key) }
        #expect(try session.read(key) == .entry(entry))
        store.restartConfigd()
        #expect(store.keys.isEmpty)
        #expect(throws: ResolverStoreError.sessionInvalid) { try session.read(key) }
        let fresh = store.session()
        #expect(try fresh.read(key) == .absent)
    }
}

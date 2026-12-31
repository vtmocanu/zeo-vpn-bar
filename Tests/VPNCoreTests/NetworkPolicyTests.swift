import Testing
@testable import VPNCore

@Suite("VPNCore: the network policy of a profile")
struct NetworkPolicyTests {
    private func prefixes(_ texts: [String]) throws -> [IPPrefix] {
        try texts.map { try #require(IPPrefix(rawValue: $0)) }
    }

    @Test("the routes are kept in address order, whatever order they come in")
    func order() throws {
        let ordered = try prefixes(["192.0.2.0/24", "192.0.2.0/25", "198.51.100.0/24", "203.0.113.7/32", "2001:db8::/32", "2001:db8:1::/48"])
        #expect(try NetworkPolicy(excludedRoutes: ordered.reversed()).excludedRoutes == ordered)
        #expect(try NetworkPolicy(excludedRoutes: ordered) == NetworkPolicy(excludedRoutes: ordered.reversed()))
    }

    @Test("a policy that changes nothing does not exist")
    func empty() throws {
        #expect(throws: NetworkPolicy.ValidationError.nothingChanged) { try NetworkPolicy(excludedRoutes: []) }
        #expect(try NetworkPolicy.leavingOut([], adding: [], names: [], servers: []) == nil)
        #expect(try NetworkPolicy.validated([]) == [])
        let route = try prefixes(["192.0.2.0/24"])
        #expect(try NetworkPolicy.leavingOut(route, adding: [], names: [], servers: [])?.excludedRoutes == route)
    }

    @Test("64 routes are the most, and none may repeat")
    func bounds() throws {
        let most = try prefixes((0..<64).map { "198.51.100.\($0)/32" })
        #expect(try NetworkPolicy(excludedRoutes: most).excludedRoutes.count == 64)
        #expect(throws: NetworkPolicy.ValidationError.tooManyExcludedRoutes) {
            try NetworkPolicy(excludedRoutes: most + prefixes(["192.0.2.0/24"]))
        }
        #expect(throws: NetworkPolicy.ValidationError.duplicateExcludedRoute) {
            try NetworkPolicy(excludedRoutes: prefixes(["192.0.2.0/24", "198.51.100.0/24", "192.0.2.0/24"]))
        }
    }

    @Test("a range that touches what the system routes on every interface cannot be left out", arguments: [
        "0.0.0.0/0", "128.0.0.0/1", "169.254.7.0/24", "224.0.0.251/32", "240.0.0.0/4", "255.255.255.255/32", "::/0", "fe80::/64", "ff02::/16",
    ])
    func systemRanges(range: String) throws {
        let route = try prefixes([range])
        #expect(!NetworkPolicy.canLeaveOut(route[0]))
        #expect(throws: NetworkPolicy.ValidationError.unsupportedExcludedRoute) { try NetworkPolicy(excludedRoutes: route) }
    }

    @Test("added routes are kept in address order; a policy may hold only them")
    func added() throws {
        let routes = try prefixes(["198.51.100.0/24", "192.0.2.0/24", "2001:db8::/32"])
        let policy = try #require(try NetworkPolicy.leavingOut([], adding: routes, names: [], servers: []))
        #expect(try policy.includedRoutes == prefixes(["192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"]))
        #expect(policy.excludedRoutes.isEmpty && policy.storedSchemaVersion == 2)
        // A smaller range may be left out of an added one, not the same one.
        let smaller = try NetworkPolicy(excludedRoutes: prefixes(["192.0.2.0/25"]), includedRoutes: routes)
        #expect(smaller.storedSchemaVersion == 2)
        #expect(throws: NetworkPolicy.ValidationError.contradictingRoute) {
            try NetworkPolicy(excludedRoutes: prefixes(["192.0.2.0/24"]), includedRoutes: routes)
        }
        #expect(try NetworkPolicy(excludedRoutes: routes).storedSchemaVersion == 1)
    }

    @Test("64 added routes are the most, none may repeat, be nearly a default route or touch the system's ranges")
    func addedBounds() throws {
        let most = try prefixes((0..<64).map { "198.51.100.\($0)/32" })
        #expect(try NetworkPolicy.validatedIncluded(most).count == 64)
        #expect(throws: NetworkPolicy.ValidationError.tooManyIncludedRoutes) { try NetworkPolicy.validatedIncluded(most + prefixes(["192.0.2.0/24"])) }
        #expect(throws: NetworkPolicy.ValidationError.duplicateIncludedRoute) { try NetworkPolicy.validatedIncluded([most[0], most[0]]) }
        for wide in ["0.0.0.0/0", "198.0.0.0/7", "::/0", "2000::/15", "224.0.0.0/8", "fe80::/64", "169.254.7.0/24"] {
            #expect(throws: NetworkPolicy.ValidationError.unsupportedIncludedRoute, "\(wide)") { try NetworkPolicy.validatedIncluded(prefixes([wide])) }
        }
        #expect(try prefixes(["198.0.0.0/8", "2001::/16"]).allSatisfy(NetworkPolicy.canAdd))
    }

    @Test("added names: sorted, at most 32, none repeated, a single label or special; they alone make a policy")
    func addedNames() throws {
        func names(_ texts: [String]) throws -> [DNSDomain] { try texts.map { try #require(DNSDomain(rawValue: $0)) } }
        let policy = try #require(try NetworkPolicy.leavingOut([], adding: [], names: names(["lab.example", "corp.example", "a.lab.example"]), servers: []))
        #expect(policy.extraDomains.map(\.rawValue) == ["a.lab.example", "corp.example", "lab.example"])
        #expect(policy.storedSchemaVersion == 3 && policy.excludedRoutes.isEmpty && policy.includedRoutes.isEmpty)
        let most = try names((0..<32).map { "n\($0).example" })
        #expect(try NetworkPolicy.validatedExtra(most).count == 32)
        #expect(throws: NetworkPolicy.ValidationError.tooManyExtraDomains) { try NetworkPolicy.validatedExtra(most + names(["lab.example"])) }
        #expect(throws: NetworkPolicy.ValidationError.duplicateExtraDomain) { try NetworkPolicy.validatedExtra([most[0], most[0]]) }
        for name in ["example", "local", "office.local", "localhost", "home.arpa", "arpa", "in-addr.arpa", "2.0.192.in-addr.arpa", "ip6.arpa", "x.arpa"] {
            #expect(throws: NetworkPolicy.ValidationError.unsupportedExtraDomain, "\(name)") { try NetworkPolicy.validatedExtra(names([name])) }
        }
    }

    @Test("own DNS servers: up to 3 ordinary IPv4 addresses in the user's order; they take the gateway's place and nothing else")
    func dnsServers() throws {
        func servers(_ texts: [String]) throws -> [IPAddressLiteral] { try texts.map { try #require(IPAddressLiteral(rawValue: $0)) } }
        let own = try servers(["198.51.100.54", "198.51.100.53"])
        let policy = try #require(try NetworkPolicy.leavingOut([], adding: [], names: [], servers: own))
        #expect(policy.dnsServers == own && policy.storedSchemaVersion == 3)
        #expect(throws: NetworkPolicy.ValidationError.tooManyDNSServers) {
            try NetworkPolicy.validatedServers(servers(["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]))
        }
        #expect(throws: NetworkPolicy.ValidationError.duplicateDNSServer) { try NetworkPolicy.validatedServers([own[0], own[0]]) }
        for bad in ["0.0.0.0", "255.255.255.255", "224.0.0.251", "240.0.0.1", "2001:db8::53", "::1"] {
            #expect(throws: NetworkPolicy.ValidationError.unsupportedDNSServer, "\(bad)") { try NetworkPolicy.validatedServers(servers([bad])) }
        }
        let gateway = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: servers(["198.51.100.200"])[0], netmask: servers(["255.255.255.255"])[0]), ipv6: nil, mtu: 1_400,
            dnsServers: servers(["192.0.2.53"]), defaultDomain: DNSDomain(rawValue: "corp.example"), splitDNSDomains: [], ipv4SplitInclude: [],
            ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: servers(["203.0.113.1"])[0],
            overflow: [.dnsServers, .routePrefixes])
        let used = try gateway.using(dnsServersOf: own)
        #expect(used.dnsServers == own && used.overflow == .routePrefixes && used.defaultDomain == gateway.defaultDomain && used.ipv4 == gateway.ipv4)
        #expect(try gateway.using(dnsServersOf: []) == gateway)
    }

    @Test("without the gateway's routes or names only those go: its excludes, servers and the mark of a cut route list stay")
    func gatewaySwitches() throws {
        func ip(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
        func gateway(_ overflow: EngineNetworkOverflow) throws -> EngineNetworkMetadata {
            try EngineNetworkMetadata(
                ipv4: IPv4Assignment(address: ip("198.51.100.200"), netmask: ip("255.255.255.255")), ipv6: IPv6Assignment(address: ip("2001:db8:9::2"), prefixLength: 64), mtu: 1_400,
                dnsServers: [ip("192.0.2.53")], defaultDomain: DNSDomain(rawValue: "corp.example"), splitDNSDomains: [#require(DNSDomain(rawValue: "lab.example"))],
                ipv4SplitInclude: prefixes(["192.0.2.0/24"]), ipv4SplitExclude: prefixes(["192.0.2.0/28"]), ipv6SplitInclude: prefixes(["2001:db8:1::/64"]),
                ipv6SplitExclude: prefixes(["2001:db8:1::/80"]), gatewayAddress: ip("203.0.113.1"), overflow: overflow)
        }
        let sent = try gateway([.routePrefixes, .splitDNSDomains])
        let noRoutes = try sent.using(dnsServersOf: [], gatewayRoutes: false)
        #expect(noRoutes.ipv4SplitInclude.isEmpty && noRoutes.ipv6SplitInclude.isEmpty && noRoutes.overflow == sent.overflow)
        #expect(noRoutes.ipv4SplitExclude == sent.ipv4SplitExclude && noRoutes.ipv6SplitExclude == sent.ipv6SplitExclude)
        #expect(noRoutes.splitDNSDomains == sent.splitDNSDomains && noRoutes.defaultDomain == sent.defaultDomain)
        let noNames = try sent.using(dnsServersOf: [], gatewayNames: false)
        #expect(noNames.splitDNSDomains.isEmpty && noNames.defaultDomain == nil && noNames.dnsServers == sent.dnsServers)
        #expect(noNames.overflow == .routePrefixes && noNames.ipv4SplitInclude == sent.ipv4SplitInclude)

        // A switch that is off is a policy of its own; with both on and nothing else there is none.
        let routesOff = try #require(try NetworkPolicy.leavingOut([], adding: [], names: [], servers: [], usesGatewayRoutes: false))
        let namesOff = try #require(try NetworkPolicy.leavingOut([], adding: [], names: [], servers: [], usesGatewayNames: false))
        #expect(routesOff.storedSchemaVersion == 4 && !routesOff.usesGatewayRoutes && routesOff.usesGatewayNames)
        #expect(namesOff.storedSchemaVersion == 4 && namesOff.usesGatewayRoutes && !namesOff.usesGatewayNames)
        #expect(try NetworkPolicy.leavingOut([], adding: [], names: [], servers: []) == nil)
        #expect(throws: NetworkPolicy.ValidationError.nothingChanged) { try NetworkPolicy(excludedRoutes: []) }
    }

    @Test("a typed range: an address alone, spaces, any IPv6 spelling; host bits name the range around them", arguments: [
        ("198.51.100.0/24", "198.51.100.0/24", true), (" 198.51.100.7 ", "198.51.100.7/32", true), ("2001:DB8:0::/48 ", "2001:db8::/48", true),
        ("2001:db8::7", "2001:db8::7/128", true), ("198.51.100.7/24", "198.51.100.0/24", false), ("2001:db8::7/64", "2001:db8::/64", false),
    ])
    func typed(text: String, range: String, isExact: Bool) throws {
        let typed = try #require(IPPrefix.typed(text))
        #expect(typed.prefix.rawValue == range && typed.isExact == isExact)
    }

    @Test("no range", arguments: [
        "", " ", "/24", "198.51.100.0/", "198.51.100.0/33", "198.51.100.0/024", "198.51.100", "198.51.100.010", "198.51.100.0/24/1", "vpn.example.com",
        "2001:db8::/129", "2001:db8::1%en0", "198.51.100.0 /24", "198.51.100.0/-1",
        "2001:db8::1\0", "2001:db8::\0x/48", "198.51.100.0\0/24",
    ])
    func notTyped(text: String) { #expect(IPPrefix.typed(text) == nil) }

    @Test("prefixes contain and overlap only within one family, down to the last bit")
    func arithmetic() throws {
        let p = try prefixes(["192.0.2.0/25", "192.0.2.0/24", "192.0.2.128/25", "0.0.0.0/0", "::/0", "2001:db8::/33", "2001:db8:8000::/33"])
        #expect(p[1].contains(p[0]) && !p[0].contains(p[1]) && p[0].overlaps(p[1]) && !p[0].overlaps(p[2]))
        #expect(p[3].contains(p[0]) && !p[4].overlaps(p[3]) && p[4].contains(p[5]) && !p[5].overlaps(p[6]))
        #expect(p[0].contains(try #require(IPAddressLiteral(rawValue: "192.0.2.127"))))
        #expect(!p[0].contains(try #require(IPAddressLiteral(rawValue: "192.0.2.128"))))
    }
}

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
        #expect(try NetworkPolicy.leavingOut([]) == nil)
        #expect(try NetworkPolicy.validated([]) == [])
        let route = try prefixes(["192.0.2.0/24"])
        #expect(try NetworkPolicy.leavingOut(route)?.excludedRoutes == route)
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

    @Test("prefixes contain and overlap only within one family, down to the last bit")
    func arithmetic() throws {
        let p = try prefixes(["192.0.2.0/25", "192.0.2.0/24", "192.0.2.128/25", "0.0.0.0/0", "::/0", "2001:db8::/33", "2001:db8:8000::/33"])
        #expect(p[1].contains(p[0]) && !p[0].contains(p[1]) && p[0].overlaps(p[1]) && !p[0].overlaps(p[2]))
        #expect(p[3].contains(p[0]) && !p[4].overlaps(p[3]) && p[4].contains(p[5]) && !p[5].overlaps(p[6]))
        #expect(p[0].contains(try #require(IPAddressLiteral(rawValue: "192.0.2.127"))))
        #expect(!p[0].contains(try #require(IPAddressLiteral(rawValue: "192.0.2.128"))))
    }
}

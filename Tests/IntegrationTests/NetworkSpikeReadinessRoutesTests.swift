import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 18's resolver route list and coverage rule.
struct NetworkSpikeReadinessRoutesTests {
    typealias Routes = NetworkSpikeReadinessRoutes
    /// Link-local nameservers: zoned, unzoned, and zoned to no interface.
    static let zoned = "fe80::1%en0"
    static let unzoned = "fe80::1"
    static let nowhere = "fe80::1%nowhere"
    static let output = """
    DNS configuration

    resolver #1
      search domain[0] : example.test
      nameserver[0] : 192.0.2.53
      nameserver[1] : 2001:db8::53
      if_index : 14 (en0)
      flags    : Request A records
      reach    : 0x00020002 (Reachable,Directly Reachable Address)

    resolver #2
      domain   : local
      options  : mdns
      flags    : Request A records
      reach    : 0x00000000 (Not Reachable)
      order    : 300000

    resolver #3
      domain   : corp.test
      nameserver[0] : 198.51.100.53
      nameserver[1] : \(zoned)
      flags    : Supplemental, Request A records
      reach    : 0x00000002 (Reachable)

    DNS configuration (for scoped queries)

    resolver #1
      nameserver[0] : 192.0.2.53
      if_index : 14 (en0)
      flags    : Scoped, Request A records
      reach    : 0x00020002 (Reachable,Directly Reachable Address)

    """
    /// A resolver block's closing lines, as scutil writes them.
    static let tail = "  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n"
    static func index(_ name: String) -> UInt32 { name == "en0" ? 14 : 0 }

    @Test("Main-section nameservers are unscoped, scoped-section ones use their index, link-local ones their zone")
    func parse() throws {
        let lookups = try #require(Routes.resolvers(Self.output, interfaceIndex: Self.index))
        let v6: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x53]
        let linkLocal: [UInt8] = [0xfe, 0x80] + Array(repeating: 0, count: 13) + [1]
        #expect(lookups == [
            .init(family: AF_INET, address: [192, 0, 2, 53], scope: nil), .init(family: AF_INET6, address: v6, scope: nil),
            .init(family: AF_INET, address: [198, 51, 100, 53], scope: nil), .init(family: AF_INET6, address: linkLocal, scope: 14),
            .init(family: AF_INET, address: [192, 0, 2, 53], scope: 14),
        ])
    }

    @Test("Output it does not understand gives no list")
    func refusals() {
        let main = "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n\(Self.tail)"
        let bad = [
            "", "resolver #1\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : not-an-address\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : \(Self.unzoned)\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : \(Self.nowhere)\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : 2001:db8::53%en0\n\(Self.tail)",
            "DNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : x (en0)\n\(Self.tail)",
            // Header only, or resolvers without a nameserver: nothing to prove coverage with.
            "DNS configuration\n", "DNS configuration\nresolver #1\n  domain   : local\n\(Self.tail)",
            // A nameserver or index line without its value.
            "DNS configuration\nresolver #1\n  nameserver[0] :\n\(Self.tail)", "DNS configuration\nresolver #1\n  nameserver[0]\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index\n\(Self.tail)",
            // Two main sections, a scoped one first, or two scoped ones.
            main + "\n" + main,
            "DNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n\(Self.tail)\n" + main,
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n\(Self.tail)"
                + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n\(Self.tail)",
            // A zone that names another interface than the resolver's index.
            "DNS configuration\nresolver #1\n  nameserver[0] : \(Self.zoned)\n  if_index : 15 (en1)\n\(Self.tail)",
            // A valid main resolver, then a truncated scoped one: no index, no nameserver, empty, or cut after its index.
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  if_index : 14 (en0)\n\(Self.tail)",
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n",
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n",
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  flags    : Scoped\n",
            // A scoped link-local resolver still needs its index.
            main + "\nDNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : \(Self.zoned)\n\(Self.tail)",
            // A nameserver outside a resolver block, after a blank line or before any resolver.
            main + "\n  nameserver[1] : 198.51.100.53\n",
            "DNS configuration\n  nameserver[0] : 192.0.2.53\n",
            // A duplicate index, flags or reach; a bad, skipped or restarted resolver number; stray text.
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  if_index : 14 (en0)\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n\(Self.tail)\(Self.tail)",
            "DNS configuration\nresolver #x\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            "DNS configuration\nresolver #2\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            main + "\nresolver #3\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            main + "\nresolver #1\n  nameserver[0] : 192.0.2.53\n\(Self.tail)",
            "DNS configuration\nresolver #1\n  nameserver[0] : 192.0.2.53\n  stray text\n\(Self.tail)",
            // No final newline.
            String(main.dropLast()),
        ]
        for text in bad { #expect(Routes.resolvers(text, interfaceIndex: Self.index) == nil, "\(text)") }
        // A zone that agrees with the index is accepted.
        #expect(Routes.resolvers("DNS configuration\nresolver #1\n  nameserver[0] : \(Self.zoned)\n  if_index : 14 (en0)\n\(Self.tail)",
                                 interfaceIndex: Self.index)?.first?.scope == 14)
        #expect(Routes.resolvers(main, interfaceIndex: Self.index)?.count == 1)
    }

    @Test("Coverage needs every lookup on a captured interface; only an absent default may select nothing")
    func coverage() {
        typealias Selection = (lookup: Routes.Lookup, selected: UInt32?)
        let server = Routes.Lookup(family: AF_INET, address: [192, 0, 2, 53], scope: nil)
        let covered: [Selection] = [(.ipv4Default, 14), (.ipv6Default, nil), (server, 14)]
        let excluded: [Selection] = [(.ipv4Default, 14), (server, 1)]
        let unrouted: [Selection] = [(.ipv4Default, 14), (server, nil)]
        let defaultExcluded: [Selection] = [(.ipv4Default, 9)]
        let noDefault: [Selection] = [(.ipv4Default, nil), (server, 14)]
        #expect(Routes.covered(covered, captured: [14, 15]))
        #expect(!Routes.covered(excluded, captured: [14]))
        #expect(!Routes.covered(unrouted, captured: [14]))
        #expect(!Routes.covered(defaultExcluded, captured: [14]))
        #expect(Routes.covered(noDefault, captured: [14]))
        // Defaults alone, or nothing, cannot prove coverage.
        let defaultsOnly: [Selection] = [(.ipv4Default, 14), (.ipv6Default, nil)]
        #expect(!Routes.covered(defaultsOnly, captured: [14]))
        #expect(!Routes.covered([], captured: [14]))
    }
}

import Foundation
import PrivilegedLaneProtocol
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// The ordinary section's resolvers, as the checkpoint's rendering evidence.
/// Scoped-query resolvers never count. Nil when a parsed address has no
/// canonical literal, which a normalized address always has.
private func renderedResolvers(_ dump: NetworkSpikeResolverDump) -> [DNSConfiguredCheckpoint.RenderedResolver]? {
    var rendered: [DNSConfiguredCheckpoint.RenderedResolver] = []
    for resolver in dump.resolvers where resolver.section == .ordinary {
        // DNS names compare without case or a single root dot. A domain outside the
        // checkpoint's form cannot be an expected one.
        guard var text = resolver.domain?.lowercased() else { continue }
        if text.hasSuffix(".") { text.removeLast() }
        guard let domain = DNSDomain(rawValue: text) else { continue }
        var servers: [DNSConfiguredCheckpoint.RenderedResolver.Server] = []
        for server in resolver.nameservers {
            switch server {
            case .ipv4(let text), .ipv6(let text):
                guard let address = IPAddressLiteral(rawValue: text) else { return nil }
                servers.append(.address(address))
            case .zonedIPv6: servers.append(.zoned)
            }
        }
        rendered.append(.init(domain: domain, servers: servers, port: resolver.port, interfaceIndex: resolver.interface?.index))
    }
    return rendered
}

/// The strict `scutil --dns` reader and its grading through the offline
/// "DNS configured" checkpoint. Fixtures are synthetic, with documentation
/// addresses and names.
struct ResolverDumpRenderingTests {
    private typealias Checkpoint = DNSConfiguredCheckpoint
    private typealias Dump = NetworkSpikeResolverDump
    private let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000017")!
    private let key = ResolverKey(token: String(repeating: "c3", count: 16))!
    private let guardA = GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.52/31")!, loopbackIndex: 1)!
    private let tunnel: UInt32 = 21

    private static let primary = """
        resolver #1
          search domain[0] : home.test
          nameserver[0] : 192.0.2.1
          flags    : Request A records, Request AAAA records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        """
    private static let scopedSection = """
        DNS configuration (for scoped queries)

        resolver #1
          search domain[0] : home.test
          nameserver[0] : 192.0.2.1
          if_index : 4 (en0)
          flags    : Scoped, Request A records, Request AAAA records
          reach    : 0x00020002 (Reachable,Directly Reachable Address)

        """

    /// A dump whose ordinary section holds the primary resolver plus `blocks`, numbered from #2.
    private static func dump(_ blocks: [String], scoped: String = scopedSection) -> String {
        let numbered = blocks.enumerated().map { "resolver #\($0.offset + 2)\n" + $0.element }
        return "DNS configuration\n\n" + ([primary] + numbered).joined(separator: "\n") + "\n" + scoped
    }

    private static func block(_ domain: String, _ servers: [String], extra: [String] = []) -> String {
        (["  domain   : \(domain)"] + servers.enumerated().map { "  nameserver[\($0.offset)] : \($0.element)" }
         + extra + ["  flags    : Supplemental, Request A records", "  reach    : 0x00000002 (Reachable)", "  order    : 100000"])
            .joined(separator: "\n") + "\n"
    }

    private func entry(_ servers: [String] = ["198.51.100.53", "2001:db8::53"], domains: [String] = ["a.test"]) throws -> ResolverEntry {
        try ResolverEntry(servers: servers.map { IPAddressLiteral(rawValue: $0)! }, matchDomains: domains.map { DNSDomain(rawValue: $0)! },
                          interfaceName: nil)
    }

    /// The checkpoint's verdict when only the rendering is in question.
    private func grade(_ text: String, expected: ResolverEntry? = nil) throws -> Checkpoint.Result {
        let entry = try expected ?? self.entry()
        let publication = Checkpoint.Publication(attempt: attempt, key: key)
        let rendering = try? Dump.parse(Array(text.utf8)).get()
        let routes = Dictionary(uniqueKeysWithValues: entry.servers.map { ($0, Checkpoint.ServerRoute.tunnel(interfaceIndex: tunnel)) })
        return Checkpoint.evaluate(.init(
            publication: publication, expected: entry, tunnelInterfaceIndex: tunnel, requiredGuards: [guardA],
            readback: (publication, .entry(entry)),
            rendering: rendering.flatMap(renderedResolvers).map { (publication, $0) },
            serverRoutes: (publication, routes), guards: (publication, [guardA: .matching])))
    }

    private func failure(_ text: String) -> Dump.Unreadable? {
        if case .failure(let reason) = Dump.parse(Array(text.utf8)) { return reason }
        return nil
    }

    @Test("an exact ordinary block renders the entry, with equivalent IPv6 spellings normalized")
    func exact() throws {
        let plain = Self.dump([Self.block("a.test", ["198.51.100.53", "2001:db8::53"])])
        #expect(try grade(plain) == .configured)
        let spelled = Self.dump([Self.block("a.test", ["198.51.100.53", "2001:0DB8:0:0::0053"], extra: ["  port     : 53"])])
        #expect(try grade(spelled) == .configured)
        let parsed = try Dump.parse(Array(spelled.utf8)).get()
        #expect(parsed.resolvers.count == 3)
        #expect(parsed.resolvers[1].nameservers == [.ipv4("198.51.100.53"), .ipv6("2001:db8::53")])
        #expect(parsed.resolvers[2].section == .scoped && parsed.resolvers[2].interface?.index == 4 && parsed.resolvers[2].interface?.name == "en0")
    }

    @Test("reversed, missing or extra servers, a search-only or scoped-only match, a port or interface are not rendered")
    func notRendered() throws {
        let cases = [
            Self.block("a.test", ["2001:db8::53", "198.51.100.53"]),
            Self.block("a.test", ["198.51.100.53"]),
            Self.block("a.test", ["198.51.100.53", "2001:db8::53", "192.0.2.9"]),
            Self.block("a.test", ["198.51.100.53", "2001:db8::53"], extra: ["  port     : 5353"]),
            Self.block("a.test", ["198.51.100.53", "2001:db8::53"], extra: ["  if_index : 21 (utun9)"]),
            Self.block("a.test", ["198.51.100.53", "2001:db8::53%utun9"]),
            "  search domain[0] : a.test\n  nameserver[0] : 198.51.100.53\n  nameserver[1] : 2001:db8::53\n  flags    : Request A records\n",
        ]
        for block in cases { #expect(try grade(Self.dump([block])) == .notConfigured([.notRendered])) }
        let scopedOnly = Self.scopedSection + "\nresolver #2\n" + Self.block("a.test", ["198.51.100.53", "2001:db8::53"])
            .replacingOccurrences(of: "flags    : Supplemental,", with: "if_index : 21 (utun9)\n  flags    : Scoped, Supplemental,")
        #expect(try grade(Self.dump([], scoped: scopedOnly)) == .notConfigured([.notRendered]))
        // A domain the entry does not match is ignored.
        let other = Self.dump([Self.block("a.test", ["198.51.100.53", "2001:db8::53"]), Self.block("c.test", ["192.0.2.9"])])
        #expect(try grade(other) == .configured)
    }

    @Test("a second eligible block for the domain is ambiguous, even beside an exact one")
    func ambiguous() throws {
        let exact = Self.block("a.test", ["198.51.100.53", "2001:db8::53"])
        let others = [exact, Self.block("a.test", ["192.0.2.9"]),
                      Self.block("a.test", ["198.51.100.53", "2001:db8::53"], extra: ["  if_index : 21 (utun9)"]),
                      Self.block("a.test", ["198.51.100.53", "2001:db8::53"], extra: ["  port     : 5353"]),
                      Self.block("A.TEST", ["192.0.2.9"]), Self.block("A.TEST.", ["192.0.2.9"])]
        for other in others { #expect(try grade(Self.dump([exact, other])) == .notConfigured([.unreadable])) }
        // Two blocks for the domain are ambiguous even when neither is exact.
        let inexact = [Self.block("a.test", ["192.0.2.9"]), Self.block("a.test", ["198.51.100.53"])]
        #expect(try grade(Self.dump(inexact)) == .notConfigured([.unreadable]))
    }

    @Test("malformed, inconsistent or incomplete dumps are unreadable")
    func unreadable() throws {
        let exact = Self.block("a.test", ["198.51.100.53", "2001:db8::53"])
        let whole = Self.dump([exact])
        let cases: [(String, Dump.Unreadable)] = [
            ("", .empty),
            (String(whole.dropLast()), .truncated),
            (whole + "resolver #2\n", .truncated),
            (Self.dump([exact.replacingOccurrences(of: "nameserver[1]", with: "nameserver[0]")]), .numbering),
            (Self.dump([exact.replacingOccurrences(of: "nameserver[1]", with: "nameserver[2]")]), .numbering),
            (Self.dump([exact.replacingOccurrences(of: "nameserver[1]", with: "nameserver[01]")]), .malformed),
            (Self.dump([exact + "  domain   : b.test\n"]), .repeated),
            (Self.dump([exact.replacingOccurrences(of: "2001:db8::53", with: "2001:db8::5g")]), .malformed),
            (Self.dump([exact.replacingOccurrences(of: "2001:db8::53", with: "2001:db8::53%")]), .malformed),
            (Self.dump([exact.replacingOccurrences(of: "2001:db8::53", with: "2001:db8::53%a%b")]), .malformed),
            (Self.dump([exact.replacingOccurrences(of: "198.51.100.53", with: "198.51.100.53%en0")]), .malformed),
            (Self.dump([exact + "  port     : 0\n"]), .malformed),
            (Self.dump([exact + "  port     : 65536\n"]), .malformed),
            (Self.dump([exact + "  port     : 053\n"]), .malformed),
            (Self.dump([exact + "  if_index : 21\n"]), .malformed),
            (Self.dump([exact + "  domain   :\n"]), .malformed),
            (Self.dump([exact + "  sortlist : 192.0.2.0/24\n"]), .unknownKey),
            (Self.dump([exact.replacingOccurrences(of: "Supplemental,", with: "Scoped, Supplemental,")]), .inconsistentScope),
            (Self.dump([exact.replacingOccurrences(of: "Supplemental,", with: "Service specific, Supplemental,")]), .inconsistentScope),
            (Self.dump([exact], scoped: Self.scopedSection.replacingOccurrences(of: "Scoped, ", with: "")), .inconsistentScope),
            (whole + "\nDNS configuration (for service-specific queries)\n\nresolver #1\n" + exact, .unknownSection),
            (whole + "\nDNS configuration\n", .repeated),
            (whole.replacingOccurrences(of: "resolver #2", with: "resolver #3"), .numbering),
            ("resolver #1\n" + exact, .malformed),
            (whole + "stray line\n", .malformed),
            (Self.dump([exact.replacingOccurrences(of: "198.51.100.53", with: "198.51.100.53\u{0}junk")]), .malformed),
            ("DNS configuration\n", .truncated),
            ("DNS configuration\n\n" + Self.primary + "\nresolver #2\n" + exact + "\nDNS configuration (for scoped queries)\n", .truncated),
            (Self.dump([exact + "  order    : 100001\n"]), .repeated),
        ]
        for (text, reason) in cases {
            #expect(failure(text) == reason, "\(reason)")
            #expect(try grade(text) == .notConfigured([.unreadable]))
        }
        var invalid = Array(whole.utf8); invalid.insert(0xFF, at: 30)
        #expect(Dump.parse(invalid) == .failure(.invalidUTF8))
        #expect(Dump.parse([UInt8](repeating: UInt8(ascii: "\n"), count: Dump.maximumBytes + 1)) == .failure(.oversized))
    }
}

#if ZEOVPN_ROUTE_SLICE
import PrivilegedIPC
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("Other DNS settings on a VPN's page", .timeLimit(.minutes(1)))
struct OtherDNSDisplayTests {
    private static func domain(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }

    private static func inventory(_ entries: [(String, [String])] = [], system: [String] = [], isComplete: Bool = true) throws -> DNSInventory {
        try .init(entries: entries.map { .init(names: [$0.0], servers: $0.1) },
                  systemServers: system.map { try #require(IPAddressLiteral(rawValue: $0)) }, isComplete: isComplete)
    }

    @Test("nothing found and all read shows nothing")
    func quiet() throws {
        let other = try Self.inventory([("other.example", ["192.0.2.53"])], system: ["192.0.2.1"])
        #expect(OtherDNSDisplay(other, names: [try Self.domain("office.example")]) == nil)
    }

    @Test("each finding is a line, and says nothing about who wrote it or what macOS uses")
    func findings() throws {
        let local = "127.0.0.1"
        let inventory = try Self.inventory([("office.example", ["192.0.2.53"]), ("lab.office.example", ["192.0.2.53", "192.0.2.54"]), ("x.office.example", [])],
                                           system: [local], isComplete: false)
        let card = try #require(OtherDNSDisplay(inventory, names: [try Self.domain("office.example")])).card
        #expect(card.parts.first?.lines == [
            "Another DNS setting lists office.example with server 192.0.2.53.",
            "Another DNS setting lists lab.office.example with servers 192.0.2.53, 192.0.2.54.",
            "Another DNS setting lists x.office.example. No server address was read.",
            "macOS lists a DNS server with a loopback address (\(local)), usually a forwarder on this Mac. That is fine if you still need it.",
        ])
        #expect(card.notes == [OtherDNSDisplay.unread, OtherDNSDisplay.scope, OtherDNSDisplay.note, OtherDNSDisplay.when] && card.problem == nil)
    }

    @Test("a forwarder alone is no reason to say how to remove a setup")
    func forwarder() throws {
        let card = try #require(OtherDNSDisplay(Self.inventory(system: ["127.0.0.1"]), names: [Self.domain("office.example")])).card
        #expect(card.parts.first?.lines.count == 1 && card.notes == [OtherDNSDisplay.when])
    }

    @Test("an incomplete reading alone is only a note, and a long list is cut")
    func limits() throws {
        let unread = try #require(OtherDNSDisplay(Self.inventory(isComplete: false), names: [])).card
        #expect(unread.parts.isEmpty && unread.notes == [OtherDNSDisplay.unread, OtherDNSDisplay.when])
        let many = try Self.inventory((0..<10).map { ("n\($0).office.example", ["192.0.2.53"]) })
        let lines = try #require(OtherDNSDisplay(many, names: [Self.domain("office.example")])).card.parts.first?.lines
        #expect(lines?.count == OtherDNSDisplay.maximumLines + 1 && lines?.last == "and 2 more")
    }

    @Test("no names while the VPN's DNS is not in place")
    func names() {
        #expect(OtherDNSDisplay.names(nil) == nil)
    }
}
#endif

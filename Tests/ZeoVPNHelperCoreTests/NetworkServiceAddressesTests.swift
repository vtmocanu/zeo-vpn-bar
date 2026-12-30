import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: this Mac's DNS servers and routers")
struct NetworkServiceAddressesTests {
    private func collect(_ values: [String: Any]) throws -> Set<String> {
        Set(try NetworkServiceAddresses.collect(values).map(\.rawValue))
    }

    /// Gives a literal with mixed values its type.
    private func entry(_ value: [String: Any]) -> [String: Any] { value }

    private func state(_ service: String, _ entity: String) -> String { "State:/Network/Service/\(service)/\(entity)" }
    private func setup(_ service: String, _ entity: String) -> String { "Setup:/Network/Service/\(service)/\(entity)" }

    @Test("DNS servers and routers come from the global entries and from every active service")
    func sources() throws {
        #expect(try collect([
            "State:/Network/Global/DNS": ["ServerAddresses": ["127.0.0.1"]],
            "State:/Network/Global/IPv4": ["PrimaryService": "A", "Router": "192.0.2.1"],
            "State:/Network/Global/IPv6": ["PrimaryService": "A", "Router": "fe80::1%en0"],
            // The network's own DNS server, hidden globally by one set by hand.
            state("A", "DNS"): ["ServerAddresses": ["192.0.2.53", "2001:DB8:0::53"]],
            state("A", "IPv4"): entry(["Addresses": ["192.0.2.10"], "Router": "192.0.2.1"]),
            // A second connection with a server and a router set by hand.
            state("B", "IPv4"): ["Addresses": ["198.51.100.10"]],
            setup("B", "DNS"): ["ServerAddresses": ["198.51.100.53"]],
            setup("B", "IPv4"): ["ConfigMethod": "Manual", "Router": "198.51.100.1"],
            // Another VPN program's servers, without an address entry.
            state("com.example.vpn", "DNS"): ["ServerAddresses": ["203.0.113.53"]],
            // A connection that is not in use.
            setup("C", "DNS"): ["ServerAddresses": ["203.0.113.99"]],
        ]) == ["127.0.0.1", "192.0.2.1", "fe80::1", "192.0.2.53", "2001:db8::53", "198.51.100.53", "198.51.100.1", "203.0.113.53"])
    }

    @Test("the zone of an IPv6 address is dropped")
    func zones() {
        #expect(NetworkServiceAddresses.address("fe80::1%en0")?.rawValue == "fe80::1")
        #expect(NetworkServiceAddresses.address("2001:db8::1%en0")?.rawValue == "2001:db8::1")
        #expect(NetworkServiceAddresses.address("192.0.2.53%en0") == nil)
    }

    @Test("missing entries and fields mean no addresses")
    func missing() throws {
        #expect(try collect([:]) == [])
        #expect(try collect([
            "State:/Network/Global/DNS": ["SearchDomains": ["example.test"]],
            "State:/Network/Global/IPv4": ["PrimaryService": "A"],
            state("A", "IPv4"): ["Addresses": ["192.0.2.10"]],
            setup("A", "DNS"): [String: Any](),
        ]) == [])
    }

    @Test("a router that is the service's own address is left out, and only there")
    func ownAddressAsRouter() throws {
        let leftover: [String: Any] = ["Addresses": ["198.51.100.10"], "Router": "198.51.100.10"]
        #expect(try collect([state("vpn", "IPv4"): leftover]) == [])
        #expect(try collect([
            state("vpn", "IPv4"): leftover,
            "State:/Network/Global/IPv4": ["PrimaryService": "vpn", "Router": "198.51.100.10"],
        ]) == [])
        // Without the service it belongs to, or with another one, it stays.
        #expect(try collect([
            state("vpn", "IPv4"): leftover,
            "State:/Network/Global/IPv4": ["Router": "198.51.100.10"],
        ]) == ["198.51.100.10"])
        #expect(try collect([
            state("vpn", "IPv4"): leftover,
            state("A", "IPv4"): entry(["Addresses": ["198.51.100.20"], "Router": "198.51.100.10"]),
        ]) == ["198.51.100.10"])
        // The same address as a DNS server stays too.
        #expect(try collect([
            state("vpn", "IPv4"): leftover,
            state("vpn", "DNS"): ["ServerAddresses": ["198.51.100.10"]],
        ]) == ["198.51.100.10"])
        // Another address as router is a neighbour.
        #expect(try collect([
            state("A", "IPv4"): entry(["Addresses": ["198.51.100.10"], "Router": "198.51.100.1"]),
            "State:/Network/Global/IPv4": ["PrimaryService": "A", "Router": "198.51.100.1"],
        ]) == ["198.51.100.1"])
    }

    @Test("an unreadable entry in use throws its kind; one of another program is left out")
    func unreadable() throws {
        let active: [String: Any] = ["Addresses": ["192.0.2.10"]]
        let badServers: [Any] = ["text", ["ServerAddresses": "192.0.2.53"], ["ServerAddresses": ["192.0.2.53", "x"]],
                                 ["ServerAddresses": [1]], ["ServerAddresses": ["192.0.2.53%en0"]]]
        for bad in badServers {
            #expect(throws: NetworkServiceAddresses.Unreadable.globalDNS) {
                try NetworkServiceAddresses.collect(["State:/Network/Global/DNS": bad])
            }
            for key in [state("A", "DNS"), setup("A", "DNS")] {
                #expect(throws: NetworkServiceAddresses.Unreadable.serviceDNS) {
                    try NetworkServiceAddresses.collect([key: bad, state("A", "IPv4"): active])
                }
                #expect(try collect([key: bad]) == [])
            }
        }
        for bad in ["text", ["Router": 1], ["Router": "x"]] as [Any] {
            #expect(throws: NetworkServiceAddresses.Unreadable.globalRouter) {
                try NetworkServiceAddresses.collect(["State:/Network/Global/IPv4": bad])
            }
            #expect(throws: NetworkServiceAddresses.Unreadable.serviceRouter) {
                try NetworkServiceAddresses.collect([state("A", "IPv4"): bad])
            }
        }
    }

    /// The names of the entries only: no address, no service.
    @Test("every reason fits a diagnostic line", arguments: NetworkServiceAddresses.Unreadable.allCases)
    func diagnostics(reason: NetworkServiceAddresses.Unreadable) {
        #expect(EngineDiagnosticLine(rawValue: reason.diagnostic) != nil)
    }

    @Test("this Mac's settings are readable without root")
    func live() throws {
        _ = try SystemNetworkServiceReader().addresses()
    }

    @Test("an environment without a reader refuses instead of passing")
    func unknown() {
        #expect(throws: NetworkServiceAddresses.Unreadable.settings) { try UnknownNetworkServiceReader().addresses() }
    }
}

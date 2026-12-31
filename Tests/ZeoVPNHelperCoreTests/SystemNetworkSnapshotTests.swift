import Darwin
import Foundation
import SystemConfiguration
import Testing
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

struct SystemNetworkSnapshotTests {
    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private let lan = UInt32(IFF_UP | IFF_RUNNING | IFF_BROADCAST | IFF_MULTICAST)

    @Test("eligible interfaces yield their connected subnets; loopback, tunnels, down and link-local do not")
    func subnets() throws {
        let records: [InterfaceAddressRecord] = [
            .init(name: "en0", flags: lan, address: try address("192.0.2.10"), netmask: [255, 255, 255, 0]),
            .init(name: "bridge100", flags: lan, address: try address("198.51.100.1"), netmask: [255, 255, 255, 128]),
            .init(name: "en0", flags: lan, address: try address("2001:db8:1::10"), netmask: Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8)),
            .init(name: "en0", flags: lan, address: try address("169.254.3.4"), netmask: [255, 255, 0, 0]),
            .init(name: "en0", flags: lan, address: try address("fe80::1"), netmask: Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8)),
            .init(name: "lo0", flags: UInt32(IFF_UP | IFF_RUNNING | IFF_LOOPBACK), address: try address("127.0.0.1"), netmask: [255, 0, 0, 0]),
            .init(name: "utun9", flags: UInt32(IFF_UP | IFF_RUNNING | IFF_POINTOPOINT), address: try address("203.0.113.9"), netmask: [255, 255, 255, 255]),
            .init(name: "en1", flags: UInt32(IFF_UP | IFF_BROADCAST), address: try address("203.0.113.130"), netmask: [255, 255, 255, 0]),
        ]
        #expect(try LocalNetworks.subnets(records) == [try prefix("192.0.2.0/24"), try prefix("198.51.100.0/25"), try prefix("2001:db8:1::/64")])
    }

    @Test("each connected subnet names its interface; one that is gone makes the read incomplete")
    func attached() throws {
        let records: [InterfaceAddressRecord] = [
            .init(name: "en0", flags: lan, address: try address("192.0.2.10"), netmask: [255, 255, 255, 0]),
            .init(name: "utun9", flags: UInt32(IFF_UP | IFF_RUNNING | IFF_POINTOPOINT), address: try address("203.0.113.9"), netmask: [255, 255, 255, 255]),
            .init(name: "en1", flags: lan, address: try address("192.0.2.11"), netmask: [255, 255, 255, 0]),
        ]
        let subnet = try prefix("192.0.2.0/24")
        #expect(try LocalNetworks.attached(records) { $0 == "en0" ? 4 : 5 } == [.init(prefix: subnet, interfaceIndex: 4), .init(prefix: subnet, interfaceIndex: 5)])
        #expect(throws: LocalNetworks.Failure.unreadable) { try LocalNetworks.attached(records) { $0 == "en0" ? 4 : 0 } }
    }

    @Test("an eligible interface without a readable contiguous netmask makes the table unclassifiable")
    func unclassifiable() throws {
        for mask in [nil, [255, 0, 255, 0], [255, 255]] as [[UInt8]?] {
            let record = InterfaceAddressRecord(name: "en0", flags: lan, address: try address("192.0.2.10"), netmask: mask)
            #expect(throws: LocalNetworks.Failure.unclassifiable) { try LocalNetworks.subnets([record]) }
        }
        // The same gap on an ineligible interface is irrelevant.
        let tunnel = InterfaceAddressRecord(name: "utun9", flags: UInt32(IFF_UP | IFF_RUNNING | IFF_POINTOPOINT), address: try address("203.0.113.9"), netmask: nil)
        #expect(try LocalNetworks.subnets([tunnel]).isEmpty)
    }

    @Test("this machine's interface table reads and classifies without root")
    func liveInterfaces() throws {
        let records = try LocalNetworks.readRecords()
        #expect(records.contains { $0.name == "lo0" && $0.address.rawValue == "127.0.0.1" && $0.netmask == [255, 0, 0, 0] })
        let subnets = try LocalNetworks.subnets(records)
        #expect(subnets.allSatisfy { !LocalNetworks.isLinkLocal($0.address) && $0.address.rawValue != "127.0.0.0" })
    }

    @Test("system resolvers parse in order, keep a valid link-local zone out of the literal, and refuse malformed values")
    func resolvers() throws {
        let ok = Int32(0)
        #expect(try SystemResolvers.resolve(["SearchDomains": ["example.test"]], status: ok) == [])
        #expect(try SystemResolvers.resolve(["ServerAddresses": ["192.0.2.53", "fe80::1%en0", "2001:db8::53"]], status: ok)
            == [try address("192.0.2.53"), try address("fe80::1"), try address("2001:db8::53")])
        for bad in ["not-an-address", "192.0.2.53%en0", "2001:db8::53%en0", "fe80::1%", "fe80::1%en-0", "fe80::1%en0%x"] {
            #expect(throws: SystemResolvers.Failure.malformed) { try SystemResolvers.resolve(["ServerAddresses": [bad]], status: ok) }
        }
        #expect(throws: SystemResolvers.Failure.malformed) { try SystemResolvers.resolve(["ServerAddresses": "192.0.2.53"], status: ok) }
        #expect(throws: SystemResolvers.Failure.malformed) { try SystemResolvers.resolve("text", status: ok) }
    }

    @Test("a missing value means no resolvers only for the no-key status; any other store error is unreadable")
    func resolverStatus() throws {
        #expect(try SystemResolvers.resolve(nil, status: Int32(kSCStatusNoKey)) == [])
        for status in [Int32(kSCStatusFailed), Int32(kSCStatusAccessError), Int32(kSCStatusNoStoreSession), 0] {
            #expect(throws: SystemResolvers.Failure.unreadable) { try SystemResolvers.resolve(nil, status: status) }
        }
    }

    @Test("raw netmasks: compressed and full forms read; another family or a one-byte sockaddr is unreadable")
    func rawNetmasks() throws {
        func mask(_ bytes: [UInt8], family: IPAddressLiteral.Family) -> [UInt8]? {
            var storage = sockaddr_storage()
            withUnsafeMutableBytes(of: &storage) { $0.copyBytes(from: bytes) }
            return withUnsafePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { LocalNetworks.maskBytes($0, family: family) }
            }
        }
        #expect(mask([16, UInt8(AF_INET), 0, 0, 255, 255, 255, 0], family: .ipv4) == [255, 255, 255, 0])
        #expect(mask([7, 0, 0, 0, 255, 255, 255], family: .ipv4) == [255, 255, 255, 0])
        #expect(mask([0, 0], family: .ipv4) == [0, 0, 0, 0])
        #expect(mask([12, UInt8(AF_INET6), 0, 0, 0, 0, 0, 0, 255, 255, 255, 255], family: .ipv6) == [255, 255, 255, 255] + Array(repeating: 0, count: 12))
        #expect(mask([1, UInt8(AF_INET)], family: .ipv4) == nil)
        #expect(mask([16, UInt8(AF_INET6), 0, 0, 255, 255, 255, 0], family: .ipv4) == nil)
        #expect(mask([16, UInt8(AF_LINK), 0, 0, 255, 255, 255, 0], family: .ipv4) == nil)
        #expect(mask([200, UInt8(AF_INET), 0, 0, 255], family: .ipv4) == nil)
    }

    @Test("this machine's global resolvers read without root")
    func liveResolvers() throws {
        _ = try SystemResolvers.read()
    }

    @Test("an unusable next hop maps as down and blocks protection instead of enabling it")
    func unusableHopsBlockProtection() throws {
        let lease = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-000000000001"))
        let gatewayAddress = try address("203.0.113.9")
        func protectable(_ rows: [KernelRoute]) throws -> Bool {
            let snapshot = ProtectedRouteModel.Snapshot(routes: KernelRouteSnapshot.routes(rows), helperOwnedRouteIDs: [],
                helperTunnelInterfaces: [], gateways: [.init(leaseID: lease, address: gatewayAddress)], systemResolvers: [])
            let result = try ProtectedRouteModel.evaluate([.init(leaseID: lease, prefix: try prefix("203.0.113.0/24"))],
                snapshot: snapshot, inputLimit: 1_000, operationLimit: 10_000)
            return result.unprotectable.isEmpty
        }
        let defaultRoute = KernelRoute(prefix: try prefix("0.0.0.0/0"), gateway: .address(try address("192.0.2.1"), scope: 0),
                                       interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
        #expect(try protectable([defaultRoute]))
        // A more specific gateway row without a readable gateway: down, and it
        // must not let the default route be used instead.
        let opaque = KernelRoute(prefix: try prefix("203.0.0.0/16"), gateway: .none, interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_GATEWAY))
        #expect(KernelRouteSnapshot.routes([opaque])[0].state == .down)
        #expect(try !protectable([defaultRoute, opaque]))
        // A gateway flag on a link-layer next hop is as unusable.
        let linkWithGateway = KernelRoute(prefix: try prefix("203.0.0.0/16"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_GATEWAY))
        #expect(try !protectable([defaultRoute, linkWithGateway]))
    }

    @Test("an IPv6 link-local gateway needs a nonzero scope naming its interface")
    func linkLocalGatewayScope() throws {
        func state(scope: UInt32, interface: UInt32) throws -> ProtectedRouteModel.State {
            KernelRouteSnapshot.routes([KernelRoute(prefix: try prefix("::/0"), gateway: .address(try address("fe80::1"), scope: scope),
                interfaceIndex: interface, flags: UInt32(RTF_UP | RTF_GATEWAY))])[0].state
        }
        #expect(try state(scope: 4, interface: 4) == .forwarding)
        #expect(try state(scope: 0, interface: 4) == .down)
        #expect(try state(scope: 5, interface: 4) == .down)
    }

    @Test("kernel rows map to model routes with states, next hops and scopes")
    func routeMapping() throws {
        let rows = [
            KernelRoute(prefix: try prefix("0.0.0.0/0"), gateway: .address(try address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                        flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC)),
            KernelRoute(prefix: try prefix("192.0.2.0/24"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP)),
            KernelRoute(prefix: try prefix("192.0.2.7/32"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP | RTF_HOST | RTF_LLINFO)),
            KernelRoute(prefix: try prefix("198.51.100.0/24"), gateway: .link(index: 9), interfaceIndex: 9, flags: UInt32(RTF_UP | RTF_REJECT)),
            KernelRoute(prefix: try prefix("203.0.113.0/24"), gateway: .link(index: 9), interfaceIndex: 9, flags: UInt32(RTF_UP | RTF_BLACKHOLE)),
            KernelRoute(prefix: try prefix("203.0.113.53/32"), gateway: .address(try address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                        flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE | RTF_PROTO1)),
            KernelRoute(prefix: try prefix("198.51.100.128/25"), gateway: .none, interfaceIndex: 0, flags: 0),
        ]
        let routes = KernelRouteSnapshot.routes(rows)
        #expect(routes.map(\.id) == [0, 1, 2, 3, 4, 5, 6])
        #expect(routes[0].nextHop == .address(try address("192.0.2.1")) && !routes[0].onLink && routes[0].state == .forwarding)
        #expect(routes[1].nextHop == .interface && routes[1].onLink)
        #expect(routes[2].nextHop == .link)
        #expect(routes[3].state == .reject && routes[4].state == .blackhole && routes[6].state == .down)
        #expect(routes[5].scope == 4 && routes[5].hasProtocolMarker && routes[0].scope == nil)
        #expect(routes[6].interfaceIndex == nil)
    }
}

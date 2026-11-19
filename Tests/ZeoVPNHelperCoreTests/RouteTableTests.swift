import Darwin
import Foundation
import Testing
import VPNCore
import ZeoVPNHelperLaunch
@testable import ZeoVPNHelperCore

struct RouteTableTests {
    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }

    @Test("requests map to native specs and back through the parser unchanged", arguments: [
        ("198.51.100.0/24", nil as String?, UInt32(0), false),
        ("203.0.113.53/32", "192.0.2.1", UInt32(4), true),
        ("2001:db8::/64", nil, UInt32(0), false),
        ("2001:db8::53/128", "fe80::1", UInt32(4), false),
    ])
    func roundTrip(destination: String, gateway: String?, interface: UInt32, scoped: Bool) throws {
        let gatewayValue: RouteRequest.Gateway = try gateway.map { .address(try address($0), scope: $0.hasPrefix("fe80") ? 4 : 0) } ?? .link(index: 9)
        let request = RouteRequest(prefix: try prefix(destination), gateway: gatewayValue, interfaceIndex: interface, scoped: scoped)
        var spec = try KernelRouteMapping.spec(for: request)
        var out = [UInt8](repeating: 0, count: Int(ZEOVPN_ROUTE_MESSAGE_MAX)), length = 0
        try #require(zeovpn_route_encode(&spec, Int32(ZEOVPN_ROUTE_ADD), 1, 1, &out, out.count, &length) == 0)
        var row = zeovpn_route_row()
        try #require(zeovpn_route_parse(out, length, &row) == 0)
        let route = try KernelRouteMapping.route(from: row)
        #expect(route.prefix == request.prefix && route.hasProtocolMarker && route.isUp && route.isScoped == scoped)
        switch (route.gateway, request.gateway) {
        case (.link(let a), .link(let b)): #expect(a == b)
        case (.address(let a, let sa), .address(let b, let sb)): #expect(a == b && sa == sb)
        default: Issue.record("gateway kind changed")
        }
    }

    @Test("a gateway of the other family and native errors map to closed cases")
    func errors() throws {
        let mixed = RouteRequest(prefix: try prefix("198.51.100.0/24"), gateway: .address(try address("2001:db8::1")), interfaceIndex: 4, scoped: false)
        #expect(throws: RouteTableError.invalidRequest) { try KernelRouteMapping.spec(for: mixed) }
        #expect(KernelRouteMapping.error(EEXIST) == .exists && KernelRouteMapping.error(ESRCH) == .notFound)
        #expect(KernelRouteMapping.error(ETIMEDOUT) == .timedOut && KernelRouteMapping.error(EPROTO) == .malformed)
        #expect(KernelRouteMapping.error(EPERM) == .unavailable(errno: EPERM))
        var row = zeovpn_route_row(); row.family = AF_UNIX
        #expect(throws: RouteTableError.malformed) { try KernelRouteMapping.route(from: row) }
    }

    @Test("only an IPv6 link-local next hop carries a scope, and it must match the outgoing interface")
    func gatewayScopes() throws {
        func spec(_ destination: String, _ gateway: String, scope: UInt32, interface: UInt32) throws -> Bool {
            let request = RouteRequest(prefix: try prefix(destination), gateway: .address(try address(gateway), scope: scope),
                                       interfaceIndex: interface, scoped: false)
            return (try? KernelRouteMapping.spec(for: request)) != nil
        }
        #expect(try spec("203.0.113.53/32", "192.0.2.1", scope: 0, interface: 4))
        #expect(try !spec("203.0.113.53/32", "192.0.2.1", scope: 4, interface: 4))
        #expect(try !spec("2001:db8::53/128", "2001:db8::1", scope: 4, interface: 4))
        #expect(try spec("2001:db8::53/128", "2001:db8::1", scope: 0, interface: 4))
        #expect(try !spec("2001:db8::53/128", "fe80::1", scope: 0, interface: 4))
        #expect(try spec("2001:db8::53/128", "fe80::1", scope: 4, interface: 4))
        #expect(try spec("2001:db8::53/128", "fe80::1", scope: 4, interface: 0))
        #expect(try !spec("2001:db8::53/128", "fe80::1", scope: 5, interface: 4))
        // The native encoder refuses the same combinations on its own.
        var native = try KernelRouteMapping.spec(prefix: try prefix("203.0.113.53/32"))
        native.gateway_kind = Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS)
        withUnsafeMutableBytes(of: &native.gateway) { $0.copyBytes(from: [192, 0, 2, 1]) }
        native.gateway_scope = 4
        var out = [UInt8](repeating: 0, count: Int(ZEOVPN_ROUTE_MESSAGE_MAX)), length = 0
        #expect(zeovpn_route_encode(&native, Int32(ZEOVPN_ROUTE_ADD), 1, 1, &out, out.count, &length) == -1 && errno == EINVAL)
    }

    @Test("concurrent lookups through separate instances each get their own reply")
    func liveCorrelation() async throws {
        let v4 = try prefix("127.0.0.1/32"), v6 = try prefix("::1/128")
        try await withThrowingTaskGroup(of: Bool.self) { group in
            for index in 0..<40 {
                let table = POSIXRouteTable(), target = index.isMultiple(of: 2) ? v4 : v6
                group.addTask {
                    guard let route = try table.get(target, scope: nil) else { return false }
                    return route.prefix.address.family == target.address.family
                        && RoutePrefixArithmetic.contains(route.prefix, address: target.address)
                }
            }
            for try await matched in group { #expect(matched) }
        }
    }

    @Test("the production table dumps both families and resolves loopback without root", arguments: [IPAddressLiteral.Family.ipv4, .ipv6])
    func liveRead(family: IPAddressLiteral.Family) throws {
        let table = POSIXRouteTable()
        let routes = try table.routes(of: family)
        #expect(!routes.isEmpty && routes.allSatisfy { $0.prefix.address.family == family })
        let loopback = try prefix(family == .ipv4 ? "127.0.0.1/32" : "::1/128")
        let selected = try #require(try table.get(loopback, scope: nil))
        #expect(selected.interfaceIndex == if_nametoindex("lo0"))
    }

    @Test("the production table refuses a desktop user's add as unavailable, not as success")
    func liveAddRefused() throws {
        guard getuid() != 0 else { return }
        let request = RouteRequest(prefix: try prefix("198.51.100.0/24"), gateway: .link(index: if_nametoindex("lo0")), interfaceIndex: 0, scoped: false)
        #expect { try POSIXRouteTable().add(request) } throws: { error in
            [RouteTableError.unavailable(errno: EPERM), .unavailable(errno: EACCES)].contains(error as? RouteTableError)
        }
    }

    @Test("the double keys writes by prefix and scope and answers lookups only from scripted selections")
    func double() throws {
        let table = RouteTableDouble()
        let unscoped = RouteRequest(prefix: try prefix("203.0.113.53/32"), gateway: .link(index: 9), interfaceIndex: 0, scoped: false)
        let scoped = RouteRequest(prefix: try prefix("203.0.113.53/32"), gateway: .address(try address("192.0.2.1")), interfaceIndex: 4, scoped: true)
        try table.add(unscoped); try table.add(scoped)
        #expect(throws: RouteTableError.exists) { try table.add(unscoped) }
        #expect(table.rows.count == 2)
        #expect(try table.get(unscoped.prefix, scope: nil) == nil)
        let selected = RouteTableDouble.row(for: scoped)
        table.selections[.init(prefix: unscoped.prefix, scope: 4)] = selected
        #expect(try table.get(unscoped.prefix, scope: 4) == selected)
        try table.delete(unscoped)
        #expect(throws: RouteTableError.notFound) { try table.delete(unscoped) }
        table.failures[.add(unscoped)] = .unavailable(errno: ENOBUFS)
        #expect(throws: RouteTableError.unavailable(errno: ENOBUFS)) { try table.add(unscoped) }
        #expect(table.operations.count == 8)
    }
}

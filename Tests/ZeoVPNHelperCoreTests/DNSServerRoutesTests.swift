import Darwin
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The host routes guarded DNS servers need, against the route table double.
// Synthetic documentation values; the tunnel is index 9, the loopback 1.

private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func route(_ text: String) -> RouteRequest {
    RouteRequest(prefix: prefix(text), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
}
private let first = IPAddressLiteral(rawValue: "198.51.100.53")!, second = IPAddressLiteral(rawValue: "198.51.100.77")!
private let hosts = [route("198.51.100.53/32"), route("198.51.100.77/32")]
private let net = RouteTableDouble.row(for: route("198.51.100.0/24"))

private func table(_ rows: [KernelRoute] = [net]) -> RouteTableDouble {
    let table = RouteTableDouble(rows: rows)
    table.longestPrefixWith = { [] }
    return table
}

private func install(_ table: RouteTableDouble, held: Set<IPPrefix> = [], proceed: () -> Bool = { true }) -> DNSServerRoutes.Outcome {
    DNSServerRoutes.install(hosts, servers: [first, second], tunnelIndex: 9, heldKeys: held, table: table, proceed: proceed)
}

@Suite("Route slice: DNS server host routes")
struct DNSServerRoutesTests {
    @Test("a loopback guard takes the server from the pushed route, and not from its own host route")
    func guardedSelection() {
        let guardRow = GuardTableDouble.row(GuardRoute(prefix: prefix("198.51.100.52/31"), loopbackIndex: 1)!)
        let table = table([net, guardRow])
        #expect(!DNSServerRoutes.selectsTunnel(first, tunnelIndex: 9, table: table))
        #expect(install(table) == .ready)
        #expect(DNSServerRoutes.selectsTunnel(first, tunnelIndex: 9, table: table))
        #expect(DNSServerRoutes.remove(hosts, table: table).isEmpty && table.rows == [net, guardRow])
    }

    @Test("a key held by a lease or by any row is refused before its write; the ones added before it go")
    func heldKey() {
        let named = table()
        #expect(install(named, held: [hosts[1].prefix]) == .failed && named.rows == [net])
        let foreign = KernelRoute(prefix: hosts[1].prefix, gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(RTF_UP | RTF_HOST))
        let occupied = table([net, foreign])
        #expect(install(occupied) == .failed && occupied.rows == [net, foreign])
        #expect(!occupied.operations.contains(.add(hosts[1])) && !occupied.operations.contains(.delete(hosts[1])))
    }

    @Test("refused between two writes: interrupted, the first one gone")
    func interrupted() {
        let table = table()
        var asked = 0
        #expect(install(table, proceed: { asked += 1; return asked < 2 }) == .interrupted)
        #expect(asked == 2 && table.rows == [net] && !table.operations.contains(.add(hosts[1])))
    }

    @Test("a removal that fails names exactly the routes left")
    func unresolved() {
        let table = table()
        table.failures[.add(hosts[1])] = .exists
        table.failures[.delete(hosts[0])] = .timedOut
        #expect(install(table) == .unresolved([hosts[0]]))
        #expect(table.rows == [net, RouteTableDouble.row(for: hosts[0])])
    }

    @Test("an add that failed ambiguously with a matching row there: the row is never deleted, and is named as left")
    func ambiguousAdd() {
        let table = table()
        table.writtenThenTimedOut = [hosts[1]]
        #expect(install(table) == .unresolved([hosts[1]]))
        #expect(!table.operations.contains(.delete(hosts[1])) && table.operations.contains(.delete(hosts[0])))
        #expect(table.rows == [net, RouteTableDouble.row(for: hosts[1])])
    }

    @Test("a row replaced by another writer is never deleted, and counts as unproven")
    func replaced() {
        let foreign = KernelRoute(prefix: hosts[0].prefix, gateway: .link(index: 12), interfaceIndex: 12, flags: UInt32(RTF_UP | RTF_HOST))
        let table = table([net, foreign])
        #expect(DNSServerRoutes.remove([hosts[0]], table: table) == [hosts[0]] && table.rows == [net, foreign])
    }

    @Test("a host row cloned from this tunnel's network route is no conflict; one on another interface is")
    func clones() {
        func clone(_ index: UInt32) -> KernelRoute {
            KernelRoute(prefix: hosts[0].prefix, gateway: .link(index: index), interfaceIndex: index, flags: UInt32(RTF_UP | RTF_HOST | RTF_WASCLONED))
        }
        let ours = table([net, clone(9)])
        ours.failures[.add(hosts[0])] = .timedOut
        // The add is attempted; with nothing written, the clone is not a leftover.
        #expect(install(ours) == .failed && ours.operations.contains(.add(hosts[0])))
        let other = table([net, clone(4)])
        #expect(install(other) == .failed && !other.operations.contains(.add(hosts[0])))
    }
}

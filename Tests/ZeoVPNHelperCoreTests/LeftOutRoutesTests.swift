import Darwin
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// The ranges the user leaves out of a VPN, in the pure plans and in the proof
// against the kernel's rows. Documentation addresses only.

private typealias F = CrossLeaseFixture
private typealias Push = CrossLeaseFixture.Push
private let a = F.Lease.number(1), b = F.Lease.number(2)

private func row(_ text: String, index: UInt32 = 9) -> KernelRoute {
    KernelRoute(prefix: F.prefix(text), gateway: .link(index: index), interfaceIndex: index, flags: UInt32(RTF_UP | RTF_STATIC))
}

@Suite("Routes the user leaves out")
struct LeftOutRoutesTests {
    @Test("an added route goes into the tunnel beside the reported ones; the gateway's exclude and the user's still win")
    func added() throws {
        var net = F.Network()
        let plan = try net.connect(a, Push(v4: ["203.0.113.0/24"], v4Exclude: ["198.51.100.128/25", "192.0.2.0/24"], leftOut: ["198.51.100.0/26"],
                                           added: ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]))
        #expect(plan.outcome == .planned)
        #expect(Set(plan.tunnelRoutes.map(\.prefix.rawValue)) == ["203.0.113.0/24", "198.51.100.64/26"])
        #expect(plan.skipped.contains { $0.prefix == F.prefix("192.0.2.0/24") && $0.reason == .excluded })
    }

    @Test("a gateway that reports no route: only the added ones are planned, and none without them")
    func onlyAdded() throws {
        var net = F.Network()
        #expect(try net.connect(a, Push(added: ["203.0.113.0/24"])).tunnelRoutes.map(\.prefix) == [F.prefix("203.0.113.0/24")])
        #expect(try net.connect(b, Push()).outcome == .noSplitRoutes)
    }

    @Test("an added route another VPN holds comes when that VPN ends")
    func addedTakeover() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        try net.connect(b, Push(added: ["203.0.113.0/24"]))
        #expect(net.installed(b).isEmpty)
        try net.release(a)
        #expect(net.installed(b) == [F.prefix("203.0.113.0/24")])
    }

    @Test("with an added route a plan over the cap is refused, never cut")
    func addedCap() throws {
        var net = F.Network()
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) {
            try net.connect(a, Push(v4: ["198.51.100.0/24", "203.0.113.0/24"], added: ["198.51.100.0/25"]), cap: 2)
        }
        // Also when the gateway reports the added range itself: the user asked for it, so it is never dropped in silence.
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) {
            try net.connect(a, Push(v4: ["198.51.100.0/24", "203.0.113.0/24"], added: ["203.0.113.0/24"]), cap: 1)
        }
        #expect(net.view.tunnelRoutes.isEmpty)
    }

    @Test("a takeover that would pass the cap is refused: the VPN keeps its routes, and the other one's release completes")
    func addedTakeoverOverCap() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24"]))
        try net.connect(b, Push(v4: ["198.51.100.0/25", "198.51.100.128/25"], added: ["203.0.113.0/24"]))
        let before = Set(net.installed(b))
        let release = try RouteReleasePlan.make(net.releaseInput(a), maximumTunnelRoutes: 2)
        #expect(release.takeovers.map(\.outcome) == [.refused(.plan(.limitExceeded))])
        #expect(before.count == 2 && Set(release.ownership.tunnelRoutes.map(\.route.prefix)) == before)
        #expect(release.ownership.tunnelRoutes.allSatisfy { $0.owner == b.id })
    }

    @Test("a left-out range is cut from the pushed route, beside the gateway's own excludes and in both families")
    func cut() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24"], v4Exclude: ["203.0.113.128/26"], v6: ["2001:db8:1::/48"],
                                leftOut: ["203.0.113.0/25", "2001:db8:1::/49"]))
        #expect(Set(net.installed(a)) == Set(["203.0.113.192/26", "2001:db8:1:8000::/49"].map(F.prefix)))
    }

    @Test("a range left out as pushed, or inside a wider left-out one, is skipped whole and nothing is routed",
          arguments: ["203.0.113.0/24", "203.0.112.0/22"])
    func whole(leftOut: String) throws {
        var net = F.Network()
        let plan = try net.connect(a, Push(v4: ["203.0.113.0/24"], leftOut: [leftOut]))
        #expect(plan.outcome == .planned && plan.tunnelRoutes.isEmpty && plan.protections.isEmpty)
        #expect(plan.skipped == [.init(prefix: F.prefix("203.0.113.0/24"), reason: .excluded)])
    }

    @Test("two pushed routes over the same addresses are both cut")
    func overlappingIncludes() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24", "203.0.113.0/25"], leftOut: ["203.0.113.0/26"]))
        #expect(Set(net.installed(a)) == Set(["203.0.113.64/26", "203.0.113.128/25"].map(F.prefix)))
    }

    @Test("a release gives the remaining VPN only what its user did not leave out")
    func takeover() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/26", "203.0.113.64/26"]))
        try net.connect(b, Push(v4: ["203.0.113.0/25"], leftOut: ["203.0.113.0/26"]))
        #expect(net.installed(b).isEmpty)
        try net.release(a)
        #expect(net.installed(b) == [F.prefix("203.0.113.64/26")])
    }

    @Test("a VPN that leaves a range out does not stop the other one from routing it")
    func otherVPN() throws {
        var net = F.Network()
        try net.connect(a, Push(v4: ["203.0.113.0/24"], leftOut: ["203.0.113.0/24"]))
        try net.connect(b, Push(v4: ["203.0.113.0/24"]))
        #expect(net.installed(a).isEmpty && net.installed(b) == [F.prefix("203.0.113.0/24")])
    }

    @Test("cuts that make more routes than the cap refuse the plan: nothing the user kept is dropped")
    func overCap() throws {
        var net = F.Network()
        let scattered = (0..<64).map { "198.18.\($0 * 4).1/32" }
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try net.connect(a, Push(v4: ["198.18.0.0/15"], leftOut: scattered)) }
        // A /26 cut from a /24 leaves two routes: one more than this cap.
        let one = Push(v4: ["203.0.113.0/24"], leftOut: ["203.0.113.0/26"])
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) { try net.connect(a, one, cap: 1) }
        #expect(net.view.tunnelRoutes.isEmpty)
        try net.connect(a, one, cap: 2)
        #expect(net.installed(a).count == 2)
    }

    @Test("as many routes as before the cuts can still drop one the user kept: refused, while a plan without the user's cuts is capped as before")
    func sameCountOverCap() throws {
        let pushed = ["198.51.100.0/25", "203.0.113.0/26", "203.0.113.64/26"]
        var plain = F.Network()
        let plan = try plain.connect(a, Push(v4: pushed), cap: 2)
        #expect(plain.installed(a) == pushed.prefix(2).map(F.prefix) && plan.skipped.map(\.reason) == [.overCap])
        // The first route becomes two and the third goes: three routes again.
        var net = F.Network()
        #expect(throws: RouteSlicePlan.Refusal.limitExceeded) {
            try net.connect(a, Push(v4: pushed, leftOut: ["198.51.100.0/27", "203.0.113.64/26"]), cap: 2)
        }
        #expect(net.view.tunnelRoutes.isEmpty)
    }

    @Test("proof: any row on the tunnel that touches a range counts, wider or nested; other interfaces do not")
    func proof() {
        func check(_ rows: [KernelRoute], ranges: [String] = ["203.0.113.0/25"]) -> RouteStanding {
            LeftOutRoutes(ranges: ranges.map(F.prefix), tunnelIndex: 9, hosts: [F.address("203.0.113.7"), F.address("2001:db8:9::1")])
                .check(table: RouteTableDouble(rows: rows))
        }
        #expect(check([row("203.0.113.128/25"), row("203.0.113.0/25", index: 4)]) == .standing)
        for touching in ["203.0.113.0/25", "203.0.113.0/24", "203.0.113.64/27", "203.0.113.8/32", "0.0.0.0/0"] {
            #expect(check([row(touching)]) == .leftOutRouted, "\(touching)")
        }
        // The tunnel's own address may lie in a range; a network row there may not.
        #expect(check([row("203.0.113.7/32")]) == .standing && check([row("203.0.113.6/31")]) == .leftOutRouted)
        #expect(check([row("2001:db8:9::1/128")], ranges: ["2001:db8:9::/64"]) == .standing)
        #expect(check([row("2001:db8:9::/64")], ranges: ["2001:db8:9::/64"]) == .leftOutRouted)
        // A scoped row carries traffic bound to the tunnel, whoever wrote it.
        let scoped = KernelRoute(prefix: F.prefix("203.0.113.64/27"), gateway: .link(index: 9), interfaceIndex: 9,
                                 flags: UInt32(RTF_UP | RTF_STATIC | RTF_IFSCOPE))
        #expect(check([scoped]) == .leftOutRouted)
        // No special-purpose range is excused either.
        #expect(check([row("127.0.0.0/8")], ranges: ["127.0.0.0/8"]) == .leftOutRouted)
    }

    @Test("proof: an unreadable table proves nothing, a proven failure is never hidden by it, and no range reads nothing")
    func unreadable() {
        struct NoV6: RouteTable {
            let rows: [KernelRoute]
            func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
                guard family == .ipv4 else { throw RouteTableError.timedOut }
                return rows
            }
            func get(_: IPPrefix, scope: UInt32?) throws -> KernelRoute? { nil }
            func add(_: RouteRequest) throws {}
            func change(_: RouteRequest) throws {}
            func delete(_: RouteRequest) throws {}
        }
        func leftOut(_ ranges: [String]) -> LeftOutRoutes { .init(ranges: ranges.map(F.prefix), tunnelIndex: 9, hosts: []) }
        let both = leftOut(["203.0.113.0/25", "2001:db8:1::/48"])
        for _ in 0..<8 {
            #expect(both.check(table: NoV6(rows: [row("203.0.113.0/25")])) == .leftOutRouted)
            #expect(both.check(table: NoV6(rows: [])) == .unreadable)
        }
        #expect(leftOut(["2001:db8:1::/48"]).check(table: NoV6(rows: [])) == .unreadable)
        let table = RouteTableDouble()
        #expect(leftOut([]).check(table: table) == .standing && table.operations.isEmpty)

        let own = RouteRequest(prefix: F.prefix("2001:db8:2::/48"), gateway: .link(index: 9), interfaceIndex: 9, scoped: false)
        #expect(RouteStanding.check([own], leftOut: both, table: NoV6(rows: [row("203.0.113.0/25")])) == .leftOutRouted)
        #expect(RouteStanding.check([own], leftOut: leftOut(["203.0.113.0/25"]), table: NoV6(rows: [])) == .unreadable)
        #expect(RouteStanding.check([own], leftOut: both, table: RouteTableDouble()) == .lost)
    }
}

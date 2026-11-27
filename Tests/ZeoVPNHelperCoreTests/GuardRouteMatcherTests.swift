import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// The `/31` loopback reject guard's readback, from synthetic dump rows.
/// Values are synthetic documentation addresses.
struct GuardRouteMatcherTests {
    private let prefix = IPPrefix(rawValue: "198.51.100.52/31")!
    private let loopback: UInt32 = 1
    private var guardRoute: GuardRoute { GuardRoute(prefix: prefix, loopbackIndex: loopback)! }
    private let expected = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT | RTF_PRCLONING)

    private func row(_ prefix: IPPrefix? = nil, gateway: KernelRoute.Gateway? = nil, index: UInt32? = nil, flags: UInt32? = nil) -> KernelRoute {
        KernelRoute(prefix: prefix ?? self.prefix, gateway: gateway ?? .link(index: loopback), interfaceIndex: index ?? loopback,
                    flags: flags ?? expected)
    }

    @Test("only an IPv4 /31 on a valid loopback index is a guard identity")
    func identity() {
        #expect(GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.53/32")!, loopbackIndex: 1) == nil)
        #expect(GuardRoute(prefix: IPPrefix(rawValue: "2001:db8::/127")!, loopbackIndex: 1) == nil)
        #expect(GuardRoute(prefix: prefix, loopbackIndex: 0) == nil)
        #expect(GuardRoute(prefix: prefix, loopbackIndex: 65_536) == nil)
    }

    @Test("one exact row matches; bookkeeping flags are ignored; other prefixes do not count")
    func matching() {
        let unrelated = row(IPPrefix(rawValue: "198.51.100.54/31")!, flags: UInt32(RTF_UP))
        #expect(GuardRouteMatcher.observe(guardRoute, in: [row(), unrelated]) == .matching)
        #expect(GuardRouteMatcher.observe(guardRoute, in: [row(flags: expected | UInt32(RTF_DONE))]) == .matching)
    }

    @Test("absence needs a complete dump; an unreadable dump is never absence")
    func absence() {
        #expect(GuardRouteMatcher.observe(guardRoute, in: []) == .absent)
        #expect(GuardRouteMatcher.observe(guardRoute, in: nil) == nil)
    }

    @Test("a duplicate, scoped or otherwise different row for the prefix is foreign")
    func foreign() {
        let variants: [[KernelRoute]] = [
            [row(), row()],
            [row(), row(index: 4, flags: expected | UInt32(RTF_IFSCOPE))],
            [row(flags: expected & ~UInt32(RTF_REJECT))],
            [row(flags: expected & ~UInt32(RTF_PRCLONING))],
            [row(flags: expected | UInt32(RTF_BLACKHOLE))],
            [row(flags: expected | UInt32(RTF_GATEWAY))],
            [row(flags: expected & ~UInt32(RTF_PROTO1))],
            [row(index: 4)],
            [row(gateway: .link(index: 4))],
            [row(gateway: .address(IPAddressLiteral(rawValue: "192.0.2.1")!, scope: 0))],
            [row(gateway: KernelRoute.Gateway.none)],
        ]
        for rows in variants { #expect(GuardRouteMatcher.observe(guardRoute, in: rows) == .foreign) }
    }
}

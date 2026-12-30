#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

private func net(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }

/// PRD #93: what the app shows about connected VPNs with routes for the same addresses.
@Suite("Same addresses", .timeLimit(.minutes(1)))
@MainActor
struct SameAddressesTests {
    private static let a = ProfileID(), b = ProfileID(), c = ProfileID()
    private static let names = [a: "Profile A", b: "Profile B", c: "Profile C"]

    private static func overlap(_ used: [ProfileID?], digest: String? = "d", second: ProfileID = b) -> RouteOverlap {
        RouteOverlap(first: a, second: second, parts: used.enumerated().map { .init(prefix: net("192.0.2.\($0.offset * 4)/30"), used: $0.element) },
                     digest: digest)
    }

    @Test("the popover's sentence for each case")
    func sentences() throws {
        let start = "Profile A and Profile B both have routes for some of the same addresses. "
        func shown(_ used: [ProfileID?]) -> String? { SameAddressesDisplay([Self.overlap(used)], names: Self.names)?.text }
        #expect(shown([Self.a]) == start + "Of your VPNs, Profile A is used for them.")
        #expect(shown([Self.b, Self.b]) == start + "Of your VPNs, Profile B is used for them.")
        #expect(shown([Self.a, Self.b]) == start + "Each is used for some of them.")
        for used in [[nil], [Self.c], [Self.a, Self.c], [Self.a, Self.b, Self.c]] {
            #expect(shown(used) == start + "Open Details to see the addresses.")
        }
        let one = try #require(SameAddressesDisplay([Self.overlap([Self.a])], names: Self.names))
        #expect(one.details == Self.a && one.pair == .init(first: Self.a, second: Self.b, digest: "d"))
        // Not known in full: it cannot be turned off.
        #expect(SameAddressesDisplay([Self.overlap([nil], digest: nil)], names: Self.names)?.pair == nil)
        let two = try #require(SameAddressesDisplay([Self.overlap([Self.a]), Self.overlap([Self.c], second: Self.c)], names: Self.names))
        #expect(two.text == "2 pairs of connected VPNs have routes for some of the same addresses.")
        #expect(two.pair == nil && two.details == Self.a)
        #expect(SameAddressesDisplay([], names: Self.names) == nil)
    }

    @Test("the page lists at most eight ranges, names the VPN that is used, and says what it does not know")
    func page() {
        let known = SharedAddressesDisplay(Self.overlap(Array(repeating: Self.a, count: 13)), on: Self.a, names: Self.names)
        #expect(known.title == "Same addresses as Profile B")
        #expect(known.lines.count == 9 && known.lines.first == "192.0.2.0/30: Profile A is used" && known.lines.last == "and 5 more")
        #expect(known.notes == ["Single addresses can differ."])
        let cut = SharedAddressesDisplay(Self.overlap([nil], digest: nil), on: Self.b, names: Self.names)
        #expect(cut.title == "Same addresses as Profile A" && cut.lines == ["192.0.2.0/30"])
        #expect(cut.notes == ["The list may be incomplete.", "Which VPN is used is not known."])
    }

    // MARK: The model

    /// Three profiles; readings are confirmed by hand.
    @MainActor
    private struct World {
        let h: UIHarness
        let delays = HeldDelays()
        let first: VPNProfile
        let second: VPNProfile
        let third: VPNProfile
        var model: AppModel { h.model }

        init(beforeLoad: ((URL) async throws -> Void)? = nil) async throws {
            first = try UIFixtures.profile("Profile A")
            second = try UIFixtures.profile("Profile B")
            third = try UIFixtures.profile("Profile C")
            h = try await UIHarness.make(profiles: [first, second, third], beforeLoad: beforeLoad)
            h.model.overlapSettle = { [delays] in
                await delays.sleep(.seconds(2))
                try Task.checkCancellation()
            }
        }

        func connect(_ profile: VPNProfile, _ include: String, skippedFor owner: VPNProfile? = nil, reconnecting: Bool = false,
                     reported: Bool = true) throws {
            let attempt = model.runtimeStates[profile.id]?.attemptID ?? AttemptID()
            var details = RuntimeConnectionDetails(attemptID: attempt)
            details.isReconnecting = reconnecting
            details.metadata = try EngineNetworkMetadata(
                ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "203.0.113.200")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!),
                ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [net(include)],
                ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
                gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.10")!, overflow: [])
            details.network = !reported ? nil : try EngineNetworkReport(
                installedRouteCount: owner == nil ? 1 : 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                skipped: owner.map { [.owned(net(include), by: $0.id)] } ?? [], skippedOverflow: 0, dnsServersNotApplied: 0,
                dnsDomainsNotApplied: 0, failure: nil)
            model.runtimeStates[profile.id] = .connected(attempt)
            model.connectionDetails[profile.id] = details
            model.readRouteOverlaps()
        }

        func disconnect(_ profile: VPNProfile) {
            model.runtimeStates[profile.id] = .disconnected
            model.connectionDetails[profile.id] = .empty
            model.readRouteOverlaps()
        }

        /// Lets every waiting reading end, the cancelled ones too.
        func settle() async {
            guard model.overlapReading != nil else { return }
            _ = await eventually {
                delays.release()
                return model.overlapReading == nil
            }
        }

        func cleanUp() {
            delays.release()
            try? FileManager.default.removeItem(at: h.base)
        }
    }

    @Test("the line shows after a confirmed reading, and goes at once when either VPN ends")
    func line() async throws {
        let w = try await World()
        defer { w.cleanUp() }
        try w.connect(w.first, "198.51.100.0/24")
        #expect(w.model.overlapReading == nil)
        try w.connect(w.second, "198.51.100.0/28")
        #expect(w.model.popoverDisplay.sameAddresses == nil && w.model.overlapReading != nil)
        await w.settle()
        #expect(w.model.popoverDisplay.sameAddresses?.text.hasSuffix("Of your VPNs, Profile B is used for them.") == true)
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.title) == ["Same addresses as Profile B"])
        #expect(w.model.sharedAddresses(of: w.second.id).map(\.title) == ["Same addresses as Profile A"])
        w.disconnect(w.first)
        #expect(w.model.popoverDisplay.sameAddresses == nil && w.model.sharedAddresses(of: w.second.id).isEmpty)
        #expect(w.model.overlapReading == nil)
    }

    @Test("one mixed reading, and any reading while a tunnel recovers, changes nothing")
    func mixedReading() async throws {
        let w = try await World()
        defer { w.cleanUp() }
        try w.connect(w.first, "198.51.100.0/24")
        try w.connect(w.second, "198.51.100.0/28")
        // The next report takes the overlap away before the reading counts.
        try w.connect(w.second, "192.0.2.0/24")
        #expect(w.model.overlapReading == nil)
        w.delays.release()
        try await Task.sleep(for: .milliseconds(50))
        #expect(w.model.routeOverlaps.isEmpty)

        try w.connect(w.second, "198.51.100.0/28")
        await w.settle()
        let shown = w.model.routeOverlaps
        #expect(shown.count == 1)
        try w.connect(w.second, "192.0.2.0/24", reconnecting: true)
        #expect(w.model.overlapReading == nil && w.model.routeOverlaps == shown)
        try w.connect(w.second, "198.51.100.0/28")
        #expect(w.model.overlapReading == nil && w.model.routeOverlaps == shown)
    }

    @Test("the name of a third VPN goes at once when it ends, also while another one recovers; the addresses stay")
    func thirdEnds() async throws {
        let w = try await World()
        defer { w.cleanUp() }
        try w.connect(w.first, "198.51.100.0/24")
        try w.connect(w.second, "198.51.0.0/16")
        try w.connect(w.third, "198.51.100.0/26")
        await w.settle()
        #expect(w.model.sharedAddresses(of: w.first.id).first?.lines.first == "198.51.100.0/26: Profile C is used")
        try w.connect(w.second, "198.51.0.0/16", reconnecting: true)
        w.disconnect(w.third)
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.lines) == [["198.51.100.0/24"]])
        #expect(w.model.popoverDisplay.sameAddresses?.text.hasSuffix("Open Details to see the addresses.") == true)
        try w.connect(w.second, "198.51.0.0/16")
        await w.settle()
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.lines) == [["198.51.100.0/24: Profile A is used"]])
    }

    @Test("no VPN is named while a connected one has no report yet")
    func missingReport() async throws {
        let w = try await World()
        defer { w.cleanUp() }
        try w.connect(w.first, "198.51.100.0/24")
        try w.connect(w.second, "198.51.0.0/16")
        await w.settle()
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.lines) == [["198.51.100.0/24: Profile A is used"]])
        try w.connect(w.third, "198.51.100.0/24", reported: false)
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.lines) == [["198.51.100.0/24"]])
        #expect(w.model.overlapReading == nil)
        try w.connect(w.third, "198.51.100.0/24", skippedFor: w.first)
        await w.settle()
        #expect(w.model.sharedAddresses(of: w.first.id).map(\.title) == ["Same addresses as Profile B", "Same addresses as Profile C"])
        #expect(w.model.sharedAddresses(of: w.first.id).allSatisfy { $0.lines == ["198.51.100.0/24: Profile A is used"] })
    }

    @Test("Don't show again holds for these addresses whichever VPN is used, and not for others; the page keeps its section")
    func dismissed() async throws {
        let w = try await World()
        defer { w.cleanUp() }
        try w.connect(w.first, "192.0.2.0/24")
        try w.connect(w.second, "192.0.2.0/24", skippedFor: w.first)
        await w.settle()
        let pair = try #require(w.model.popoverDisplay.sameAddresses?.pair)
        #expect(await w.model.hideSameAddresses(pair) == nil)
        #expect(w.model.popoverDisplay.sameAddresses == nil)
        #expect(w.model.sharedAddresses(of: w.first.id).count == 1)

        // Connected in the other order.
        w.disconnect(w.first)
        w.disconnect(w.second)
        try w.connect(w.second, "192.0.2.0/24")
        try w.connect(w.first, "192.0.2.0/24", skippedFor: w.second)
        await w.settle()
        #expect(w.model.routeOverlaps.first?.parts.first?.used == w.second.id)
        #expect(w.model.popoverDisplay.sameAddresses == nil)

        try w.connect(w.second, "192.0.2.0/28")
        try w.connect(w.first, "192.0.2.0/24")
        await w.settle()
        #expect(w.model.popoverDisplay.sameAddresses != nil)
    }

    @Test("a choice that cannot be saved leaves the line and says why")
    func refused() async throws {
        let w = try await World(beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { w.cleanUp() }
        try w.connect(w.first, "198.51.100.0/24")
        try w.connect(w.second, "198.51.100.0/28")
        await w.settle()
        let pair = try #require(w.model.popoverDisplay.sameAddresses?.pair)
        #expect(await w.model.hideSameAddresses(pair) == .localPreferences(.newerVersion))
        #expect(w.model.popoverDisplay.sameAddresses != nil)
    }
}
#endif

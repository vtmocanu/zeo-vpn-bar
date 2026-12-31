#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

@Suite("A VPN that takes a large share of all public addresses", .timeLimit(.minutes(1)))
@MainActor
struct LargeShareTests {
    /// Connected with this many of the widest routes, all public. Built from
    /// numbers, so that no text here is an address of someone.
    private static func connect(_ profile: VPNProfile, _ count: Int, in model: AppModel, reconnecting: Bool = false, reported: Bool = true, overflow: Int = 0) throws {
        let attempt = model.runtimeStates[profile.id]?.attemptID ?? AttemptID()
        var details = RuntimeConnectionDetails(attemptID: attempt)
        details.isReconnecting = reconnecting
        details.metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "203.0.113.200")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.255"))),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: (11..<11 + count).map { try #require(IPPrefix(rawValue: "\($0).0.0.0/8")) },
            ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
            gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.10")), overflow: [])
        // More is left out than listed only once the list is full.
        let skipped = try (0..<(overflow > 0 ? EngineNetworkReport.maximumSkipped : 0)).map {
            EngineNetworkReport.Skipped(prefix: try #require(IPPrefix(rawValue: "192.0.2.\($0)/32")), reason: .overCap)
        }
        details.network = !reported ? nil : try EngineNetworkReport(
            installedRouteCount: count, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: skipped,
            skippedOverflow: overflow, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        model.runtimeStates[profile.id] = .connected(attempt)
        model.connectionDetails[profile.id] = details
    }

    private static func texts(_ h: UIHarness) -> [String] { h.model.popoverDisplay.largeShares.map(\.text) }

    @Test("a line for each such VPN while it is connected and its routes are known")
    func line() async throws {
        let first = try UIFixtures.profile("Profile A"), second = try UIFixtures.profile("Profile B")
        let h = try await UIHarness.make(profiles: [first, second])
        defer { try? FileManager.default.removeItem(at: h.base) }
        #expect(Self.texts(h).isEmpty)
        try Self.connect(first, 11, in: h.model)
        #expect(Self.texts(h).isEmpty && h.model.largeShare(of: first.id) == nil)
        try Self.connect(first, 12, in: h.model)
        try Self.connect(second, 28, in: h.model, overflow: 1)
        #expect(Self.texts(h) == ["Profile A has routes for about 5% of all internet addresses.", "Profile B has routes for up to about 12% of all internet addresses."])
        #expect(h.model.largeShare(of: first.id)?.text == "This VPN has routes for about 5% of all internet addresses.")

        try Self.connect(first, 12, in: h.model, reconnecting: true)
        try Self.connect(second, 28, in: h.model, reported: false)
        #expect(Self.texts(h).isEmpty)
        try Self.connect(first, 12, in: h.model)
        #expect(Self.texts(h).count == 1)
        h.model.runtimeStates[first.id] = .disconnected
        #expect(Self.texts(h).isEmpty && h.model.largeShare(of: first.id) == nil)
    }

    @Test("Don't show again holds for this VPN until the number shown is 5 higher, also after a restart; the page keeps the sentence")
    func dismissed() async throws {
        let first = try UIFixtures.profile("Profile A"), second = try UIFixtures.profile("Profile B")
        let h = try await UIHarness.make(profiles: [first, second])
        defer { try? FileManager.default.removeItem(at: h.base) }
        try Self.connect(first, 12, in: h.model)
        try Self.connect(second, 12, in: h.model)
        let share = try #require(h.model.popoverDisplay.largeShares.first)
        #expect(await h.model.hideLargeShare(share) == nil)
        #expect(h.model.popoverDisplay.largeShares.map(\.id) == [second.id])
        #expect(h.model.largeShare(of: first.id) != nil)

        let next = await h.restarted()
        // 22 of them are 9.97 percent, 23 are 10.4.
        try Self.connect(first, 22, in: next.model)
        #expect(Self.texts(next).isEmpty)
        try Self.connect(first, 23, in: next.model)
        #expect(Self.texts(next) == ["Profile A has routes for about 10% of all internet addresses."])
        // Turned off again, now from there.
        #expect(await next.model.hideLargeShare(try #require(next.model.popoverDisplay.largeShares.first)) == nil)
        #expect(Self.texts(next).isEmpty)
    }

    @Test("a choice that cannot be saved leaves the line and says why")
    func refused() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await UIHarness.make(profiles: [profile], beforeLoad: { directory in
            try Data(#"{"schemaVersion":2}"#.utf8).write(to: directory.appendingPathComponent("local-preferences.json"))
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        try Self.connect(profile, 12, in: h.model)
        let share = try #require(h.model.popoverDisplay.largeShares.first)
        #expect(await h.model.hideLargeShare(share) == .localPreferences(.newerVersion))
        #expect(Self.texts(h).count == 1)
    }
}
#endif

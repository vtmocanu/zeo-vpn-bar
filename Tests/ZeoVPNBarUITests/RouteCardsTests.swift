import AppKit
import Foundation
import PrivilegedIPC
import SwiftUI
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #50 M1.
@Suite("Routes and names cards", .timeLimit(.minutes(1)))
@MainActor
struct RouteCardsTests {
    private typealias Report = EngineNetworkReport
    private static let other = ProfileID()

    private static func report(
        installed: Int = 3, protection: Int = 0, reused: Int = 0, skipped: [Report.Skipped] = [], overflow: Int = 0,
        failure: Report.Failure? = nil, dns: Report.DNSState? = nil, plan: Report.DNSPlan? = nil,
        domains: [Report.SkippedDNSDomain] = [], hold: Report.DNSHold? = nil, added: [String] = [], servers: [String] = [],
        addedRoutes: [String] = [], usesNames: Bool = true, usesRoutes: Bool = true
    ) throws -> Report {
        try Report(installedRouteCount: installed, protectionRouteCount: protection, reusedHostRouteCount: reused, retainedProtectionCount: 0,
                   skipped: skipped, skippedOverflow: overflow, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: failure,
                   dns: dns, dnsPlan: plan, dnsSkippedDomains: domains, dnsHold: hold,
                   addedRoutes: addedRoutes.map { try prefix($0) }, addedDomains: added.map { try #require(DNSDomain(rawValue: $0)) },
                   ownDNSServers: servers.map { try #require(IPAddressLiteral(rawValue: $0)) }, usesGatewayNames: usesNames, usesGatewayRoutes: usesRoutes)
    }

    private static func plan(skipping: Bool = false) throws -> Report.DNSPlan {
        try .init(servers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))], matchDomainCount: 2,
                  skippedServers: skipping ? [.init(server: #require(IPAddressLiteral(rawValue: "192.0.2.53")), reason: .localNetwork)] : [])
    }

    private static func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }

    private static func cards(_ report: Report, metadata: EngineNetworkMetadata?, shared: [SharedAddressesDisplay] = []) -> RouteCardsDisplay {
        RouteCardsDisplay(report, metadata: metadata, shared: shared, profileNames: [other: "Lab"])
    }

    private static func lines(_ card: RouteCardsDisplay.Card, _ title: String) -> [String]? {
        card.parts.first { $0.title == title }?.lines
    }

    @Test("what the server offered is said once for each family, and nothing when it is unclear")
    func offers() throws {
        func routes(_ ipv4: AllTrafficOffer, _ ipv6: AllTrafficOffer, skipped: [Report.Skipped] = [], added: [String] = []) throws -> RouteCardsDisplay.Card {
            let base = try ConnectionDetailsUITests.metadata()
            return Self.cards(try Self.report(skipped: skipped, addedRoutes: added), metadata: try EngineNetworkMetadata(
                ipv4: base.ipv4, ipv6: base.ipv6, mtu: base.mtu, dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [],
                ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: base.gatewayAddress, overflow: [],
                allTrafficIPv4: ipv4, allTrafficIPv6: ipv6)).routes
        }
        func sentences(_ card: RouteCardsDisplay.Card) -> [String] { card.parts.flatMap(\.notes) }
        #expect(sentences(try routes(.none, .unclear)).isEmpty)
        func noList(_ traffic: String) -> String {
            "Zeo received no list of networks to include from this VPN. It would normally carry \(traffic), but Zeo does not do that yet."
        }
        let advice = " Add the networks you need under Routes and DNS in its settings."
        #expect(sentences(try routes(.byProtocol, .byProtocol)) == [noList("all your traffic") + advice])
        #expect(sentences(try routes(.byProtocol, .none)) == [noList("all your IPv4 traffic") + advice])
        #expect(sentences(try routes(.none, .byProtocol)) == [noList("all your IPv6 traffic") + advice])
        // Who has added some needs no advice.
        #expect(sentences(try routes(.byProtocol, .none, added: ["198.51.100.0/24"])) == [noList("all your IPv4 traffic")])
        let explicit = "This VPN reported a route for all IPv4 addresses. Zeo did not use it."
        #expect(sentences(try routes(.explicit, .unclear)) == [explicit])
        // The helper names the route too: still one sentence.
        #expect(sentences(try routes(.explicit, .unclear, skipped: [.init(prefix: Self.prefix("0.0.0.0/0"), reason: .requiresFullTunnel)])) == [explicit])
    }

    @Test("the routes card has the helper's number, the gateway's ranges as asked for, the skips and the shared addresses")
    func routes() throws {
        let metadata = try ConnectionDetailsUITests.metadata()
        let overlap = RouteOverlap(first: Self.other, second: ProfileID(), parts: [.init(prefix: try Self.prefix("198.51.100.64/26"), used: Self.other)], digest: "d")
        let shared = SharedAddressesDisplay(overlap, on: overlap.second, names: [Self.other: "Lab"])
        let report = try Self.report(protection: 1, reused: 2, skipped: [
            .init(prefix: Self.prefix("192.0.2.0/24"), reason: .localNetwork), .owned(Self.prefix("203.0.113.0/25"), by: Self.other),
        ])
        let card = Self.cards(report, metadata: metadata, shared: [shared]).routes
        #expect(card.summary == "3 applied" && card.problem == nil && card.state == nil)
        #expect(card.parts.map(\.title) == ["Asked for by the gateway", "Excluded by the gateway", "Left out by the helper", "Same addresses as Lab"])
        #expect(Self.lines(card, "Asked for by the gateway") == ["198.51.100.0/24", "2001:db8:1::/64"])
        #expect(Self.lines(card, "Excluded by the gateway") == ["203.0.113.0/24", "2001:db8:2::/64"])
        #expect(Self.lines(card, "Left out by the helper") == ["192.0.2.0/24: overlaps a local network", "203.0.113.0/25: used by Lab"])
        #expect(card.parts.last?.lines == ["198.51.100.64/26: Lab is used"])
        #expect(card.parts.last?.notes == shared.notes && !shared.notes.isEmpty)
        let large = RouteCardsDisplay(report, metadata: metadata, shared: [], largeShare: "It takes much.", profileNames: [:])
        #expect(large.routes.state == "It takes much." && large.names.state == Self.cards(report, metadata: metadata).names.state)
        // The fixture's DNS settings were cut, not its ranges.
        #expect(!card.notes.contains { $0.contains("than the app keeps") })
        #expect(Self.cards(report, metadata: metadata).names.notes == ["The gateway sent more DNS settings than the app keeps."])
        #expect(card.notes.contains("Beside them: 1 protection route, 2 reused host routes."))
        // No single range is called applied.
        #expect(!card.parts.flatMap(\.lines).contains { $0.contains("applied") })
    }

    @Test("what the gateway sent and the profile does not use says so, and its names are compared with no other DNS setting", arguments: [true, false])
    func notUsed(isUsed: Bool) throws {
        let metadata = try ConnectionDetailsUITests.metadata()
        let report = try Self.report(dns: .configured, plan: Self.plan(), added: ["dev.example.com"], usesNames: isUsed, usesRoutes: isUsed)
        let cards = Self.cards(report, metadata: metadata), note = isUsed ? [] : ["Not used: switched off in the profile."]
        #expect(cards.routes.parts.first { $0.title == "Asked for by the gateway" }?.notes == note)
        #expect(cards.routes.parts.first { $0.title == "Excluded by the gateway" }?.notes == [])
        #expect(cards.names.parts.first { $0.title == "Asked for by the gateway" }?.notes == note)
        var details = RuntimeConnectionDetails(attemptID: AttemptID())
        (details.metadata, details.network) = (metadata, report)
        let names = try #require(OtherDNSDisplay.names(details)).map(\.rawValue)
        #expect(names.contains("dev.example.com") && (names.count > 1) == isUsed)
    }

    @Test("a list that the helper cut, a failure, and a report without the gateway's settings")
    func routeLimits() throws {
        let many = try (0..<32).map { Report.Skipped(prefix: try Self.prefix("192.0.2.\($0)/32"), reason: .overCap) }
        let report = try Self.report(installed: 0, skipped: many, overflow: 5, failure: .routeWrite)
        let truncated = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "192.0.2.20")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.0"))),
            ipv6: nil, mtu: 1_400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [], ipv4SplitInclude: [], ipv4SplitExclude: [],
            ipv6SplitInclude: [], ipv6SplitExclude: [], gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.10")), overflow: .routePrefixes)
        let cut = Self.cards(report, metadata: truncated)
        #expect(cut.routes.notes.first == "The gateway sent more ranges than the app keeps." && cut.names.notes.isEmpty)
        #expect(Self.lines(cut.routes, "Asked for by the gateway") == ["No entries retained"])
        #expect(Self.lines(cut.names, "Asked for by the gateway") == ["None received"])
        let card = Self.cards(report, metadata: nil).routes
        #expect(card.summary == "0 applied" && card.problem == "Route plan failed: the routing table refused a change")
        #expect(card.parts.map(\.title) == ["Left out by the helper"])
        #expect(card.parts.first?.lines.count == 33 && card.parts.first?.lines.last == "and 5 more skipped")
        #expect(!card.notes.contains { $0.hasPrefix("The gateway sent more") || $0.hasPrefix("Beside them") })
    }

    @Test("the names card counts names only while DNS is configured, and lists them as asked for")
    func names() throws {
        let metadata = try ConnectionDetailsUITests.metadata()
        let skipped = [Report.SkippedDNSDomain(domain: try #require(DNSDomain(rawValue: "corp")), reason: .requiresVPNWideDNS)]
        let configured = Self.cards(try Self.report(dns: .configured, plan: Self.plan(skipping: true), domains: skipped), metadata: metadata).names
        #expect(configured.summary == "2 names" && configured.state == "DNS configured: 198.51.100.53 · 2 domains")
        #expect(Self.lines(configured, "Asked for by the gateway") == ["first.example.com", "second.example.com", "default.example.com"])
        #expect(Self.lines(configured, "DNS servers sent by the gateway") == ["192.0.2.53", "2001:db8::53"])
        #expect(Self.lines(configured, "Left out by the helper") == ["192.0.2.53: on a local network", "corp: needs VPN-wide DNS"])

        // The user's own names, also beside a hold.
        for state in [Report.DNSState.configured, .publicationHeld] {
            let own = Self.cards(try Self.report(dns: state, plan: state == .configured ? Self.plan() : nil, added: ["a.example", "b.example"], servers: ["198.51.100.53"]), metadata: metadata).names
            #expect(Self.lines(own, "Added by you") == ["a.example", "b.example"])
            #expect(Self.lines(own, "DNS servers set by you") == ["198.51.100.53"])
            // Also while the names are held, so it claims no use.
            #expect(own.parts.first { $0.title == "DNS servers set by you" }?.notes == ["Asked for in place of the gateway's."])
            #expect(Self.lines(own, "DNS servers sent by the gateway") == ["192.0.2.53", "2001:db8::53"])
        }

        for state in Report.DNSState.allCases where state != .configured {
            let takesPlan = ![.publicationHeld, .notApplied].contains(state)
            let card = Self.cards(try Self.report(dns: state, plan: takesPlan ? Self.plan() : nil), metadata: metadata).names
            #expect(card.summary == nil && card.state?.contains("configured") == false, "\(state)")
            #expect(card.state?.contains("last attempt: 198.51.100.53") == takesPlan, "\(state)")
        }
        for hold in Report.DNSHold.allCases {
            let card = Self.cards(try Self.report(dns: .publicationHeld, hold: hold), metadata: metadata).names
            #expect(card.state == "DNS held: " + RouteReportDisplay.reason(hold))
        }
        #expect(Self.cards(try Self.report(), metadata: nil).names.state == "No DNS state reported")
        for text in Report.DNSState.allCases.map({ RouteReportDisplay.dnsState($0) }) { #expect(!text.contains("protected")) }
    }

    @Test("an ended attempt keeps the helper's report in the past tense, and the cleanup warning also without one")
    func ended() throws {
        let report = try Self.report(skipped: [.owned(Self.prefix("192.0.2.0/24"), by: Self.other)], dns: .configured, plan: Self.plan())
        let ended = EndedRouteDisplay(EndedNetworkSummary(attemptID: AttemptID(), report: report, cleanupConfirmed: true), profileNames: [Self.other: "Lab"])
        let cards = try #require(ended.cards)
        #expect(ended.cleanupWarning == nil && cards.routes.summary == "3 were applied")
        #expect(cards.routes.title == "Routes of the last attempt" && cards.names.title == "Names of the last attempt")
        #expect(cards.routes.parts == [.init(title: "Left out by the helper", lines: ["192.0.2.0/24: used by Lab"])])
        #expect(cards.names.summary == nil && cards.names.state == "DNS last seen configured: 198.51.100.53 · 2 domains")
        #expect((cards.routes.notes + cards.names.notes).isEmpty)

        let unknown = EndedRouteDisplay(EndedNetworkSummary(attemptID: AttemptID(), report: nil, cleanupConfirmed: false))
        #expect(unknown.cards == nil && unknown.cleanupWarning == "Route cleanup not confirmed")
    }

    @Test("the cards stand side by side where both fit, and one below the other where not, in at most two columns")
    func layout() throws {
        let cards = Self.cards(try Self.report(dns: .configured, plan: Self.plan()), metadata: try ConnectionDetailsUITests.metadata())
        func height(_ view: some View, _ width: CGFloat) -> CGFloat {
            NSHostingController(rootView: view.frame(width: width)).sizeThatFits(in: NSSize(width: width, height: 10_000)).height
        }
        func apart(_ width: CGFloat) -> [CGFloat] { [cards.routes, cards.names].map { height(RouteCardView(card: $0), width) } }
        for width in [320, 610] as [CGFloat] {
            #expect(abs(height(RouteCardsView(cards: cards), width) - apart(width).reduce(16, +)) < 2, "\(width)")
        }
        // Each has half of the width, also in a wide window.
        for width in [620, 760, 1_400] as [CGFloat] {
            let highest = try #require(apart((width - 16) / 2).max())
            #expect(abs(height(RouteCardsView(cards: cards), width) - highest) < 2, "\(width)")
        }
    }

    @Test("route card images", .enabled(if: renderDirectory != nil))
    func pictures() throws {
        let metadata = try ConnectionDetailsUITests.metadata()
        let overlap = RouteOverlap(first: Self.other, second: ProfileID(), parts: [.init(prefix: try Self.prefix("198.51.100.64/26"), used: Self.other)], digest: "d")
        let shared = SharedAddressesDisplay(overlap, on: overlap.second, names: [Self.other: "Lab"])
        var details = RuntimeConnectionDetails(attemptID: AttemptID())
        details.interfaceName = TunnelInterfaceName(rawValue: "utun256")
        details.metadata = metadata
        let waiting = ConnectionDetailsDisplay(details)
        var full = waiting
        let skips = [Report.SkippedDNSDomain(domain: try #require(DNSDomain(rawValue: "corp")), reason: .requiresVPNWideDNS)]
        let skipped = [Report.Skipped(prefix: try Self.prefix("0.0.0.0/0"), reason: .requiresFullTunnel),
                       Report.Skipped(prefix: try Self.prefix("192.0.2.0/24"), reason: .localNetwork)]
        full.cards = Self.cards(try Self.report(protection: 1, skipped: skipped, dns: .configured, plan: Self.plan(), domains: skips), metadata: metadata, shared: [shared])
        var held = waiting
        let many = try (0..<32).map { Report.Skipped(prefix: try Self.prefix("192.0.2.\($0)/32"), reason: .overCap) }
        held.cards = Self.cards(try Self.report(installed: 0, skipped: many, overflow: 5, failure: .routeWrite, dns: .publicationHeld, hold: .notApproved), metadata: metadata)
        let ended = EndedRouteDisplay(EndedNetworkSummary(
            attemptID: AttemptID(), report: try Self.report(skipped: skipped, dns: .configured, plan: Self.plan()), cleanupConfirmed: false))
        for appearance in [NSAppearance.Name.aqua, .darkAqua] {
            for width in [700, 420] as [CGFloat] {
                for (name, display) in [("waiting", waiting), ("full", full), ("held", held)] {
                    try PopoverRenderTests.write(ConnectionDetailsView(details: display).padding(16).frame(width: width), "routes-\(name)-\(Int(width))", appearance)
                }
                try PopoverRenderTests.write(EndedRouteView(ended: ended).padding(16).frame(width: width), "routes-ended-\(Int(width))", appearance)
            }
        }
    }
}

import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

// Route slice S6b: fixed text for the helper's route report and the ended
// attempt's cleanup warning. Documentation prefixes only.

private func report(retained: Int = 0, skipped: [EngineNetworkReport.Skipped] = [], overflow: Int = 0,
                    servers: Int = 0, domains: Int = 0, failure: EngineNetworkReport.Failure? = nil) throws -> EngineNetworkReport {
    try EngineNetworkReport(installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: retained,
                            skipped: skipped, skippedOverflow: overflow, dnsServersNotApplied: servers, dnsDomainsNotApplied: domains,
                            failure: failure)
}

private func dnsReport(_ state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan? = nil,
                       skippedDomains: [EngineNetworkReport.SkippedDNSDomain] = []) throws -> EngineNetworkReport {
    try EngineNetworkReport(installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                            skipped: [], skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 1, failure: nil,
                            dns: state, dnsPlan: plan, dnsSkippedDomains: skippedDomains)
}

@Suite("Route slice: route report text")
struct RouteReportDisplayTests {
    @Test("every skip reason and failure token has specific, distinct text")
    func everyToken() {
        let reasons = EngineNetworkReport.SkipReason.allCases.map(RouteReportDisplay.reason)
        #expect(reasons.allSatisfy { !$0.isEmpty } && Set(reasons).count == reasons.count)
        let failures = EngineNetworkReport.Failure.allCases.map(RouteReportDisplay.failure)
        #expect(failures.allSatisfy { !$0.isEmpty } && Set(failures).count == failures.count)
        // The plan refuses only truncated routes, and says so.
        #expect(RouteReportDisplay.failure(.metadataOverflow) == "the gateway sent more routes than supported")
    }

    @Test("status carries the helper's DNS tokens with the details view's wording, and nothing without a DNS state")
    @MainActor func controlDNS() throws {
        var details = RuntimeConnectionDetails.empty
        details.network = try report(servers: 1)
        #expect(AppModel.controlConnection(details) == nil)
        for state in EngineNetworkReport.DNSState.allCases where state != .configured {
            details.network = try dnsReport(state)
            let dns = try #require(AppModel.controlConnection(details)?.dns)
            #expect(dns.state == state.rawValue && dns.hold == nil)
            #expect(dns.text == RouteReportDisplay.dnsState(state))
        }
        let plan = try EngineNetworkReport.DNSPlan(servers: [IPAddressLiteral(rawValue: "192.0.2.53")!], matchDomainCount: 1, skippedServers: [])
        let left = EngineNetworkReport.SkippedDNSDomain(domain: DNSDomain(rawValue: "extra.example")!, reason: .tooMany)
        details.network = try dnsReport(.configured, plan: plan, skippedDomains: [left])
        let configured = try #require(AppModel.controlConnection(details)?.dns)
        #expect(configured.text == "DNS configured: 192.0.2.53 · 1 domain" && configured.skipped == ["extra.example: over the domain limit"])
        // A name of another VPN is named with what to do; the state still says that the others work.
        let other = EngineNetworkReport.SkippedDNSDomain(domain: DNSDomain(rawValue: "lab.example")!, reason: .heldByOtherVPN)
        details.network = try dnsReport(.configured, plan: plan, skippedDomains: [other])
        let shared = try #require(AppModel.controlConnection(details)?.dns)
        #expect(shared.state == "configured" && shared.hold == nil && shared.text == configured.text)
        #expect(shared.skipped == ["lab.example: another VPN already had this name, or one above or below it, when this one connected; "
            + "to use it here, disconnect that VPN and reconnect this one"])
        // The window's warning goes along as it is; the helper's words stay.
        #expect(configured.warning == nil && shared.warning == nil)
        let warned = try #require(AppModel.controlConnection(details, dnsWarning: AppModel.silentServers)?.dns)
        #expect(warned == .init(state: shared.state, text: shared.text, skipped: shared.skipped, warning: AppModel.silentServers))
        for hold in EngineNetworkReport.DNSHold.allCases {
            details.network = try EngineNetworkReport(
                installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0, skipped: [],
                skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 1, failure: nil, dns: .publicationHeld, dnsHold: hold)
            let dns = try #require(AppModel.controlConnection(details)?.dns)
            #expect(dns.hold == hold.rawValue && dns.text == "DNS held: " + RouteReportDisplay.reason(hold))
        }
    }

    @Test("what the user left out is named apart from what the gateway excludes")
    func leftOutByUser() throws {
        func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
        let plan = try EngineNetworkReport.DNSPlan(servers: [IPAddressLiteral(rawValue: "192.0.2.53")!], matchDomainCount: 1, skippedServers: [
            .init(server: IPAddressLiteral(rawValue: "198.51.100.53")!, reason: .excluded),
            .init(server: IPAddressLiteral(rawValue: "203.0.113.53")!, reason: .excluded),
        ])
        let full = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [.init(prefix: prefix("198.51.100.0/25"), reason: .excluded), .init(prefix: prefix("203.0.113.0/24"), reason: .excluded)],
            skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 1, failure: nil, dns: .configured, dnsPlan: plan,
            leftOutRoutes: [prefix("192.0.2.128/25"), prefix("198.51.100.0/24")])
        let shown = RouteReportDisplay(full, ended: false)
        let byUser = RouteCardsDisplay.Part(title: "Left out by you", lines: ["192.0.2.128/25", "198.51.100.0/24"])
        let skippedRoutes = RouteCardsDisplay.Part(title: "Skipped routes", lines: shown.skipped)
        #expect(RouteCardsDisplay(full, metadata: nil, shared: [], profileNames: [:]).routes.parts == [byUser, skippedRoutes])
        #expect(RouteCardsDisplay(ended: full, profileNames: [:]).routes.parts == [byUser, skippedRoutes])
        #expect(shown.skipped == ["198.51.100.0/25: left out by you", "203.0.113.0/24: excluded by the gateway"])
        #expect(shown.dnsSkipped == ["198.51.100.53: in a route you left out", "203.0.113.53: excluded by the gateway"])
        #expect(RouteCardsDisplay(try report(), metadata: nil, shared: [], profileNames: [:]).routes.parts.isEmpty)
        for failure in [EngineNetworkReport.Failure.leftOutRouted, .unreadable, .routesUnverified] {
            let failed = try EngineNetworkReport(
                installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                skipped: [.init(prefix: prefix("198.51.100.0/25"), reason: .excluded)], skippedOverflow: 0, dnsServersNotApplied: 0,
                dnsDomainsNotApplied: 0, failure: failure, leftOutRoutes: [prefix("198.51.100.0/24")])
            let shown = RouteReportDisplay(failed, ended: true)
            let card = RouteCardsDisplay(ended: failed, profileNames: [:]).routes
            #expect(card.parts == [.init(title: "You asked to leave out", lines: ["198.51.100.0/24"]), .init(title: "Skipped routes", lines: shown.skipped)])
            #expect(card.problem != nil)
            #expect(shown.skipped == ["198.51.100.0/25: exclusion requested by you"])
        }
    }

    @Test("a left-out route for all addresses of a family gets one sentence, half of them gets none")
    func allAddresses() throws {
        func sentence(_ family: String) -> String { "This VPN reported a route for all \(family) addresses. Zeo did not use it." }
        func shown(_ prefixes: [String], _ reason: EngineNetworkReport.SkipReason = .requiresFullTunnel) throws -> RouteCardsDisplay.Part {
            let wide = try report(skipped: prefixes.map { .init(prefix: try #require(IPPrefix(rawValue: $0)), reason: reason) })
            let live = try #require(RouteCardsDisplay(wide, metadata: nil, shared: [], profileNames: [:]).routes.parts.first)
            #expect(RouteCardsDisplay(ended: wide, profileNames: [:]).routes.parts == [live])
            return live
        }
        let one = try shown(["0.0.0.0/0"])
        #expect(one.lines == ["0.0.0.0/0: wider than Zeo can route"] && one.notes == [sentence("IPv4")])
        #expect(try shown(["0.0.0.0/1", "128.0.0.0/1"]).notes == [sentence("IPv4")])
        #expect(try shown(["0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1"]).notes == [sentence("IPv4")])
        #expect(try shown(["::/0"]).notes == [sentence("IPv6")])
        #expect(try shown(["::/1", "8000::/1", "0.0.0.0/0"]).notes == [sentence("IPv4"), sentence("IPv6")])
        for part in [["0.0.0.0/1"], ["128.0.0.0/1"], ["0.0.0.0/1", "8000::/1"], ["198.0.0.0/7"]] { #expect(try shown(part).notes.isEmpty) }
        // Left out for another reason, it is not about its width.
        #expect(try shown(["::/0"], .familyUnavailable).notes.isEmpty)
    }

    @Test("live and ended wording, skipped lines with overflow, DNS not applied, failure")
    func wording() throws {
        let skipped = (0..<32).map { EngineNetworkReport.Skipped(prefix: IPPrefix(rawValue: "198.51.100.\($0)/32")!, reason: .localNetwork) }
        let full = try report(skipped: skipped, overflow: 2_016, servers: 1, domains: 2, failure: .changed)
        let live = RouteReportDisplay(full, ended: false)
        #expect(live.applied == "Routes applied: 2 tunnel routes, 1 protection route, 0 reused host routes")
        #expect(RouteReportDisplay(full, ended: true).applied.hasPrefix("Last attempt applied: "))
        #expect(live.skipped.count == 33 && live.skipped.first == "198.51.100.0/32: overlaps a local network")
        #expect(live.skipped.last == "and 2016 more skipped")
        #expect(live.dnsNotApplied == "DNS not applied: 1 server, 2 domains")
        // Neutral wording: the failure may follow a successful apply.
        #expect(live.failure == "Route plan failed: the network or the gateway's route policy changed")
        let quiet = RouteReportDisplay(try report(), ended: false)
        #expect(quiet.skipped.isEmpty && quiet.dnsNotApplied == nil && quiet.failure == nil)
    }

    @Test("every DNS state has distinct text; held reads as held, no state means no line, and the counts show only without a state")
    func dnsStates() throws {
        let texts = EngineNetworkReport.DNSState.allCases.map { RouteReportDisplay.dnsState($0) }
        #expect(texts.allSatisfy { !$0.isEmpty } && Set(texts).count == texts.count)
        let held = try dnsReport(.publicationHeld)
        let display = RouteReportDisplay(held, ended: false)
        #expect(display.dnsState == "DNS held: the names could not be put in place")
        let reasons = EngineNetworkReport.DNSHold.allCases.map { RouteReportDisplay.dnsState(.publicationHeld, hold: $0) }
        #expect(Set(reasons).count == reasons.count && reasons.allSatisfy { $0.hasPrefix("DNS held: ") && !$0.contains("this build") })
        // Richer details replace the counts.
        #expect(display.dnsNotApplied == nil && display.dnsSkipped.isEmpty)
        #expect(RouteReportDisplay(try report(), ended: false).dnsState == nil)
        #expect(RouteReportDisplay(try report(servers: 1, domains: 1), ended: false).dnsNotApplied == "DNS not applied: 1 server, 1 domain")
    }

    @Test("only configured calls its plan configured; failure and cleanup show the last attempt; skipped servers and domains list their reasons")
    func dnsDetails() throws {
        let plan = try EngineNetworkReport.DNSPlan(servers: [IPAddressLiteral(rawValue: "198.51.100.53")!, IPAddressLiteral(rawValue: "2001:db8::53")!],
                                                   matchDomainCount: 1,
                                                   skippedServers: [.init(server: IPAddressLiteral(rawValue: "192.0.2.1")!, reason: .noUsableRoute)])
        let skips = [EngineNetworkReport.SkippedDNSDomain(domain: DNSDomain(rawValue: "home.arpa")!, reason: .specialPurpose),
                     .init(domain: DNSDomain(rawValue: "corp")!, reason: .requiresVPNWideDNS)]
        let configured = RouteReportDisplay(try dnsReport(.configured, plan: plan, skippedDomains: skips), ended: false)
        #expect(configured.dnsState == "DNS configured: 198.51.100.53, 2001:db8::53 · 1 domain")
        #expect(configured.dnsSkipped == ["192.0.2.1: not routed through this tunnel", "home.arpa: special-purpose name", "corp: needs VPN-wide DNS"])
        #expect(RouteReportDisplay(try dnsReport(.failed, plan: plan), ended: true).dnsState
            == "DNS failed · last attempt: 198.51.100.53, 2001:db8::53 · 1 domain")
        #expect(RouteReportDisplay(try dnsReport(.cleanupPending, plan: plan), ended: true).dnsState
            == "DNS cleanup pending · last attempt: 198.51.100.53, 2001:db8::53 · 1 domain")
        // An ended attempt's cached report is history, never a live claim.
        let endedConfigured = RouteReportDisplay(try dnsReport(.configured, plan: plan), ended: true)
        #expect(endedConfigured.dnsState == "DNS last seen configured: 198.51.100.53, 2001:db8::53 · 1 domain")
        let summary = EndedNetworkSummary(attemptID: AttemptID(), report: try dnsReport(.configured, plan: plan), cleanupConfirmed: true)
        #expect(EndedRouteDisplay(summary).cards?.names.state?.hasPrefix("DNS last seen configured: ") == true)
        // A failure before any plan has only its label.
        #expect(RouteReportDisplay(try dnsReport(.failed), ended: false).dnsState == "DNS failed")
        let none = RouteReportDisplay(try dnsReport(.notApplied, skippedDomains: skips), ended: false)
        #expect(none.dnsState == "DNS not applied" && none.dnsSkipped == ["home.arpa: special-purpose name", "corp: needs VPN-wide DNS"])
        let servers = EngineNetworkReport.DNSServerSkipReason.allCases.map(RouteReportDisplay.reason)
        #expect(servers.allSatisfy { !$0.isEmpty } && Set(servers).count == servers.count)
        let domains = EngineNetworkReport.DNSDomainSkipReason.allCases.map(RouteReportDisplay.reason)
        #expect(domains.allSatisfy { !$0.isEmpty } && Set(domains).count == domains.count)
    }

    @Test("an owner skip names the owner from the app's profile store, sanitized and capped; an unknown owner reads as another profile")
    func ownerNames() throws {
        let owner = ProfileID(), unknown = ProfileID()
        let skipped: [EngineNetworkReport.Skipped] = [.owned(IPPrefix(rawValue: "198.51.100.0/24")!, by: owner),
                                                      .owned(IPPrefix(rawValue: "203.0.113.0/24")!, by: unknown),
                                                      .init(prefix: IPPrefix(rawValue: "198.51.100.128/25")!, reason: .takeoverFailed)]
        let display = RouteReportDisplay(try report(skipped: skipped, failure: .takeoverFailed), ended: false,
                                         profileNames: [owner: "Work VPN"])
        #expect(display.skipped == ["198.51.100.0/24: used by Work VPN", "203.0.113.0/24: used by another profile",
                                    "198.51.100.128/25: could not take over"])
        #expect(display.failure == "Route plan failed: a route another profile released could not be taken over")
        // A stored name cannot break the line, and is capped.
        let long = RouteReportDisplay(try report(skipped: [skipped[0]]), ended: true, profileNames: [owner: "Profile\u{2028}A" + String(repeating: "x", count: 100)])
        #expect(long.skipped.first == "198.51.100.0/24: used by " + String(("Profile\u{FFFD}A" + String(repeating: "x", count: 100)).prefix(64)))
        // The ended attempt's report names the owner the same way.
        let ended = EndedRouteDisplay(EndedNetworkSummary(attemptID: AttemptID(), report: try report(skipped: [skipped[0]]), cleanupConfirmed: true),
                                      profileNames: [owner: "Work VPN"])
        #expect(ended.cards?.routes.parts.map(\.lines) == [["198.51.100.0/24: used by Work VPN"]])
        #expect(RouteOwnerNames.of([]).isEmpty)
    }

    @Test("cleanup warning: none once confirmed; last-seen count only when observed")
    func cleanupWarning() throws {
        // An attempt ended for its routes says which it was, beside the cleanup warning.
        for (failure, words) in [(EngineNetworkReport.Failure.routesLost, "removed or replaced"), (.routesUnverified, "could not be checked")] {
            let ended = EndedRouteDisplay(EndedNetworkSummary(attemptID: AttemptID(), report: try report(retained: 1, failure: failure), cleanupConfirmed: false))
            #expect(ended.cards?.routes.problem?.contains(words) == true && ended.cleanupWarning != nil)
        }
        let attempt = AttemptID()
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: try report(retained: 3), cleanupConfirmed: true)) == nil)
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: try report(retained: 3), cleanupConfirmed: false))
            == "Route cleanup not confirmed (last seen: 3 protection routes)")
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: nil, cleanupConfirmed: false))
            == "Route cleanup not confirmed")
    }

    @Test("the popover row warns of owed cleanup only after the attempt ended, and while it is not confirmed")
    @MainActor func popoverWarning() async throws {
        let profile = try UIFixtures.profile("Profile A")
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        #expect(h.model.popoverRows.first?.warning == nil)
        var details = RuntimeConnectionDetails.empty
        details.endedNetwork = EndedNetworkSummary(attemptID: AttemptID(), report: try report(retained: 1), cleanupConfirmed: false)
        h.model.connectionDetails[profile.id] = details
        #expect(h.model.popoverRows.first?.warning == "Route cleanup not confirmed (last seen: 1 protection route)")
        // A hidden profile shows as long as it warns of that.
        #expect(await h.model.setHiddenInPopup(true, for: profile.id) == nil)
        #expect(h.model.popoverDisplay.content != .allHidden)
        details.endedNetwork?.cleanupConfirmed = true
        h.model.connectionDetails[profile.id] = details
        #expect(h.model.popoverRows.first?.warning == nil)
        #expect(h.model.popoverDisplay.content == .allHidden)
        var running = RuntimeConnectionDetails(attemptID: AttemptID())
        running.endedNetwork = EndedNetworkSummary(attemptID: AttemptID(), report: nil, cleanupConfirmed: false)
        h.model.connectionDetails[profile.id] = running
        #expect(h.model.popoverRows.first?.warning == nil)
    }

    @Test("the popover row warns while a local network has a part of the connected VPN, and never from another attempt's report")
    @MainActor func partlyLocalWarning() async throws {
        let profile = try UIFixtures.profile("Profile A"), range = try #require(IPPrefix(rawValue: "198.51.100.0/24"))
        let h = try await M8UIHarness.make(profiles: [profile])
        defer { try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory) }
        let attempt = AttemptID()
        for (reason, warns) in [(EngineNetworkReport.SkipReason.localNetwork, true), (.localNetworkUnreachable, true), (.localNetworkGone, true),
                                (.localNetworkKept, false), (.excluded, false)] {
            var details = RuntimeConnectionDetails(attemptID: attempt)
            details.network = try report(skipped: [.init(prefix: range, reason: reason)])
            h.model.connectionDetails[profile.id] = details
            h.model.runtimeStates[profile.id] = .connected(attempt)
            #expect(h.model.popoverRows.first?.warning == (warns ? RouteReportDisplay.partlyLocal : nil), "\(reason)")
            #expect(h.model.localRanges(of: profile.id) == (warns ? [range] : []))
            h.model.runtimeStates[profile.id] = .connected(AttemptID())
            #expect(h.model.popoverRows.first?.warning == nil && h.model.localRanges(of: profile.id).isEmpty)
            h.model.runtimeStates[profile.id] = .disconnected
            #expect(h.model.localRanges(of: profile.id).isEmpty)
        }
    }

    @Test("the route failure cause and the busy refusal have their own text")
    func causes() {
        #expect(RuntimeText.failure(.networkApplyFailed) == "the route plan failed")
        #expect(RuntimeText.failure(RuntimeFailureCause(EngineFailureReason.routeSliceBusy))
            == "Disconnect incompatible connections or let helper recovery finish, then try again.")
        for cause in [RuntimeFailureCause.networkApplyFailed, .routeSliceBusy] {
            let copy = FailureCopy(cause)
            #expect(copy.title == "Connection failed" && copy.nextStep != nil)
        }
        #expect(FailureCopy(.networkApplyFailed).explanation.contains("network setup"))
        #expect(FailureCopy(.routeSliceBusy).nextStep == RuntimeText.failure(.routeSliceBusy))
        // The persisted cleanup code stays conflict.
        #expect(CleanupFailureCode(HelperFailure.protocolError(.routeSliceBusy)) == .conflict)
    }
}

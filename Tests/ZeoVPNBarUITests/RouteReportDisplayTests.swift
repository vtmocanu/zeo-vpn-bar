#if ZEOVPN_ROUTE_SLICE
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

    @Test("live and ended wording, skipped lines with overflow, DNS not applied, failure")
    func wording() throws {
        let skipped = (0..<32).map { EngineNetworkReport.Skipped(prefix: IPPrefix(rawValue: "198.51.100.\($0)/32")!, reason: .localNetwork) }
        let full = try report(skipped: skipped, overflow: 2_016, servers: 1, domains: 2, failure: .changed)
        let live = RouteReportDisplay(full, ended: false)
        #expect(live.applied == "Routes applied: 2 tunnel routes, 1 protection route, 0 reused host routes")
        #expect(RouteReportDisplay(full, ended: true).applied.hasPrefix("Last attempt applied: "))
        #expect(live.skipped.count == 33 && live.skipped.first == "198.51.100.0/32: overlaps a local network")
        #expect(live.skipped.last == "and 2016 more skipped")
        #expect(live.dnsNotApplied == "DNS not applied: 1 server, 2 domains (this build applies routes only)")
        // Neutral wording: the failure may follow a successful apply.
        #expect(live.failure == "Route plan failed: the network or the gateway's route policy changed")
        let quiet = RouteReportDisplay(try report(), ended: false)
        #expect(quiet.skipped.isEmpty && quiet.dnsNotApplied == nil && quiet.failure == nil)
    }

    @Test("every DNS state has distinct text; held reads as held, and no state means no line")
    func dnsStates() throws {
        let texts = EngineNetworkReport.DNSState.allCases.map(RouteReportDisplay.dnsState)
        #expect(texts.allSatisfy { !$0.isEmpty } && Set(texts).count == texts.count)
        let held = try EngineNetworkReport(installedRouteCount: 2, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                           skipped: [], skippedOverflow: 0, dnsServersNotApplied: 1, dnsDomainsNotApplied: 1,
                                           failure: nil, dns: .publicationHeld)
        let display = RouteReportDisplay(held, ended: false)
        #expect(display.dnsState == "DNS held: pushed DNS is not published in this build")
        #expect(display.dnsNotApplied == "DNS not applied: 1 server, 1 domain (this build applies routes only)")
        #expect(RouteReportDisplay(try report(), ended: false).dnsState == nil)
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
        #expect(ended.report?.skipped == ["198.51.100.0/24: used by Work VPN"])
        #expect(RouteOwnerNames.of([]).isEmpty)
    }

    @Test("cleanup warning: none once confirmed; last-seen count only when observed")
    func cleanupWarning() throws {
        let attempt = AttemptID()
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: try report(retained: 3), cleanupConfirmed: true)) == nil)
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: try report(retained: 3), cleanupConfirmed: false))
            == "Route cleanup not confirmed (last seen: 3 protection routes)")
        #expect(EndedRouteDisplay.cleanupWarning(EndedNetworkSummary(attemptID: attempt, report: nil, cleanupConfirmed: false))
            == "Route cleanup not confirmed")
    }

    @Test("the route failure cause and the busy refusal have their own text")
    func causes() {
        #expect(RuntimeText.failure(.networkApplyFailed) == "the route plan failed")
        #expect(RuntimeText.failure(RuntimeFailureCause(EngineFailureReason.routeSliceBusy))
            == "Disconnect incompatible connections or let helper recovery finish, then try again.")
        // The persisted cleanup code stays conflict.
        #expect(CleanupFailureCode(HelperFailure.protocolError(.routeSliceBusy)) == .conflict)
    }
}
#endif

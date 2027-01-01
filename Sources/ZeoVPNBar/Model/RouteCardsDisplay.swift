import PrivilegedIPC
import VPNCore

/// The profile page's cards about routes and names (PRD #50). The helper
/// reports how many routes it installed and what it skipped, but not which
/// routes are there. So a range or a name is only ever shown as asked for.
struct RouteCardsDisplay: Equatable, Sendable {
    struct Part: Equatable, Sendable {
        let title: String
        let lines: [String]
        var notes: [String] = []
    }

    struct Card: Equatable, Sendable {
        let title: String
        /// Beside the title.
        var summary: String?
        var problem: String?
        var state: String?
        var parts: [Part] = []
        var notes: [String] = []
        /// On the names card only.
        var unused: UnusedNamesDisplay?
    }

    let routes: Card
    let names: Card

    /// While the attempt is up. `shared` are the addresses that other
    /// connected VPNs have routes for too, `largeShare` what the page says
    /// about a VPN that takes much of all public addresses, `savedNames` the
    /// names the user has added in the profile, `asksGateway` its saved switch.
    init(_ report: EngineNetworkReport, metadata: EngineNetworkMetadata?, shared: [SharedAddressesDisplay], largeShare: String? = nil, savedNames: [DNSDomain] = [], asksGateway: Bool = true,
         profileNames: [ProfileID: String]) {
        let texts = RouteReportDisplay(report, ended: false, profileNames: profileNames)
        let overflow = metadata?.overflow ?? []
        func received(_ title: String, _ lines: [String], always: Bool = false, isCut: Bool = false, isUsed: Bool = true) -> Part? {
            guard always || !lines.isEmpty else { return nil }
            let shown = lines.map { GatewayDisplayText($0, maximumCharacters: 253).value }
            return Part(title: title, lines: shown.isEmpty ? [isCut ? "No entries retained" : "None received"] : shown,
                        notes: isUsed || lines.isEmpty ? [] : ["Not used: switched off in the profile."])
        }

        var routes = Self.routes(report, texts, title: "Routes through this VPN", summary: "\(report.installedRouteCount) applied")
        var asked: [Part?] = []
        if let metadata {
            asked = [
                received("Asked for by the gateway", (metadata.ipv4SplitInclude + metadata.ipv6SplitInclude).map(\.rawValue),
                         always: true, isCut: overflow.contains(.routePrefixes), isUsed: report.usesGatewayRoutes),
                received("Excluded by the gateway", (metadata.ipv4SplitExclude + metadata.ipv6SplitExclude).map(\.rawValue)),
            ]
        }
        // Said once: the sentence may already stand below the routes that were left out.
        if let metadata, !asked.isEmpty { asked[0]?.notes += RouteReportDisplay.offers(metadata, hasAddedRoutes: !report.addedRoutes.isEmpty).filter { !texts.allAddresses.contains($0) } }
        routes.state = largeShare
        routes.parts = asked.compactMap(\.self) + routes.parts + shared.map { Part(title: $0.title, lines: $0.lines, notes: $0.notes) }
        routes.notes = (overflow.contains(.routePrefixes) ? ["The gateway sent more ranges than the app keeps."] : []) + ["The number can differ from the list: one range can need several routes, routes to the VPN's DNS servers count too, and a range that was left out adds none."]
            + routes.notes + ["The helper removes what it installed when the connection ends."]
        self.routes = routes

        var names = Self.names(report, texts, title: "Names resolved by this VPN")
        names.summary = report.dns == .configured ? report.dnsPlan.map { RouteReportDisplay.plural($0.matchDomainCount, "name") } : nil
        if let metadata {
            let split = metadata.splitDNSDomains.map(\.rawValue)
            let standard = metadata.defaultDomain.map(\.rawValue).flatMap { split.contains($0) ? nil : $0 }
            names.parts = [
                received("Asked for by the gateway", split + [standard].compactMap(\.self), always: true, isCut: overflow.contains(.splitDNSDomains),
                         isUsed: report.usesGatewayNames),
                received("DNS servers sent by the gateway", metadata.dnsServers.map(\.rawValue)),
            ].compactMap(\.self) + names.parts
        }
        names.unused = metadata.flatMap { UnusedNamesDisplay($0, report: report, saved: savedNames, asksGateway: asksGateway) }
        // The list says it for the search names.
        let cut = overflow.subtracting(names.unused == nil ? .routePrefixes : [.routePrefixes, .searchDomains])
        names.notes = cut.isEmpty ? [] : ["The gateway sent more DNS settings than the app keeps."]
        self.names = names
    }

    /// The last report of an attempt that ended. What the gateway sent is gone.
    init(ended report: EngineNetworkReport, profileNames: [ProfileID: String]) {
        let texts = RouteReportDisplay(report, ended: true, profileNames: profileNames)
        routes = Self.routes(report, texts, title: "Routes of the last attempt", summary: "\(report.installedRouteCount) were applied")
        names = Self.names(report, texts, title: "Names of the last attempt")
    }

    private static func routes(_ report: EngineNetworkReport, _ texts: RouteReportDisplay, title: String, summary: String) -> Card {
        let others = [(Int(report.protectionRouteCount), "protection route"), (Int(report.reusedHostRouteCount), "reused host route")]
            .filter { $0.0 > 0 }.map { RouteReportDisplay.plural($0.0, $0.1) }
        // After a failure they are only named as requested: nothing proves the result.
        let byUser = report.leftOutRoutes.isEmpty ? [] : [
            Part(title: report.failure == nil ? "Left out by you" : "You asked to leave out", lines: report.leftOutRoutes.map(\.rawValue)),
        ]
        let added = report.addedRoutes.isEmpty ? [] : [Part(title: "Added by you", lines: report.addedRoutes.map(\.rawValue))]
        // Its lines also name routes skipped for the user's ranges, so not "by the helper" then.
        let skippedTitle = byUser.isEmpty ? "Left out by the helper" : "Skipped routes"
        return Card(
            title: title, summary: summary, problem: texts.failure,
            parts: added + byUser + (texts.skipped.isEmpty ? [] : [Part(title: skippedTitle, lines: texts.skipped, notes: texts.allAddresses)]),
            notes: others.isEmpty ? [] : ["Beside them: " + others.joined(separator: ", ") + "."]
        )
    }

    private static func names(_ report: EngineNetworkReport, _ texts: RouteReportDisplay, title: String) -> Card {
        let added = (report.addedDomains.isEmpty ? [] : [Part(title: "Added by you", lines: report.addedDomains.map(\.rawValue))])
            + (report.ownDNSServers.isEmpty ? [] : [Part(title: "DNS servers set by you", lines: report.ownDNSServers.map(\.rawValue),
                                                         notes: ["Asked for in place of the gateway's."])])
        return Card(
            title: title, state: texts.dnsState ?? texts.dnsNotApplied ?? "No DNS state reported",
            parts: added + (texts.dnsSkipped.isEmpty ? [] : [Part(title: "Left out by the helper", lines: texts.dnsSkipped)])
        )
    }
}

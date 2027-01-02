import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Route-only slice: what the helper's route plan does, as fixed text. Every
/// value comes from closed tokens, counts and canonical prefixes, except an
/// owner skip's profile name, which comes from the app's own profile store
/// (sanitized and capped), never from the helper.
struct RouteReportDisplay: Equatable, Sendable {
    /// "Routes applied: …" while up; "Last attempt applied: …" once ended.
    let applied: String
    let skipped: [String]
    /// One sentence for each address family whose route for all addresses was
    /// left out. It says only that: not what the server offers, and not where
    /// the traffic goes.
    let allAddresses: [String]
    /// Only when the helper sent no DNS state: the metadata counts alone.
    let dnsNotApplied: String?
    let dnsState: String?
    /// Pushed servers and domains the helper left out, with its reasons.
    let dnsSkipped: [String]
    let failure: String?

    /// `profileNames` maps profile IDs to the store's display names; an owner
    /// skip whose profile is not there reads "used by another profile".
    init(_ report: EngineNetworkReport, ended: Bool, profileNames: [ProfileID: String] = [:]) {
        let counts = Self.plural(Int(report.installedRouteCount), "tunnel route") + ", "
            + Self.plural(Int(report.protectionRouteCount), "protection route") + ", "
            + Self.plural(Int(report.reusedHostRouteCount), "reused host route")
        applied = (ended ? "Last attempt applied: " : "Routes applied: ") + counts
        let userRanges = report.leftOutRoutes
        var skipped = report.skipped.map { skip in
            let byUser = skip.reason == .excluded && userRanges.contains { $0.contains(skip.prefix) }
            return skip.prefix.rawValue + ": " + (byUser ? (report.failure == nil ? "left out by you" : "exclusion requested by you") : Self.reason(skip, profileNames: profileNames))
        }
        if report.skippedOverflow > 0 { skipped.append("and \(report.skippedOverflow) more skipped") }
        self.skipped = skipped
        allAddresses = Self.allAddresses(report.skipped)
        let servers = Int(report.dnsServersNotApplied), domains = Int(report.dnsDomainsNotApplied)
        dnsNotApplied = report.dns != nil || servers + domains == 0 ? nil
            : "DNS not applied: " + Self.plural(servers, "server") + ", " + Self.plural(domains, "domain")
        dnsState = report.dns.map { Self.dnsState($0, plan: report.dnsPlan, hold: report.dnsHold, isStarting: report.dnsStarting != nil, ended: ended) }
        dnsSkipped = (report.dnsPlan?.skippedServers ?? []).map { skip in
            let byUser = skip.reason == .excluded && userRanges.contains { $0.contains(skip.server) }
            return skip.server.rawValue + ": " + (byUser ? "in a route you left out" : Self.reason(skip.reason))
        }
            + report.dnsSkippedDomains.map { Self.domainText($0.domain) + ": " + Self.reason($0.reason) }
        // Neutral: the failure may follow a successful apply (a reconnect).
        failure = report.failure.map { "Route plan failed: " + Self.failure($0) }
    }

    static let maximumProfileNameCharacters = 64

    /// A route for every address of a family comes as one prefix or as its two
    /// halves. The report names a limited number of routes, so one can be missing.
    private static func allAddresses(_ skipped: [EngineNetworkReport.Skipped]) -> [String] {
        let wide = skipped.filter { $0.reason == .requiresFullTunnel }.map(\.prefix)
        return [IPAddressLiteral.Family.ipv4, .ipv6].filter { AllTrafficOffer.coversEverything(wide, $0) }.map(reportedAll)
    }

    private static func name(_ family: IPAddressLiteral.Family) -> String { family == .ipv4 ? "IPv4" : "IPv6" }

    private static func reportedAll(_ family: IPAddressLiteral.Family) -> String {
        "This VPN reported a route for all \(name(family)) addresses. Zeo did not use it."
    }

    /// What the server offered. Nothing for a family without an offer or with
    /// an unclear one. Without a list, routes of the user are the only ones:
    /// who has none yet is told where to add them.
    static func offers(_ metadata: EngineNetworkMetadata, hasAddedRoutes: Bool) -> [String] {
        let offers = [(IPAddressLiteral.Family.ipv4, metadata.allTrafficIPv4), (.ipv6, metadata.allTrafficIPv6)]
        let explicit = offers.filter { $0.1 == .explicit }.map { reportedAll($0.0) }
        guard let traffic = allTraffic(ipv4: metadata.allTrafficIPv4 == .byProtocol, ipv6: metadata.allTrafficIPv6 == .byProtocol) else { return explicit }
        return explicit + ["Zeo received no list of networks to include from this VPN. It would normally carry \(traffic), but Zeo does not do that yet."
            + (hasAddedRoutes ? "" : " Add the networks you need under Routes and DNS in its settings.")]
    }

    /// "All your traffic" only for both families: the Mac can have IPv6 beside
    /// a tunnel that has none.
    static func allTraffic(ipv4: Bool, ipv6: Bool) -> String? {
        switch (ipv4, ipv6) {
        case (false, false): nil
        case (true, false): "all your IPv4 traffic"
        case (false, true): "all your IPv6 traffic"
        case (true, true): "all your traffic"
        }
    }

    static let partlyLocal = "Part of this VPN may go outside it (local network with the same addresses)"

    /// Only a live `configured` calls its plan configured; once the attempt
    /// ended it is what was last seen. The failure and cleanup states show
    /// their plan as the last attempt.
    static func dnsState(_ state: EngineNetworkReport.DNSState, plan: EngineNetworkReport.DNSPlan? = nil,
                         hold: EngineNetworkReport.DNSHold? = nil, isStarting: Bool = false, ended: Bool = false) -> String {
        // The state is still the one from before the yes.
        if isStarting, !ended { return "DNS starting: you approved the names" }
        let label = switch state {
        // Without a reason from the helper. A build that publishes no names
        // reports no DNS state, so it never gets here.
        case .publicationHeld: "DNS held: " + (hold.map(Self.reason) ?? "the names could not be put in place")
        case .notApplied: "DNS not applied"
        case .configured: ended ? "DNS last seen configured" : "DNS configured"
        case .failed: "DNS failed"
        case .failedCleanupPending: "DNS failed · cleanup pending"
        case .cleanupPending: "DNS cleanup pending"
        }
        guard let plan else { return label }
        let summary = plan.servers.map(\.rawValue).joined(separator: ", ") + " · " + plural(plan.matchDomainCount, "domain")
        return label + (state == .configured ? ": " : " · last attempt: ") + summary
    }

    static func reason(_ hold: EngineNetworkReport.DNSHold) -> String {
        switch hold {
        case .notApproved: "not approved when this VPN connected"
        case .approvalExpired: "the approval expired"
        case .approvalChanged: "the VPN now asks for something else than was approved"
        case .approvalUnreadable: "the approval cannot be read"
        case .namesHeld: "another VPN uses these names"
        case .neighbourNotRouted: "an address next to a DNS server is not routed through this VPN"
        case .ownServerUnusable: "a DNS server you set cannot be used through this VPN"
        }
    }

    /// Canonical already; sanitized and capped like any helper-sent text.
    static func domainText(_ domain: DNSDomain) -> String {
        String(DisplayText.sanitize(domain.rawValue).prefix(253))
    }

    static func reason(_ reason: EngineNetworkReport.DNSServerSkipReason) -> String {
        switch reason {
        case .familyUnavailable: "no tunnel address of this family"
        case .linkLocal: "link-local address"
        case .specialPurpose: "special-purpose address"
        case .systemResolver: "already a system resolver"
        case .excluded: "excluded by the gateway"
        case .localNetwork: "on a local network"
        case .gateway: "the gateway's own address"
        case .helperHost: "another tunnel's address"
        case .protected: "kept on the physical network"
        case .routedElsewhere: "another route already holds it"
        case .noUsableRoute: "not routed through this tunnel"
        case .overCap: "over the route limit"
        }
    }

    static func reason(_ reason: EngineNetworkReport.DNSDomainSkipReason) -> String {
        switch reason {
        case .specialPurpose: "special-purpose name"
        case .requiresVPNWideDNS: "needs VPN-wide DNS"
        case .tooMany: "over the domain limit"
        case .serversUnreachable: "no usable server"
        case .notApproved: "not approved as a name of its own"
        case .heldByOtherVPN: "another VPN already had this name, or one above or below it, when this one connected; to use it here, disconnect that VPN and reconnect this one"
        }
    }

    static func reason(_ skipped: EngineNetworkReport.Skipped, profileNames: [ProfileID: String]) -> String {
        guard skipped.reason == .ownedByOtherProfile, let owner = skipped.owner, let name = profileNames[owner] else {
            return reason(skipped.reason)
        }
        let shown = String(DisplayText.sanitize(name).prefix(maximumProfileNameCharacters))
        return shown.isEmpty ? reason(skipped.reason) : "used by " + shown
    }

    static func plural(_ count: Int, _ noun: String) -> String { "\(count) \(noun)" + (count == 1 ? "" : "s") }

    static func reason(_ reason: EngineNetworkReport.SkipReason) -> String {
        switch reason {
        case .requiresFullTunnel: "wider than Zeo can route"
        case .specialPurpose: "special-purpose range"
        case .excluded: "excluded by the gateway"
        case .localNetwork: "overlaps a local network"
        case .familyUnavailable: "no tunnel address of this family"
        case .unprotectable: "would capture the gateway, a resolver or this Mac's router"
        case .overCap: "over the route limit"
        case .foreignRoute: "another route already holds it"
        case .ownedByOtherProfile: "used by another profile"
        case .takeoverFailed: "could not take over"
        case .localNetworkKept: "also your local network: the VPN keeps this range, so local devices in it cannot be reached until you disconnect"
        case .localNetworkGone: "was your local network and is not back in the VPN yet: Zeo keeps trying, or disconnect and connect again"
        case .localNetworkUnreachable: "also your local network, which may not be reachable: turn Wi-Fi off and on or reconnect the cable, and if that does not help, disconnect this VPN"
        }
    }

    static func failure(_ failure: EngineNetworkReport.Failure) -> String {
        switch failure {
        case .localNetworksUnknown: "local networks could not be read"
        case .resolversUnknown: "system resolvers could not be read"
        case .routesUnknown: "the routing table could not be read"
        case .unreadable: "the network state could not be read"
        case .metadataOverflow: "the gateway sent more routes than supported"
        case .invalidInput: "the network settings were inconsistent"
        case .tooManyProtections: "too many gateway or resolver protections"
        case .limitExceeded: "the route policy is too large"
        case .changed: "the network or the gateway's route policy changed"
        case .deadline: "timed out"
        case .stopped: "stopped before finishing"
        case .journalWrite: "the helper could not record its routes"
        case .routeWrite: "the routing table refused a change"
        case .takeoverFailed: "a route another profile released could not be taken over"
        case .routesLost: "a VPN route was removed or replaced, so the VPN was disconnected; reconnect to restore it"
        case .routesUnverified: "the VPN routes could not be checked, so the VPN was disconnected; reconnect to try again"
        case .leftOutRouted: "a route you left out was still on this VPN, so the VPN was disconnected; reconnect to try again"
        }
    }
}

/// The ended attempt's route facts, plus the cleanup warning when the
/// helper lease was not confirmed removed.
struct EndedRouteDisplay: Equatable, Sendable {
    let cards: RouteCardsDisplay?
    /// Nil once cleanup is confirmed.
    let cleanupWarning: String?

    init(_ summary: EndedNetworkSummary, profileNames: [ProfileID: String] = [:]) {
        cards = summary.report.map { RouteCardsDisplay(ended: $0, profileNames: profileNames) }
        cleanupWarning = Self.cleanupWarning(summary)
    }

    /// The count is the helper journal's last-observed state, not proof that
    /// routes remain installed; it is shown only when it was observed.
    static func cleanupWarning(_ summary: EndedNetworkSummary) -> String? {
        guard !summary.cleanupConfirmed else { return nil }
        guard let report = summary.report else { return "Route cleanup not confirmed" }
        return "Route cleanup not confirmed (last seen: "
            + RouteReportDisplay.plural(Int(report.retainedProtectionCount), "protection route") + ")"
    }
}

extension AppModel {
    /// For the profile's popover row: cleanup the ended attempt may still owe,
    /// or that a part of the connected VPN may go outside it.
    func popoverWarning(for profileID: ProfileID) -> String? {
        guard let details = connectionDetails[profileID], details.attemptID == nil, let ended = details.endedNetwork else {
            return localRanges(of: profileID).isEmpty ? nil : RouteReportDisplay.partlyLocal
        }
        return EndedRouteDisplay.cleanupWarning(ended)
    }

    /// Whether names of the current connection do not work because they wait
    /// for the user's yes. From the helper's report alone, so it holds before
    /// any page was opened.
    func namesWait(for profileID: ProfileID) -> Bool {
        guard let report = connectedReport(of: profileID), report.dnsProposal != nil else { return false }
        // The user took the approval back in this connection: they know, and
        // the page says it. The report alone does not tell that apart.
        if let takenBack = namesTakenBack[profileID], takenBack == runtimeStates[profileID]?.attemptID { return false }
        // An approval that ended while the names worked.
        if Self.lostApproval(report) { return true }
        return switch report.dnsHold {
        case .notApproved, .approvalExpired, .approvalChanged: true
        // Some of them work, or all: an earlier approval can still cover them.
        default: report.dnsSkippedDomains.contains { $0.reason == .notApproved }
        }
    }

    /// Whether the names of the current connection work, by the helper's
    /// report: all that are approved, so none that another VPN has.
    func namesWork(for profileID: ProfileID) -> Bool {
        guard let report = connectedReport(of: profileID) else { return false }
        return report.dns == .configured && !report.dnsSkippedDomains.contains { $0.reason == .heldByOtherVPN }
    }

    /// Whether only a new connection can ask for the names: the server sent
    /// other names or DNS servers at some reconnect, perhaps not at the last
    /// one. The helper says so. Not while
    /// the names work: an approval that is kept can cover the new ones too.
    /// Not during a repair either, or before the names are settled after it.
    func namesNeedNewConnection(for profileID: ProfileID) -> Bool {
        guard let report = connectedReport(of: profileID), report.dnsChangedSinceConnect, !namesWork(for: profileID),
              connectionDetails[profileID]?.isReconnecting != true else { return false }
        return switch report.dns {
        case .configured, .failed, .publicationHeld, .notApplied: true
        case .failedCleanupPending, .cleanupPending, nil: false
        }
    }

    /// How the names of the user's yes go on. Nil when its connection is over.
    func namesStart(_ hint: NamesApprovalState.Reconnect, for profileID: ProfileID) -> NamesStart? {
        guard hint.attempt == runtimeStates[profileID]?.attemptID else { return nil }
        return NamesStart(hint, report: connectedReport(of: profileID), answer: connectionDetails[profileID]?.namesAnswer)
    }

    /// Whether the user saved other routes, names or DNS servers for this VPN
    /// than its connection was started with. The next one uses those, so
    /// nothing is known then about its names. False without a report.
    func policyChangedSinceConnect(_ profileID: ProfileID) -> Bool {
        guard let report = connectedReport(of: profileID), let profile = profiles.first(where: { $0.id == profileID }) else { return false }
        return !report.wasStarted(with: profile.networkPolicyExtension)
    }

    private static func lostApproval(_ report: EngineNetworkReport) -> Bool {
        report.dns == .failed && report.dnsDiagnosis?.failure == .activationRevoked
    }

    private func connectedReport(of profileID: ProfileID) -> EngineNetworkReport? {
        guard let state = runtimeStates[profileID], state.isConnected else { return nil }
        return ProfileStatusDisplay.current(connectionDetails[profileID], for: state)?.network
    }

    /// The ranges of the profile's current connection that a local network has,
    /// since the connect or later, and those that are not back in the VPN yet.
    func localRanges(of profileID: ProfileID) -> Set<IPPrefix> {
        guard let report = connectedReport(of: profileID) else { return [] }
        return Set(report.skipped.filter { [.localNetwork, .localNetworkUnreachable, .localNetworkGone].contains($0.reason) }.map(\.prefix))
    }
}

extension EngineNetworkReport {
    /// Whether its attempt was started with exactly this policy. The order of
    /// the DNS servers does not count: an approval does not look at it either.
    func wasStarted(with policy: NetworkPolicy?) -> Bool {
        leftOutRoutes == policy?.excludedRoutes ?? [] && addedRoutes == policy?.includedRoutes ?? []
            && addedDomains == policy?.extraDomains ?? [] && Set(ownDNSServers) == Set(policy?.dnsServers ?? [])
            && usesGatewayRoutes == policy?.usesGatewayRoutes ?? true && usesGatewayNames == policy?.usesGatewayNames ?? true
    }
}

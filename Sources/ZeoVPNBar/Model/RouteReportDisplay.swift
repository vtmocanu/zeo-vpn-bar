#if ZEOVPN_ROUTE_SLICE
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
    let dnsNotApplied: String?
    let dnsState: String?
    let failure: String?

    /// `profileNames` maps profile IDs to the store's display names; an owner
    /// skip whose profile is not there reads "used by another profile".
    init(_ report: EngineNetworkReport, ended: Bool, profileNames: [ProfileID: String] = [:]) {
        let counts = Self.plural(Int(report.installedRouteCount), "tunnel route") + ", "
            + Self.plural(Int(report.protectionRouteCount), "protection route") + ", "
            + Self.plural(Int(report.reusedHostRouteCount), "reused host route")
        applied = (ended ? "Last attempt applied: " : "Routes applied: ") + counts
        var skipped = report.skipped.map { $0.prefix.rawValue + ": " + Self.reason($0, profileNames: profileNames) }
        if report.skippedOverflow > 0 { skipped.append("and \(report.skippedOverflow) more skipped") }
        self.skipped = skipped
        let servers = Int(report.dnsServersNotApplied), domains = Int(report.dnsDomainsNotApplied)
        dnsNotApplied = servers + domains == 0 ? nil
            : "DNS not applied: " + Self.plural(servers, "server") + ", " + Self.plural(domains, "domain")
                + " (this build applies routes only)"
        dnsState = report.dns.map(Self.dnsState)
        // Neutral: the failure may follow a successful apply (a reconnect).
        failure = report.failure.map { "Route plan failed: " + Self.failure($0) }
    }

    static let maximumProfileNameCharacters = 64

    static func dnsState(_ state: EngineNetworkReport.DNSState) -> String {
        switch state {
        case .publicationHeld: "DNS held: pushed DNS is not published in this build"
        case .configured: "DNS configured"
        case .failed: "DNS failed"
        case .failedCleanupPending: "DNS failed · cleanup pending"
        case .cleanupPending: "DNS cleanup pending"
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
        case .requiresFullTunnel: "needs a full tunnel"
        case .specialPurpose: "special-purpose range"
        case .excluded: "excluded by the gateway"
        case .localNetwork: "overlaps a local network"
        case .familyUnavailable: "no tunnel address of this family"
        case .unprotectable: "would capture the gateway or a resolver"
        case .overCap: "over the route limit"
        case .foreignRoute: "another route already holds it"
        case .ownedByOtherProfile: "used by another profile"
        case .takeoverFailed: "could not take over"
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
        }
    }
}

/// The ended attempt's route facts, plus the cleanup warning when the
/// helper lease was not confirmed removed.
struct EndedRouteDisplay: Equatable, Sendable {
    let report: RouteReportDisplay?
    /// Nil once cleanup is confirmed.
    let cleanupWarning: String?

    init(_ summary: EndedNetworkSummary, profileNames: [ProfileID: String] = [:]) {
        report = summary.report.map { RouteReportDisplay($0, ended: true, profileNames: profileNames) }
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
#endif

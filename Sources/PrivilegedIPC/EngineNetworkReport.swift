import VPNCore

/// What a route-slice engine's route plan does (PRD #4 route-only slice).
/// Sent only on route-slice sessions, as `engine.status` `network`. It
/// describes the attempt's current plan: its connect apply, refreshed when
/// another profile's release lets it take over routes (M2). Tunnel and
/// protection route counts are what this attempt installed so far (a
/// takeover only adds); skips are the current plan's. `retainedProtectionCount`
/// is the current journal state, so cleanup still pending is never hidden.
public struct EngineNetworkReport: Equatable, Sendable {
    public enum SkipReason: String, CaseIterable, Sendable {
        case requiresFullTunnel, specialPurpose, excluded, localNetwork, familyUnavailable, unprotectable, overCap
        /// A foreign route already held the key (`EEXIST`, or found in the
        /// plan's dump); never adopted.
        case foreignRoute
        /// Another connected profile's route holds the key; the skip names
        /// that profile in `Skipped.owner`.
        case ownedByOtherProfile
        /// The profile that held the key disconnected, and this attempt's
        /// takeover of it failed or did not run: the prefix stays unrouted.
        case takeoverFailed
    }

    public struct Skipped: Equatable, Sendable {
        public let prefix: IPPrefix
        public let reason: SkipReason
        /// The profile holding the key; set exactly when `reason` is
        /// `ownedByOtherProfile` (an ID, never a name).
        public let owner: ProfileID?

        /// A skip for any reason but `ownedByOtherProfile`, which needs its
        /// owner (`owned(_:by:)`); a report refuses an owner skip without one.
        public init(prefix: IPPrefix, reason: SkipReason) { self.prefix = prefix; self.reason = reason; owner = nil }

        public static func owned(_ prefix: IPPrefix, by owner: ProfileID) -> Skipped { .init(prefix: prefix, owner: owner) }

        private init(prefix: IPPrefix, owner: ProfileID) { self.prefix = prefix; reason = .ownedByOtherProfile; self.owner = owner }

        var isConsistent: Bool { (reason == .ownedByOtherProfile) == (owner != nil) }
    }

    public enum Failure: String, CaseIterable, Sendable {
        case localNetworksUnknown, resolversUnknown, routesUnknown, metadataOverflow, invalidInput, tooManyProtections, limitExceeded
        case changed, deadline, stopped, journalWrite, routeWrite, unreadable
        /// A connected attempt could not take over routes another profile
        /// released (a route write failed or did not read back, the takeover
        /// was refused, or the release left cleanup pending). The attempt
        /// stays connected; the prefixes stay unrouted.
        case takeoverFailed
    }

    /// The attempt's scoped DNS, as `network.dns.state` (protocol 0x7F04).
    /// `publicationHeld` and `notApplied` come from the connect apply and the
    /// metadata; the others are the resolver lifecycle's labels. Neither DNS
    /// protection label exists on the wire.
    public enum DNSState: String, CaseIterable, Sendable {
        /// The connect route apply succeeded, the gateway pushed a server and
        /// at least one accepted domain, and publication is disabled. No
        /// claim that any server is eligible.
        case publicationHeld
        /// The connect route apply succeeded and the gateway pushed DNS, but
        /// nothing can be published: no server, or every domain skipped.
        case notApplied
        case configured
        case failed
        case failedCleanupPending
        case cleanupPending
    }

    /// Why the DNS plan left a pushed server out (`RouteSliceDNSPlan`).
    public enum DNSServerSkipReason: String, CaseIterable, Sendable {
        case familyUnavailable, linkLocal, specialPurpose, systemResolver, excluded, localNetwork
        case gateway, helperHost, protected, routedElsewhere, noUsableRoute, overCap
    }

    /// Why a pushed domain is not a match domain. `tooMany` and
    /// `serversUnreachable` keep the mapping total; the status's skips come
    /// from the metadata alone (at most `maximumDNSDomains`), which gives
    /// neither.
    public enum DNSDomainSkipReason: String, CaseIterable, Sendable {
        case specialPurpose, requiresVPNWideDNS, tooMany, serversUnreachable
    }

    public struct SkippedDNSServer: Equatable, Sendable {
        public let server: IPAddressLiteral
        public let reason: DNSServerSkipReason
        public init(server: IPAddressLiteral, reason: DNSServerSkipReason) { self.server = server; self.reason = reason }
    }

    public struct SkippedDNSDomain: Equatable, Sendable {
        public let domain: DNSDomain
        public let reason: DNSDomainSkipReason
        public init(domain: DNSDomain, reason: DNSDomainSkipReason) { self.domain = domain; self.reason = reason }
    }

    /// The DNS plan a resolver lifecycle published or last attempted: its
    /// servers, how many match domains, and the pushed servers it left out.
    public struct DNSPlan: Equatable, Sendable {
        public let servers: [IPAddressLiteral]
        public let matchDomainCount: Int
        public let skippedServers: [SkippedDNSServer]

        public init(servers: [IPAddressLiteral], matchDomainCount: Int, skippedServers: [SkippedDNSServer]) throws {
            let skipped = skippedServers.map(\.server)
            guard (1...EngineNetworkMetadata.maximumDNSServers).contains(servers.count),
                  servers.count + skipped.count <= EngineNetworkMetadata.maximumDNSServers,
                  Set(servers + skipped).count == servers.count + skipped.count,
                  (1...EngineNetworkReport.maximumDNSDomains).contains(matchDomainCount)
            else { throw EngineResultError.inconsistentStatus }
            self.servers = servers; self.matchDomainCount = matchDomainCount; self.skippedServers = skippedServers
        }
    }

    /// Every domain the metadata can carry: its split domains and the default.
    public static let maximumDNSDomains = EngineNetworkMetadata.maximumSplitDNSDomains + 1
    public static let maximumSkipped = 32
    public static let maximumCount = 1_024
    /// Exact, never clamped. Every skipped prefix is an include or a fragment
    /// the helper's preprocessing budget (200,000 units) charged, so a valid
    /// plan stays within this bound.
    public static let maximumSkippedOverflow: UInt32 = 200_000

    public let installedRouteCount: UInt16
    /// Protection routes this attempt installed (its connect and every
    /// takeover). The helper clamps it at `maximumCount`.
    public let protectionRouteCount: UInt16
    public let reusedHostRouteCount: UInt16
    public let retainedProtectionCount: UInt16
    /// In plan order, then owner and foreign-route skips; at most
    /// `maximumSkipped`.
    public let skipped: [Skipped]
    /// Skipped entries omitted beyond `maximumSkipped`.
    public let skippedOverflow: UInt32
    public let dnsServersNotApplied: UInt16
    public let dnsDomainsNotApplied: UInt16
    /// Why applying failed; nil when it succeeded or has not finished.
    public let failure: Failure?
    /// Nil when the attempt has no scoped DNS state to report.
    public let dns: DNSState?
    /// Required with `configured`; the last attempted plan, or nil, with
    /// the failure and cleanup states; never with `publicationHeld` or
    /// `notApplied`, which made no plan.
    public let dnsPlan: DNSPlan?
    /// Every pushed domain that is not a match domain, in pushed order.
    public let dnsSkippedDomains: [SkippedDNSDomain]

    public init(installedRouteCount: Int, protectionRouteCount: Int, reusedHostRouteCount: Int, retainedProtectionCount: Int,
                skipped: [Skipped], skippedOverflow: Int, dnsServersNotApplied: Int, dnsDomainsNotApplied: Int,
                failure: Failure?, dns: DNSState? = nil, dnsPlan: DNSPlan? = nil, dnsSkippedDomains: [SkippedDNSDomain] = []) throws {
        let counts = [installedRouteCount, protectionRouteCount, reusedHostRouteCount, retainedProtectionCount,
                      dnsServersNotApplied, dnsDomainsNotApplied]
        guard counts.allSatisfy({ (0...Self.maximumCount).contains($0) }), skipped.count <= Self.maximumSkipped,
              (0...Int(Self.maximumSkippedOverflow)).contains(skippedOverflow),
              skippedOverflow == 0 || skipped.count == Self.maximumSkipped,
              skipped.allSatisfy(\.isConsistent),
              Self.dnsConsistent(dns, plan: dnsPlan, skippedDomains: dnsSkippedDomains)
        else { throw EngineResultError.inconsistentStatus }
        self.installedRouteCount = UInt16(installedRouteCount); self.protectionRouteCount = UInt16(protectionRouteCount)
        self.reusedHostRouteCount = UInt16(reusedHostRouteCount); self.retainedProtectionCount = UInt16(retainedProtectionCount)
        self.skipped = skipped; self.skippedOverflow = UInt32(skippedOverflow)
        self.dnsServersNotApplied = UInt16(dnsServersNotApplied); self.dnsDomainsNotApplied = UInt16(dnsDomainsNotApplied)
        self.failure = failure
        self.dns = dns
        self.dnsPlan = dnsPlan
        self.dnsSkippedDomains = dnsSkippedDomains
    }

    static func dnsConsistent(_ state: DNSState?, plan: DNSPlan?, skippedDomains: [SkippedDNSDomain]) -> Bool {
        let domains = skippedDomains.map(\.domain)
        guard Set(domains).count == domains.count, (plan?.matchDomainCount ?? 0) + domains.count <= maximumDNSDomains else { return false }
        switch state {
        case nil: return plan == nil && skippedDomains.isEmpty
        case .configured: return plan != nil
        case .publicationHeld, .notApplied: return plan == nil
        case .failed, .failedCleanupPending, .cleanupPending: return true
        }
    }
}

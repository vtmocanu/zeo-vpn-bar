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

    /// The attempt's scoped DNS, as `network.dns.state` (protocol 0x7F03).
    /// D2b produces only `publicationHeld`; the others are the resolver
    /// lifecycle's labels, reserved for its later steps. Neither DNS
    /// protection label exists on the wire.
    public enum DNSState: String, CaseIterable, Sendable {
        /// The connect route apply succeeded, the gateway pushed a server and
        /// at least one accepted domain, and publication is disabled. No
        /// claim that any server is eligible.
        case publicationHeld
        case configured
        case failed
        case failedCleanupPending
        case cleanupPending
    }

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

    public init(installedRouteCount: Int, protectionRouteCount: Int, reusedHostRouteCount: Int, retainedProtectionCount: Int,
                skipped: [Skipped], skippedOverflow: Int, dnsServersNotApplied: Int, dnsDomainsNotApplied: Int,
                failure: Failure?, dns: DNSState? = nil) throws {
        let counts = [installedRouteCount, protectionRouteCount, reusedHostRouteCount, retainedProtectionCount,
                      dnsServersNotApplied, dnsDomainsNotApplied]
        guard counts.allSatisfy({ (0...Self.maximumCount).contains($0) }), skipped.count <= Self.maximumSkipped,
              (0...Int(Self.maximumSkippedOverflow)).contains(skippedOverflow),
              skippedOverflow == 0 || skipped.count == Self.maximumSkipped,
              skipped.allSatisfy(\.isConsistent)
        else { throw EngineResultError.inconsistentStatus }
        self.installedRouteCount = UInt16(installedRouteCount); self.protectionRouteCount = UInt16(protectionRouteCount)
        self.reusedHostRouteCount = UInt16(reusedHostRouteCount); self.retainedProtectionCount = UInt16(retainedProtectionCount)
        self.skipped = skipped; self.skippedOverflow = UInt32(skippedOverflow)
        self.dnsServersNotApplied = UInt16(dnsServersNotApplied); self.dnsDomainsNotApplied = UInt16(dnsDomainsNotApplied)
        self.failure = failure
        self.dns = dns
    }
}

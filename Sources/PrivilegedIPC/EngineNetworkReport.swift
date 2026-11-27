import VPNCore

/// What a route-slice engine's route plan did (PRD #4 route-only slice).
/// Sent only on route-slice sessions, as `engine.status` `network`. Counts are
/// the historical apply results of the attempt; `retainedProtectionCount` is
/// the current journal state, so cleanup still pending is never hidden.
public struct EngineNetworkReport: Equatable, Sendable {
    public enum SkipReason: String, CaseIterable, Sendable {
        case requiresFullTunnel, specialPurpose, excluded, localNetwork, familyUnavailable, unprotectable, overCap
        /// A foreign route already held the key (`EEXIST`); never adopted.
        case foreignRoute
    }

    public struct Skipped: Equatable, Sendable {
        public let prefix: IPPrefix
        public let reason: SkipReason
        public init(prefix: IPPrefix, reason: SkipReason) { self.prefix = prefix; self.reason = reason }
    }

    public enum Failure: String, CaseIterable, Sendable {
        case localNetworksUnknown, resolversUnknown, routesUnknown, metadataOverflow, invalidInput, tooManyProtections, limitExceeded
        case changed, deadline, stopped, journalWrite, routeWrite, unreadable
    }

    public static let maximumSkipped = 32
    public static let maximumCount = 1_024
    /// Exact, never clamped. Every skipped prefix is an include or a fragment
    /// the helper's preprocessing budget (200,000 units) charged, so a valid
    /// plan stays within this bound.
    public static let maximumSkippedOverflow: UInt32 = 200_000

    public let installedRouteCount: UInt16
    public let protectionRouteCount: UInt16
    public let reusedHostRouteCount: UInt16
    public let retainedProtectionCount: UInt16
    /// In plan order, then foreign-route skips; at most `maximumSkipped`.
    public let skipped: [Skipped]
    /// Skipped entries omitted beyond `maximumSkipped`.
    public let skippedOverflow: UInt32
    public let dnsServersNotApplied: UInt16
    public let dnsDomainsNotApplied: UInt16
    /// Why applying failed; nil when it succeeded or has not finished.
    public let failure: Failure?

    public init(installedRouteCount: Int, protectionRouteCount: Int, reusedHostRouteCount: Int, retainedProtectionCount: Int,
                skipped: [Skipped], skippedOverflow: Int, dnsServersNotApplied: Int, dnsDomainsNotApplied: Int,
                failure: Failure?) throws {
        let counts = [installedRouteCount, protectionRouteCount, reusedHostRouteCount, retainedProtectionCount,
                      dnsServersNotApplied, dnsDomainsNotApplied]
        guard counts.allSatisfy({ (0...Self.maximumCount).contains($0) }), skipped.count <= Self.maximumSkipped,
              (0...Int(Self.maximumSkippedOverflow)).contains(skippedOverflow),
              skippedOverflow == 0 || skipped.count == Self.maximumSkipped
        else { throw EngineResultError.inconsistentStatus }
        self.installedRouteCount = UInt16(installedRouteCount); self.protectionRouteCount = UInt16(protectionRouteCount)
        self.reusedHostRouteCount = UInt16(reusedHostRouteCount); self.retainedProtectionCount = UInt16(retainedProtectionCount)
        self.skipped = skipped; self.skippedOverflow = UInt32(skippedOverflow)
        self.dnsServersNotApplied = UInt16(dnsServersNotApplied); self.dnsDomainsNotApplied = UInt16(dnsDomainsNotApplied)
        self.failure = failure
    }
}

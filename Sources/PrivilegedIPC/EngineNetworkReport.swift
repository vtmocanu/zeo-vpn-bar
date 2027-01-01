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
        /// A local network that appeared after the connect holds the range,
        /// and it is not proven that its devices can be reached: the route
        /// is still on the tunnel, or the system has not put its own back.
        case localNetworkUnreachable
        /// A local network that appeared after the connect uses the range
        /// too, and the VPN kept its route: devices there cannot be reached.
        case localNetworkKept
        /// The local network that took the range is gone, and the VPN's
        /// route is not back yet.
        case localNetworkGone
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
        /// A connected attempt's own split route was gone or no longer its
        /// own; the attempt ended.
        case routesLost
        /// A connected attempt's split routes could not be read twice in a
        /// row, so nothing is claimed about them; the attempt ended.
        case routesUnverified
        /// A range the user leaves out was on the attempt's tunnel; the
        /// attempt ended.
        case leftOutRouted
    }

    /// Why an attempt's DNS was not published, as `network.dns.hold`
    /// (protocol 0x7F06). Closed reasons only: no address, name or path.
    public enum DNSHold: String, CaseIterable, Sendable {
        /// The user has not approved this profile's DNS.
        case notApproved
        case approvalExpired
        /// The gateway, servers or domains differ from what was approved.
        case approvalChanged
        /// The approval cannot be read or trusted.
        case approvalUnreadable
        /// Another VPN holds one of the names, or its cleanup is pending.
        case namesHeld
        /// An address that shares a server's guard is not routed through
        /// this VPN alone, so the guard could block it.
        case neighbourNotRouted
        /// A DNS server the user set cannot be used through this VPN, for
        /// example because no route of it leads there. None is used then.
        case ownServerUnusable
    }

    /// How the latest start of names after a yes ended, in a connection that
    /// was already up.
    public struct DNSLastStart: Equatable, Sendable {
        public enum End: Equatable, Sendable {
            case configured
            case failed
            /// Nothing was put in place; nil when no listed reason applies.
            case held(DNSHold?)
        }

        /// The proposal that the user answered.
        public let digest: DNSProposalDigest
        public let end: End

        public init(digest: DNSProposalDigest, end: End) { self.digest = digest; self.end = end }
    }

    /// The attempt's scoped DNS, as `network.dns.state` (protocol 0x7F04).
    /// `publicationHeld` and `notApplied` come from the connect apply and the
    /// metadata; the others are the resolver lifecycle's labels. Neither DNS
    /// protection label exists on the wire.
    public enum DNSState: String, CaseIterable, Sendable {
        /// The connect route apply succeeded and there are a DNS server and at
        /// least one accepted name, from the gateway or the profile, but the
        /// names are not published; the hold says why when it is known. No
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

    /// Why a pushed or added domain is not a match domain. `tooMany` only for
    /// an added one: the pushed ones alone are never too many.
    /// `serversUnreachable` keeps the mapping total; the status's skips come
    /// from the names alone, which never give it. `notApproved`: a name of the
    /// profile that the approval in use does not have; the others are in use.
    /// `heldByOtherVPN`: another VPN had it, or a name above or below it,
    /// when this one connected; the others are in use.
    public enum DNSDomainSkipReason: String, CaseIterable, Sendable {
        case specialPurpose, requiresVPNWideDNS, tooMany, serversUnreachable, notApproved, heldByOtherVPN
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
    /// servers, how many match domains and the first of them, and the pushed
    /// servers it left out.
    public struct DNSPlan: Equatable, Sendable {
        public let servers: [IPAddressLiteral]
        public let matchDomainCount: Int
        /// A name that goes to `servers`, so the app can ask them about it.
        public let firstMatchDomain: DNSDomain?
        public let skippedServers: [SkippedDNSServer]

        public init(servers: [IPAddressLiteral], matchDomainCount: Int, firstMatchDomain: DNSDomain? = nil, skippedServers: [SkippedDNSServer]) throws {
            let skipped = skippedServers.map(\.server)
            guard (1...EngineNetworkMetadata.maximumDNSServers).contains(servers.count),
                  servers.count + skipped.count <= EngineNetworkMetadata.maximumDNSServers,
                  Set(servers + skipped).count == servers.count + skipped.count,
                  (1...EngineNetworkReport.maximumMatchDomains).contains(matchDomainCount)
            else { throw EngineResultError.inconsistentStatus }
            self.servers = servers; self.matchDomainCount = matchDomainCount
            self.firstMatchDomain = firstMatchDomain; self.skippedServers = skippedServers
        }
    }

    /// Why a resolver lifecycle's DNS failed and what its readiness polls
    /// saw, from one snapshot of the driver (`network.dns.diagnosis`,
    /// protocol 0x7F05). Closed reasons and bounded counts only: no address,
    /// domain, stored value or OS error text.
    public struct DNSDiagnosis: Equatable, Sendable {
        /// The lifecycle's first failure, kept through its cleanup.
        public enum Failure: String, CaseIterable, Sendable {
            case foreignGuard, guardUnobservable, guardNotInstalled, commitFailed, publishFailed, notReady, guardChanged
            case storeLost, activationRevoked, interrupted, readbackLost, routeLost
        }

        /// Why one graded readiness poll did not find the publication configured.
        public enum ReadinessReason: String, CaseIterable, Sendable {
            case keyMissing, keyChanged, notRendered, serverRouteElsewhere, guardMissing, guardChanged, unreadable
        }

        /// The last graded poll: none yet, passed, or failed with its
        /// reasons (non-empty, unique, in `ReadinessReason.allCases` order).
        public enum LastPoll: Equatable, Sendable {
            case none
            case passed
            case failed([ReadinessReason])
        }

        /// Nil while the lifecycle has not failed, or when it failed in a
        /// way this snapshot could not attribute yet (a store loss).
        public let failure: Failure?
        /// The resolver add returned success: without it nothing was polled.
        public let added: Bool
        /// Polls graded against the checkpoint, clamped at `maximumCount`.
        public let gradedPolls: UInt16
        /// Polls whose evidence could not be collected, clamped likewise.
        public let evidenceMisses: UInt16
        /// Polls whose evidence was collected but not graded (late, refused
        /// or overtaken), clamped likewise.
        public let ungradedPolls: UInt16
        public let lastPoll: LastPoll

        public init(failure: Failure?, added: Bool, gradedPolls: Int, evidenceMisses: Int, ungradedPolls: Int,
                    lastPoll: LastPoll) throws {
            let counts = [gradedPolls, evidenceMisses, ungradedPolls]
            guard counts.allSatisfy({ (0...EngineNetworkReport.maximumCount).contains($0) }),
                  (gradedPolls == 0) == (lastPoll == .none),
                  // Evidence is collected only after the add.
                  added || (gradedPolls == 0 && ungradedPolls == 0 && evidenceMisses == 0)
            else { throw EngineResultError.inconsistentStatus }
            if case .failed(let reasons) = lastPoll {
                let order = ReadinessReason.allCases
                let ranks = reasons.compactMap { order.firstIndex(of: $0) }
                guard !reasons.isEmpty, ranks == ranks.sorted(), Set(ranks).count == ranks.count
                else { throw EngineResultError.inconsistentStatus }
            }
            self.failure = failure; self.added = added
            self.gradedPolls = UInt16(gradedPolls); self.evidenceMisses = UInt16(evidenceMisses)
            self.ungradedPolls = UInt16(ungradedPolls); self.lastPoll = lastPoll
        }
    }

    /// Every domain that can be left out: what the metadata can carry (its
    /// split domains and the default) and the names the user adds.
    public static let maximumDNSDomains = EngineNetworkMetadata.maximumSplitDNSDomains + 1 + NetworkPolicy.maximumExtraDomains
    /// As many names as one approval can hold.
    public static let maximumMatchDomains = 64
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
    /// The ranges the user leaves out that this attempt was started with, in
    /// address order. The helper keeps them out of every plan of the attempt,
    /// whatever the profile says by now. Not a claim about other programs'
    /// routes.
    public let leftOutRoutes: [IPPrefix]
    /// The ranges the user adds that this attempt was started with, in
    /// address order: asked for, not proof that they are installed.
    public let addedRoutes: [IPPrefix]
    /// The names the user adds that this attempt was started with, in
    /// alphabetical order: asked for, not proof that they are published.
    public let addedDomains: [DNSDomain]
    /// The DNS servers the user set in place of the gateway's for this
    /// attempt, in their order; empty when it uses the gateway's.
    public let ownDNSServers: [IPAddressLiteral]
    /// Whether this attempt was started to use the names, and the routes,
    /// that the gateway reports.
    public let usesGatewayNames: Bool
    public let usesGatewayRoutes: Bool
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
    /// Every pushed domain that is not a match domain, in pushed order, then
    /// the added ones that are not.
    public let dnsSkippedDomains: [SkippedDNSDomain]
    /// Only with a resolver lifecycle's states (`configured` and the
    /// failure and cleanup states); with `configured` it carries no failure
    /// and its last poll passed.
    public let dnsDiagnosis: DNSDiagnosis?
    /// Only with `publicationHeld`; nil when no listed reason applies.
    public let dnsHold: DNSHold?
    /// Names what waits for the user's approval; `dns.approval` has its
    /// servers and names. Only with a DNS state.
    public let dnsProposal: DNSProposalDigest?
    /// The gateway sent other DNS settings at a reconnect of this attempt.
    /// Nothing waits for an approval then; the next connection asks. Only
    /// with a DNS state.
    public let dnsChangedSinceConnect: Bool
    /// The answered proposal whose names are being put in place now. Only with
    /// a DNS state, and never the proposal that waits.
    public let dnsStarting: DNSProposalDigest?
    /// The latest such start that ended in this attempt. Only with a DNS state.
    public let dnsLastStart: DNSLastStart?
    /// How many reconnects this attempt has begun because the app asked for
    /// them (`engine.reconnect`). The engine's own ones do not count.
    public let requestedReconnects: UInt16
    /// Whether this VPN carries the Mac's internet traffic (PRD #5).
    public let internet: EngineInternetReport

    public init(installedRouteCount: Int, protectionRouteCount: Int, reusedHostRouteCount: Int, retainedProtectionCount: Int,
                skipped: [Skipped], skippedOverflow: Int, dnsServersNotApplied: Int, dnsDomainsNotApplied: Int,
                failure: Failure?, dns: DNSState? = nil, dnsPlan: DNSPlan? = nil, dnsSkippedDomains: [SkippedDNSDomain] = [],
                dnsDiagnosis: DNSDiagnosis? = nil, dnsHold: DNSHold? = nil, dnsProposal: DNSProposalDigest? = nil, dnsChangedSinceConnect: Bool = false,
                dnsStarting: DNSProposalDigest? = nil, dnsLastStart: DNSLastStart? = nil, leftOutRoutes: [IPPrefix] = [], addedRoutes: [IPPrefix] = [],
                addedDomains: [DNSDomain] = [], ownDNSServers: [IPAddressLiteral] = [],
                usesGatewayNames: Bool = true, usesGatewayRoutes: Bool = true, requestedReconnects: Int = 0,
                internet: EngineInternetReport = .none) throws {
        let counts = [installedRouteCount, protectionRouteCount, reusedHostRouteCount, retainedProtectionCount,
                      dnsServersNotApplied, dnsDomainsNotApplied]
        guard counts.allSatisfy({ (0...Self.maximumCount).contains($0) }), skipped.count <= Self.maximumSkipped,
              (0...Int(Self.maximumSkippedOverflow)).contains(skippedOverflow),
              skippedOverflow == 0 || skipped.count == Self.maximumSkipped,
              skipped.allSatisfy(\.isConsistent),
              Self.dnsConsistent(dns, plan: dnsPlan, skippedDomains: dnsSkippedDomains),
              Self.diagnosisConsistent(dns, dnsDiagnosis), dnsHold == nil || dns == .publicationHeld,
              dnsProposal == nil || dns != nil && !dnsChangedSinceConnect, !dnsChangedSinceConnect || dns != nil,
              dnsStarting == nil || dns != nil && dnsStarting != dnsProposal && dnsStarting != dnsLastStart?.digest,
              dnsLastStart == nil || dns != nil,
              (try? NetworkPolicy.validated(leftOutRoutes)) == leftOutRoutes,
              (try? NetworkPolicy.validatedIncluded(addedRoutes)) == addedRoutes, Set(addedRoutes).isDisjoint(with: leftOutRoutes),
              (try? NetworkPolicy.validatedExtra(addedDomains)) == addedDomains,
              (try? NetworkPolicy.validatedServers(ownDNSServers)) != nil,
              let requestedReconnects = UInt16(exactly: requestedReconnects)
        else { throw EngineResultError.inconsistentStatus }
        self.installedRouteCount = UInt16(installedRouteCount); self.protectionRouteCount = UInt16(protectionRouteCount)
        self.reusedHostRouteCount = UInt16(reusedHostRouteCount); self.retainedProtectionCount = UInt16(retainedProtectionCount)
        self.skipped = skipped; self.skippedOverflow = UInt32(skippedOverflow)
        self.dnsServersNotApplied = UInt16(dnsServersNotApplied); self.dnsDomainsNotApplied = UInt16(dnsDomainsNotApplied)
        self.failure = failure
        self.leftOutRoutes = leftOutRoutes
        self.addedRoutes = addedRoutes
        self.addedDomains = addedDomains
        self.ownDNSServers = ownDNSServers
        self.usesGatewayNames = usesGatewayNames
        self.usesGatewayRoutes = usesGatewayRoutes
        self.dns = dns
        self.dnsPlan = dnsPlan
        self.dnsSkippedDomains = dnsSkippedDomains
        self.dnsDiagnosis = dnsDiagnosis
        self.dnsHold = dnsHold
        self.dnsProposal = dnsProposal
        self.dnsChangedSinceConnect = dnsChangedSinceConnect
        self.dnsStarting = dnsStarting
        self.dnsLastStart = dnsLastStart
        self.requestedReconnects = requestedReconnects
        self.internet = internet
    }

    static func diagnosisConsistent(_ state: DNSState?, _ diagnosis: DNSDiagnosis?) -> Bool {
        guard let diagnosis else { return true }
        switch state {
        case nil, .publicationHeld?, .notApplied?: return false
        case .configured?: return diagnosis.failure == nil && diagnosis.added && diagnosis.lastPoll == .passed
        case .failed?, .failedCleanupPending?, .cleanupPending?: return true
        }
    }

    static func dnsConsistent(_ state: DNSState?, plan: DNSPlan?, skippedDomains: [SkippedDNSDomain]) -> Bool {
        let domains = skippedDomains.map(\.domain)
        guard Set(domains).count == domains.count, domains.count <= maximumDNSDomains,
              plan?.firstMatchDomain.map(domains.contains) != true else { return false }
        switch state {
        case nil: return plan == nil && skippedDomains.isEmpty
        case .configured: return plan != nil
        case .publicationHeld, .notApplied: return plan == nil
        case .failed, .failedCleanupPending, .cleanupPending: return true
        }
    }
}

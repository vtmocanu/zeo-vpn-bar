import PrivilegedIPC
import VPNCore

/// M2 step 2: planning one lease against the other live leases. Pure, like
/// the single-lease plan: the serial network section (`NetworkOwnership`)
/// supplies the ownership view from its table and the journal, and the
/// connect path plans through it. On the wire a planned foreign key is the
/// existing foreign-route skip, and an owner skip names the owner's profile
/// (`EngineSupervisor.networkReport`).
extension RouteSlicePlan {
    /// Installed helper routes of every kind across all leases.
    static let maximumHelperRoutes = 2_048
    static let maximumLiveLeases = LeaseJournalSnapshot.maximumLeases

    /// What a cross-lease plan does when the helper-wide bound would be
    /// exceeded: a connect is refused (`limitExceeded`); a takeover for an
    /// already connected lease skips the excess as `overCap`.
    enum HelperRouteLimit: Equatable, Sendable { case refuse, skip }

    struct LiveLease: Equatable, Sendable {
        let leaseID: LeaseID
        let gatewayAddress: IPAddressLiteral
    }

    /// One installed tunnel route and its owner (in memory only).
    struct OwnedTunnelRoute: Equatable, Sendable {
        let owner: LeaseID
        let route: RouteRequest
        /// A host route for one of the lease's DNS servers
        /// (`DNSServerRoutes`): it holds its key and counts toward the caps,
        /// but no pushed include asked for it, so no split-route plan names it.
        var dnsServer = false
    }

    /// One installed protection: the journal record under its holder's engine
    /// (phase `applied`, its next hop the last verified one) and the leases
    /// the caller last recorded as referencing it. Plans recompute references
    /// from coverage; the supplied ones are validated, never trusted for need.
    struct InstalledProtection: Equatable, Sendable {
        let holder: LeaseID
        let record: LeaseJournalSnapshot.ProtectionRoute
        let references: [LeaseID]
    }

    struct OwnershipView: Equatable, Sendable {
        var tunnelRoutes: [OwnedTunnelRoute]
        var protections: [InstalledProtection]

        static let empty = OwnershipView(tunnelRoutes: [], protections: [])
    }

    struct CrossLeaseContext: Equatable, Sendable {
        /// Every live (not exited) lease in connection order, including ones
        /// still connecting (after the committed ones, in start order) and the
        /// planned lease itself. Holder ranks follow this order.
        let leases: [LiveLease]
        let ownership: OwnershipView
        /// This lease's tunnel routes added by the current attempt and not yet
        /// committed to the table (a checkpoint re-plan); each on its tunnel.
        var inFlight: [RouteRequest] = []
        /// Whether the caller will execute an executable re-point
        /// (`NetworkOwnership.repointsEnabled`; see `Repoint.executable`).
        /// When it will not, or for any other re-point, the plan never names
        /// it: see `crossLeasePlan`.
        var repointsEnabled = false
    }

    struct CrossLeasePlan: Equatable, Sendable {
        /// The wire carries the owner as its profile ID, never the lease.
        enum SkipReason: Equatable, Sendable {
            /// The exact key is installed by another live lease.
            case ownedByOtherProfile(LeaseID)
            /// The exact key is held by a kernel row that is not this
            /// lease's; no add is attempted (`EEXIST` stays the race fallback).
            case foreignRoute
        }

        struct Skipped: Equatable, Sendable {
            let prefix: IPPrefix
            let reason: SkipReason
        }

        struct PlannedProtection: Equatable, Sendable {
            /// `intent` for a new record; the journaled record when shared.
            let record: LeaseJournalSnapshot.ProtectionRoute
            let holder: LeaseID
            let references: [LeaseID]
        }

        /// A needed protection whose journaled next hop differs from the fresh
        /// underlying selection. Executed in place with a kernel route change
        /// (`NetworkOwnership.repoint`) only when `executable`; any other is
        /// refused, never re-pointed.
        struct Repoint: Equatable, Sendable {
            let current: LeaseJournalSnapshot.ProtectionRoute
            let target: LeaseJournalSnapshot.ProtectionRoute
            let holder: LeaseID
            let references: [LeaseID]

            /// An address next hop becoming on-link, or the reverse: the
            /// change message leaves the flag mask empty, so `RTF_GATEWAY`
            /// would not toggle and the readback could not match.
            var changesKind: Bool { current.gatewayKind != target.gatewayKind }

            /// Inside the scope the lane's `network-repoint-readback` verified
            /// on 2026-12-01: an unscoped IPv4 host route whose address next
            /// hop changes to another address next hop, on the same or
            /// another interface. IPv6 and on-link next hops were not
            /// exercised and keep the path for re-points that cannot run.
            var inVerifiedScope: Bool {
                guard let previous = current.request, let next = target.request else { return false }
                return previous.prefix.address.family == .ipv4 && next.prefix.address.family == .ipv4
                    && current.gatewayKind == .address && target.gatewayKind == .address
                    && !current.scoped && !target.scoped
            }

            /// Executed in place when re-pointing is enabled.
            var executable: Bool { !changesKind && inVerifiedScope }

            /// The record the holder journals once the change is verified.
            var applied: LeaseJournalSnapshot.ProtectionRoute { target.settled(.applied) }
        }

        let skipped: [Skipped]
        /// The same records as `Plan.protections`, with their holders.
        let newProtections: [PlannedProtection]
        /// Existing protections reused by reference: no kernel write.
        let sharedProtections: [PlannedProtection]
        let repoints: [Repoint]
        /// Other leases' installed routes covering a target that cannot be
        /// protected. Never withdrawn here; admission decides (`RouteSliceAdmission`).
        let unprotectedOtherRoutes: [OwnedTunnelRoute]
        /// Live gateways and system resolvers inside an unscoped row on a
        /// helper tunnel that is not an owned, matching route (a stale or
        /// mismatched row still forwarding into that tunnel). Never counted
        /// as coverage or ownership; reported so admission and cleanup can
        /// treat the target as possibly captured (a protection for it must
        /// not be dropped).
        var possiblyCapturedTargets: [IPAddressLiteral] = []
        /// This lease's count toward its per-lease cap: tunnel routes plus
        /// every protection it references.
        let routeCount: Int
        /// Installed helper routes after this plan: every lease's tunnel
        /// routes plus each protection once.
        let helperRouteCount: Int
    }

    /// Inputs `make` needs beyond the context, already read and bounded.
    struct CrossLeaseFacts {
        let kernelRoutes: [KernelRoute]
        let rows: [ProtectedRouteModel.Route]
        let owned: Set<UInt64>
        let resolvers: [IPAddressLiteral]
    }

    /// Stages after preprocessing: owned and foreign exact keys, protection
    /// over the global candidate set (others' installed routes plus this
    /// lease's survivors), caps counting protections, holder assignment.
    ///
    /// A re-point the caller cannot execute (re-pointing disabled, or not
    /// `Repoint.executable`) is never planned. When no installed route of any
    /// lease, and no row on a helper tunnel, covers its target, only this
    /// lease's new candidates need it: those covering the target are skipped
    /// as `unprotectable`, the plan is made again without them, and the
    /// existing record is left as it is. Otherwise existing state depends on
    /// it, and the plan is refused (`invalidInput`) with nothing written.
    static func crossLeasePlan(
        _ input: Input, context: CrossLeaseContext, candidates: [IPPrefix], skipped preprocessed: [Skipped],
        facts: CrossLeaseFacts, cap: Int, helperRouteLimit: HelperRouteLimit,
        budget: inout ProtectedRouteModel.OperationBudget
    ) throws(Refusal) -> Plan {
        func pass(withholding blocked: [IPAddressLiteral], budget: inout ProtectedRouteModel.OperationBudget) throws(Refusal) -> Plan {
            try crossLeasePass(input, context: context, candidates: candidates, skipped: preprocessed, facts: facts, cap: cap,
                               helperRouteLimit: helperRouteLimit, withholding: blocked, budget: &budget)
        }
        func executable(_ repoint: CrossLeasePlan.Repoint) -> Bool { context.repointsEnabled && repoint.executable }
        let first = try pass(withholding: [], budget: &budget)
        let unavailable = (first.crossLease?.repoints ?? []).filter { !executable($0) }
        guard !unavailable.isEmpty else { return first }
        var blocked: [IPAddressLiteral] = []
        for repoint in unavailable {
            guard let target = repoint.current.request?.prefix.address else { throw .invalidInput }
            do { try budget.consume(context.ownership.tunnelRoutes.count + context.inFlight.count + facts.kernelRoutes.count) } catch {
                throw .limitExceeded
            }
            // Installed (or still journaled in the table) routes of any
            // lease, this attempt's in-flight ones, and any row on a helper
            // tunnel: if one covers the target, existing state needs the record.
            let installed = context.ownership.tunnelRoutes.map(\.route) + context.inFlight
            let tunnelRows = facts.kernelRoutes.filter { !$0.isScoped && input.helperTunnelInterfaces.contains($0.interfaceIndex) }
            guard !installed.contains(where: { RoutePrefixArithmetic.contains($0.prefix, address: target) }),
                  !tunnelRows.contains(where: { RoutePrefixArithmetic.contains($0.prefix, address: target) }) else { throw .invalidInput }
            blocked.append(target)
        }
        let second = try pass(withholding: blocked, budget: &budget)
        // Without those candidates nothing may still need such a re-point.
        guard (second.crossLease?.repoints ?? []).allSatisfy(executable) else { throw .invalidInput }
        return second
    }

    /// One planning pass; candidates covering a `withholding` target are
    /// skipped as `unprotectable` before protection is evaluated.
    private static func crossLeasePass(
        _ input: Input, context: CrossLeaseContext, candidates: [IPPrefix], skipped preprocessed: [Skipped],
        facts: CrossLeaseFacts, cap: Int, helperRouteLimit: HelperRouteLimit, withholding blocked: [IPAddressLiteral],
        budget: inout ProtectedRouteModel.OperationBudget
    ) throws(Refusal) -> Plan {
        func charge(_ count: Int = 1) throws(Refusal) {
            do { try budget.consume(count) } catch { throw .limitExceeded }
        }
        let me = input.leaseID
        let ownership = context.ownership
        var owners: [IPPrefix: OwnedTunnelRoute] = [:]
        for owned in ownership.tunnelRoutes { owners[owned.route.prefix] = owned }
        var inFlight: [IPPrefix: RouteRequest] = [:]
        for route in context.inFlight { inFlight[route.prefix] = route }
        // Unscoped rows by exact key: each occupies it unless it is exactly a
        // route the table (or the current attempt) says is there.
        var rowsAtKey: [IPPrefix: [KernelRoute]] = [:]
        for row in facts.kernelRoutes where !row.isScoped {
            try charge()
            rowsAtKey[row.prefix, default: []].append(row)
        }
        func present(_ route: RouteRequest) -> Bool {
            ProtectionRouteMatcher.observeTunnelRoute(route, in: rowsAtKey[route.prefix] ?? []) == .matching
        }

        // 1. Exact keys. Another live lease's entry reserves the key even if
        // its row is gone or differs (never a second owner). This lease's own
        // entry or in-flight route keeps the key only when its row is absent
        // or matches; any other row at the key is foreign.
        // A key whose protection is still being removed is nobody's to take.
        var crossSkipped: [CrossLeasePlan.Skipped] = []
        var kept: [IPPrefix] = []
        try charge(input.journaledProtections.count)
        let openRemovals = input.journaledProtections.openRemovals
        for candidate in candidates {
            try charge()
            let rows = rowsAtKey[candidate] ?? []
            if let owned = owners[candidate], owned.owner != me {
                crossSkipped.append(.init(prefix: candidate, reason: .ownedByOtherProfile(owned.owner)))
            } else if openRemovals.contains(candidate) {
                crossSkipped.append(.init(prefix: candidate, reason: .foreignRoute))
            } else if rows.isEmpty {
                kept.append(candidate)
            } else if let mine = owners[candidate]?.route ?? inFlight[candidate], present(mine) {
                kept.append(candidate)
            } else {
                crossSkipped.append(.init(prefix: candidate, reason: .foreignRoute))
            }
        }
        try charge(kept.count * blocked.count)
        let withheld = kept.filter { prefix in blocked.contains { RoutePrefixArithmetic.contains(prefix, address: $0) } }
        kept.removeAll { withheld.contains($0) }

        // 2. Protection over the global set, with every live gateway. Only
        // other leases' routes whose rows are present count as covering: a
        // stale entry reserves its key but is no evidence of a route.
        let others = ownership.tunnelRoutes.filter { $0.owner != me }
        var covering: [OwnedTunnelRoute] = []
        for route in others {
            try charge()
            if present(route.route) { covering.append(route) }
        }
        let installed = covering.map { ProtectedRouteModel.Candidate(leaseID: $0.owner, prefix: $0.route.prefix) }
        // Possible capture, separate from ownership: helper-tunnel rows that
        // no owned, matching route (another lease's or this lease's own, or
        // an in-flight addition) accounts for.
        var accounted: Set<RouteRequest> = Set(covering.map(\.route))
        for route in ownership.tunnelRoutes where route.owner == me && present(route.route) { accounted.insert(route.route) }
        for route in context.inFlight where present(route) { accounted.insert(route) }
        let unaccounted = facts.kernelRoutes.filter { row in
            !row.isScoped && input.helperTunnelInterfaces.contains(row.interfaceIndex)
                && !(owners[row.prefix].map { accounted.contains($0.route) && $0.route.interfaceIndex == row.interfaceIndex } ?? false)
                && !(inFlight[row.prefix].map { accounted.contains($0) && $0.interfaceIndex == row.interfaceIndex } ?? false)
        }
        try charge(facts.kernelRoutes.count)
        var captured: [IPAddressLiteral] = []
        for target in context.leases.map(\.gatewayAddress) + facts.resolvers where !captured.contains(target) {
            try charge(unaccounted.count + captured.count)
            if unaccounted.contains(where: { RoutePrefixArithmetic.contains($0.prefix, address: target) }) { captured.append(target) }
        }
        let snapshot = ProtectedRouteModel.Snapshot(
            routes: facts.rows, helperOwnedRouteIDs: facts.owned, helperTunnelInterfaces: input.helperTunnelInterfaces,
            gateways: context.leases.map { .init(leaseID: $0.leaseID, address: $0.gatewayAddress) }, systemResolvers: facts.resolvers)
        let inputLimit = facts.rows.count + facts.owned.count + input.helperTunnelInterfaces.count + context.leases.count
            + facts.resolvers.count + kept.count + installed.count + 1
        func evaluate(_ prefixes: [IPPrefix], budget: inout ProtectedRouteModel.OperationBudget) throws(Refusal) -> ProtectedRouteModel.Result {
            do {
                return try ProtectedRouteModel.evaluate(prefixes.map { .init(leaseID: me, prefix: $0) }, installed: installed,
                                                        snapshot: snapshot, inputLimit: inputLimit, budget: &budget)
            } catch { throw .limitExceeded }
        }
        let first = try evaluate(kept, budget: &budget)
        var skipped = preprocessed
        for prefix in withheld { skipped.append(Skipped(prefix: prefix, reason: .unprotectable)) }
        for candidate in first.unprotectable { skipped.append(Skipped(prefix: candidate.prefix, reason: .unprotectable)) }
        let survivors = first.routes.map(\.prefix)

        // 3. Caps: admit survivors one by one (this lease's installed ones
        // first, so a re-plan keeps them, then input order) while every lease
        // whose count grows stays within `cap` and, for a takeover, the
        // helper within its bound. A route that does not fit is `overCap`; a
        // later one that fits (it needs no new protection) is still admitted.
        // When this lease references no protection, that is exactly the first
        // `cap` survivors, as in the single-lease plan.
        var ledger = CapLedger(
            me: me, leases: context.leases, others: others, covering: covering, existing: ownership.protections,
            targets: first.protections.filter { !$0.reusesForeignHost }.map(\.address), resolvers: facts.resolvers)
        // This lease's DNS server routes are kept whatever is planned here.
        let dnsRoutes = ownership.tunnelRoutes.filter { $0.owner == me && $0.dnsServer }.count
        ledger.reserve(dnsRoutes)
        try charge(ledger.setupCost)
        let order = survivors.filter { owners[$0]?.owner == me } + survivors.filter { owners[$0]?.owner != me }
        var admitted: Set<IPPrefix> = []
        for prefix in order {
            try charge(ledger.targetCount)
            if ledger.admit(prefix, cap: cap, helperLimit: helperRouteLimit == .skip ? maximumHelperRoutes : nil) { admitted.insert(prefix) }
        }
        let capped = survivors.filter(admitted.contains)
        for prefix in survivors where !admitted.contains(prefix) { skipped.append(Skipped(prefix: prefix, reason: .overCap)) }
        let final = try evaluate(capped, budget: &budget)
        guard final.routes.map(\.prefix) == capped, final.unprotectable.isEmpty else { throw .invalidInput }

        // 4. Classify each needed protection and assign its holder.
        var newProtections: [CrossLeasePlan.PlannedProtection] = []
        var shared: [CrossLeasePlan.PlannedProtection] = []
        var repoints: [CrossLeasePlan.Repoint] = []
        var reused: [IPAddressLiteral] = []
        var referenced = 0
        for protection in final.protections {
            try charge(ownership.protections.count)
            if protection.reusesForeignHost { reused.append(protection.address); continue }
            if protection.references.contains(me) { referenced += 1 }
            let fresh = try record(protection)
            if let existing = ownership.protections.first(where: { $0.record.destination == fresh.destination }) {
                if sameRoute(existing.record, fresh) {
                    shared.append(.init(record: existing.record, holder: existing.holder, references: protection.references))
                } else {
                    repoints.append(.init(current: existing.record, target: fresh, holder: existing.holder, references: protection.references))
                }
            } else {
                guard let holder = holder(for: protection.address, references: protection.references, leases: context.leases) else {
                    throw .invalidInput
                }
                newProtections.append(.init(record: fresh, holder: holder, references: protection.references))
            }
        }
        // Every holder's record keeps the per-engine journal bound.
        for lease in context.leases {
            let held = ownership.protections.filter { $0.holder == lease.leaseID }.map(\.record)
                + newProtections.filter { $0.holder == lease.leaseID }.map(\.record)
            do { try LeaseJournalCodec.validateNetwork(.init(protectionRoutes: held)) } catch {
                throw held.count > LeaseJournalSnapshot.maximumProtectionRoutesPerEngine ? .tooManyProtections : .invalidInput
            }
        }
        let routeCount = capped.count + referenced + dnsRoutes
        // The admission walk already proved this; a lease whose references
        // alone exceed the cap admits nothing.
        guard capped.isEmpty || routeCount <= cap else { throw .invalidInput }
        let helperRouteCount = others.count + capped.count + dnsRoutes + ownership.protections.count + newProtections.count
        if helperRouteCount > maximumHelperRoutes { throw .limitExceeded }

        var unprotectedOthers: [OwnedTunnelRoute] = []
        for candidate in final.unprotectedInstalled {
            if let route = others.first(where: { $0.route.prefix == candidate.prefix }) { unprotectedOthers.append(route) }
        }
        let tunnelRoutes = capped.map { RouteRequest(prefix: $0, gateway: .link(index: input.tunnelIndex), interfaceIndex: input.tunnelIndex, scoped: false) }
        let (dnsServers, dnsDomains) = dnsNotApplied(input.metadata)
        return Plan(
            outcome: .planned, tunnelRoutes: tunnelRoutes, protections: newProtections.map(\.record), reusedHostRoutes: reused,
            skipped: skipped, dnsServersNotApplied: dnsServers, dnsDomainsNotApplied: dnsDomains,
            crossLease: CrossLeasePlan(
                skipped: crossSkipped, newProtections: newProtections, sharedProtections: shared, repoints: repoints,
                unprotectedOtherRoutes: unprotectedOthers, possiblyCapturedTargets: captured, routeCount: routeCount,
                helperRouteCount: helperRouteCount))
    }

    /// Holder rule: a gateway's protection lives under its owner (the
    /// earliest in connection order when gateways are shared, also when the
    /// address is a resolver too); a resolver-only protection under the
    /// earliest covering lease.
    static func holder(for address: IPAddressLiteral, references: [LeaseID], leases: [LiveLease]) -> LeaseID? {
        if let owner = leases.first(where: { $0.gatewayAddress == address }) { return owner.leaseID }
        let rank = Dictionary(uniqueKeysWithValues: leases.enumerated().map { ($1.leaseID, $0) })
        return references.filter { rank[$0] != nil }.min { rank[$0]! < rank[$1]! }
    }

    /// Records compared on what they install, ignoring the journal phase.
    static func sameRoute(_ a: LeaseJournalSnapshot.ProtectionRoute, _ b: LeaseJournalSnapshot.ProtectionRoute) -> Bool {
        var a = a, b = b
        a.phase = .intent; b.phase = .intent
        return a == b
    }
}

extension RouteSlicePlan.CrossLeaseContext {
    /// Bounds first, then consistency with the planned lease and the journal.
    func validate(for input: RouteSlicePlan.Input) throws(RouteSlicePlan.Refusal) {
        guard leases.count <= RouteSlicePlan.maximumLiveLeases,
              ownership.tunnelRoutes.count <= RouteSlicePlan.maximumHelperRoutes,
              ownership.protections.count <= RouteSlicePlan.maximumJournaledProtections,
              inFlight.count <= RouteSlicePlan.maximumTunnelRoutes else { throw .limitExceeded }
        let ids = Set(leases.map(\.leaseID))
        guard ids.count == leases.count,
              leases.filter({ $0.leaseID == input.leaseID }).map(\.gatewayAddress) == [input.metadata.gatewayAddress]
        else { throw .invalidInput }
        var keys: Set<IPPrefix> = []
        for owned in ownership.tunnelRoutes {
            let route = owned.route
            guard ids.contains(owned.owner), keys.insert(route.prefix).inserted, !route.scoped,
                  route.gateway == .link(index: route.interfaceIndex), input.helperTunnelInterfaces.contains(route.interfaceIndex),
                  (owned.owner == input.leaseID) == (route.interfaceIndex == input.tunnelIndex) else { throw .invalidInput }
        }
        var destinations: Set<String> = []
        for installed in ownership.protections {
            let record = installed.record
            guard ids.contains(installed.holder), installed.references.allSatisfy(ids.contains), record.phase == .applied,
                  destinations.insert(record.destination).inserted, input.journaledProtections.contains(record),
                  let prefix = record.request?.prefix, prefix.length == prefix.address.bitWidth, !record.scoped,
                  !keys.contains(prefix) else { throw .invalidInput }
        }
        // In-flight routes are this lease's, on its tunnel, not yet in the table.
        for route in inFlight {
            guard keys.insert(route.prefix).inserted, !route.scoped, route.interfaceIndex == input.tunnelIndex,
                  route.gateway == .link(index: input.tunnelIndex) else { throw .invalidInput }
        }
    }
}

/// Per-lease route counts while survivors are admitted one by one. Small:
/// targets are bounded by live gateways plus eight resolvers.
private struct CapLedger {
    struct Target {
        let address: IPAddressLiteral
        let gatewayOwners: [LeaseID]
        let isResolver: Bool
        let existing: Bool
        let othersCovering: Set<LeaseID>
        var coveredByMe = false

        var needed: Bool { coveredByMe || !othersCovering.isEmpty }

        func references(me: LeaseID) -> Set<LeaseID> {
            guard needed else { return [] }
            var references = Set(gatewayOwners)
            if isResolver {
                references.formUnion(othersCovering)
                if coveredByMe { references.insert(me) }
            }
            return references
        }
    }

    let me: LeaseID
    var targets: [Target]
    var counts: [LeaseID: Int]
    var helperRoutes: Int
    let setupCost: Int
    var targetCount: Int { targets.count }

    /// `others` count toward their owners' caps and the helper total;
    /// only `covering` (rows present) makes a protection needed.
    init(me: LeaseID, leases: [RouteSlicePlan.LiveLease], others: [RouteSlicePlan.OwnedTunnelRoute],
         covering: [RouteSlicePlan.OwnedTunnelRoute], existing: [RouteSlicePlan.InstalledProtection], targets addresses: [IPAddressLiteral], resolvers: [IPAddressLiteral]) {
        self.me = me
        let existingDestinations = Set(existing.compactMap { $0.record.request?.prefix.address })
        targets = addresses.map { address in
            Target(address: address, gatewayOwners: leases.filter { $0.gatewayAddress == address }.map(\.leaseID),
                   isResolver: resolvers.contains(address), existing: existingDestinations.contains(address),
                   othersCovering: Set(covering.filter { RoutePrefixArithmetic.contains($0.route.prefix, address: address) }.map(\.owner)))
        }
        setupCost = addresses.count * (leases.count + resolvers.count + covering.count + existing.count)
        var counts: [LeaseID: Int] = [:]
        for route in others { counts[route.owner, default: 0] += 1 }
        for target in targets {
            for lease in target.references(me: me) { counts[lease, default: 0] += 1 }
        }
        self.counts = counts
        let newlyNeeded = targets.filter { $0.needed && !$0.existing }.count
        helperRoutes = others.count + existing.count + newlyNeeded
    }

    /// Counts routes this lease holds outside its split-route plan.
    mutating func reserve(_ routes: Int) {
        counts[me, default: 0] += routes
        helperRoutes += routes
    }

    /// Admits one more route of this lease if every lease whose count grows
    /// stays within `cap` and, when given, the helper within `helperLimit`.
    mutating func admit(_ prefix: IPPrefix, cap: Int, helperLimit: Int?) -> Bool {
        var next = self
        next.counts[me, default: 0] += 1
        next.helperRoutes += 1
        var grown: Set<LeaseID> = [me]
        for index in next.targets.indices where !next.targets[index].coveredByMe
            && RoutePrefixArithmetic.contains(prefix, address: next.targets[index].address) {
            let before = next.targets[index].references(me: me)
            if !next.targets[index].needed && !next.targets[index].existing { next.helperRoutes += 1 }
            next.targets[index].coveredByMe = true
            for lease in next.targets[index].references(me: me).subtracting(before) {
                next.counts[lease, default: 0] += 1
                grown.insert(lease)
            }
        }
        guard grown.allSatisfy({ next.counts[$0, default: 0] <= cap }),
              helperLimit.map({ next.helperRoutes <= $0 }) ?? true else { return false }
        self = next
        return true
    }
}

import Foundation

/// Measurement 14 (changed-server replacement), pure grading. Offsets are
/// microseconds from the case's own clock origin. Nothing here runs a lookup
/// or touches the store; the root case records these facts and this grades
/// them.
public struct NetworkSpikeReplacementProbe: Codable, Equatable, Sendable {
    public let startMicroseconds: Int64
    /// Nil when the lookup reached its deadline.
    public let endMicroseconds: Int64?
    /// The lookup returned the fixture's expected answer.
    public let succeeded: Bool
    /// The fixture server whose receipt this lookup produced, if any.
    public let answeredBy: NetworkSpikeDNSServer?
    /// The capture matched a physical query for this lookup's nonce name.
    public let exposed: Bool

    public init(startMicroseconds: Int64, endMicroseconds: Int64?, succeeded: Bool, answeredBy: NetworkSpikeDNSServer?, exposed: Bool) {
        self.startMicroseconds = startMicroseconds; self.endMicroseconds = endMicroseconds
        self.succeeded = succeeded; self.answeredBy = answeredBy; self.exposed = exposed
    }

    /// A well-formed interval: nonnegative start, and an end not before it.
    public var wellFormed: Bool { startMicroseconds >= 0 && (endMicroseconds.map { $0 >= startMicroseconds } ?? true) }

    /// The answering server, only for a completed, successful lookup with a
    /// receipt; a lookup that reached its deadline is never answered.
    public var answer: NetworkSpikeDNSServer? {
        guard wellFormed, endMicroseconds != nil, succeeded else { return nil }
        return answeredBy
    }
}

/// One store mutation: when the call began and when it returned.
public struct NetworkSpikeReplacementMutation: Codable, Equatable, Sendable {
    public let beganMicroseconds: Int64
    public let returnedMicroseconds: Int64
    public init(beganMicroseconds: Int64, returnedMicroseconds: Int64) {
        self.beganMicroseconds = beganMicroseconds; self.returnedMicroseconds = returnedMicroseconds
    }

    /// One probe started before the mutation began and still outstanding when
    /// it returned, and one probe started after it returned.
    public func bracketed(by probes: [NetworkSpikeReplacementProbe]) -> Bool {
        let spanning = probes.contains { probe in
            guard probe.startMicroseconds < beganMicroseconds else { return false }
            // A lookup that hit its deadline was outstanding for its whole window.
            return (probe.endMicroseconds ?? .max) > returnedMicroseconds
        }
        return spanning && probes.contains { $0.startMicroseconds >= returnedMicroseconds }
    }
}

/// The facts the `replacementChangedServer` case records for grading.
public struct NetworkSpikeReplacementFacts: Codable, Equatable, Sendable {
    /// Capture intact from the first control to the final drain, with the
    /// physical interface identity and default path stable: enough to grade a
    /// matched exposure.
    public let captureValid: Bool
    /// The UDP physical control and the unpublished-name control both passed:
    /// required, beside valid capture, for a quiet pass.
    public let controlsValid: Bool
    /// A's key read back, its resolver rendered and one probe answered by `first`.
    public let aReady: Bool
    /// The direct lane query to the new server produced a receipt at `second`
    /// with no physical copy, the route selecting the owned tunnel row.
    public let bPathReady: Bool
    public let addB: NetworkSpikeReplacementMutation?
    /// Both resolvers were rendered during the overlap.
    public let bothRendered: Bool
    public let removeA: NetworkSpikeReplacementMutation?
    /// A read proving A absent, after its removal returned.
    public let aAbsentVerifiedMicroseconds: Int64?
    /// Both guards read back intact whenever they were required, and every
    /// key read matched the expected presence.
    public let guardsAndKeysIntact: Bool
    /// Any physical query captured outside the probes, cleanup included.
    public let otherExposure: Bool
    /// Cleanup removed every key, guard and route, and its verify passed.
    public let cleanupClean: Bool
    public let probes: [NetworkSpikeReplacementProbe]

    public init(captureValid: Bool, controlsValid: Bool, aReady: Bool, bPathReady: Bool, addB: NetworkSpikeReplacementMutation?,
                bothRendered: Bool, removeA: NetworkSpikeReplacementMutation?, aAbsentVerifiedMicroseconds: Int64?,
                guardsAndKeysIntact: Bool, otherExposure: Bool, cleanupClean: Bool, probes: [NetworkSpikeReplacementProbe]) {
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.aReady = aReady; self.bPathReady = bPathReady
        self.addB = addB; self.bothRendered = bothRendered; self.removeA = removeA
        self.aAbsentVerifiedMicroseconds = aAbsentVerifiedMicroseconds; self.guardsAndKeysIntact = guardsAndKeysIntact
        self.otherExposure = otherExposure; self.cleanupClean = cleanupClean; self.probes = probes
    }

    /// B add began <= returned <= A remove began <= returned <= A absence
    /// verified, and every probe interval well formed.
    public var ordered: Bool {
        guard let addB, let removeA, let absent = aAbsentVerifiedMicroseconds else { return false }
        return addB.beganMicroseconds >= 0 && addB.beganMicroseconds <= addB.returnedMicroseconds
            && addB.returnedMicroseconds <= removeA.beganMicroseconds && removeA.beganMicroseconds <= removeA.returnedMicroseconds
            && removeA.returnedMicroseconds <= absent && probes.allSatisfy(\.wellFormed)
    }

    /// The servers a probe may be answered by, from its whole interval: `first`
    /// when it completed before B's add began, `second` when it started after
    /// A's verified absence, either otherwise.
    public func allowed(_ probe: NetworkSpikeReplacementProbe) -> Set<NetworkSpikeDNSServer> {
        if let addB, let end = probe.endMicroseconds, end < addB.beganMicroseconds { return [.first] }
        if addB == nil { return [.first] }
        if let absent = aAbsentVerifiedMicroseconds, probe.startMicroseconds > absent { return [.second] }
        return [.first, .second]
    }

    /// B's system-resolver readiness: both resolvers rendered and a
    /// receipt-backed probe answered by `second` lying wholly between B's add
    /// returning and A's removal beginning. A is removed only after it.
    public var bResolverReady: Bool {
        guard bothRendered, let addB else { return false }
        let limit = removeA?.beganMicroseconds ?? .max
        return probes.contains { probe in
            guard probe.answer == .second, let end = probe.endMicroseconds else { return false }
            return probe.startMicroseconds >= addB.returnedMicroseconds && end <= limit
        }
    }
}

/// The facts the `replacementReadinessFails` variant records for grading.
public struct NetworkSpikeReadinessFailureFacts: Codable, Equatable, Sendable {
    public let captureValid: Bool
    public let controlsValid: Bool
    /// The owned `/32` to the new server was withdrawn and its absence verified.
    public let withdrawalVerified: Bool
    /// The direct readiness query produced no receipt at `second`.
    public let readinessFailed: Bool
    public let bNeverAdded: Bool
    /// Key A and both guards read back intact throughout.
    public let aAndGuardsIntact: Bool
    public let cleanupClean: Bool
    public let otherExposure: Bool
    /// Fresh probes after the readiness failure.
    public let probes: [NetworkSpikeReplacementProbe]

    public init(captureValid: Bool, controlsValid: Bool, withdrawalVerified: Bool, readinessFailed: Bool, bNeverAdded: Bool,
                aAndGuardsIntact: Bool, cleanupClean: Bool, otherExposure: Bool, probes: [NetworkSpikeReplacementProbe]) {
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.withdrawalVerified = withdrawalVerified; self.readinessFailed = readinessFailed
        self.bNeverAdded = bNeverAdded; self.aAndGuardsIntact = aAndGuardsIntact; self.cleanupClean = cleanupClean
        self.otherExposure = otherExposure; self.probes = probes
    }
}

extension NetworkSpikeInterpretation {
    /// `replacementSeamless` is the result for the sampled transitions only.
    public static func replacement(_ facts: NetworkSpikeReplacementFacts) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        // A matched exposure needs valid capture only; a quiet pass also needs both controls.
        if facts.captureValid, facts.otherExposure || facts.probes.contains(where: \.exposed) {
            return (.replacementExposed, .observed)
        }
        guard facts.captureValid, facts.controlsValid, facts.cleanupClean, facts.ordered, facts.aReady, facts.bPathReady,
              facts.guardsAndKeysIntact, let addB = facts.addB, let removeA = facts.removeA,
              facts.bResolverReady, addB.bracketed(by: facts.probes), removeA.bracketed(by: facts.probes),
              !facts.probes.isEmpty,
              facts.probes.allSatisfy({ probe in probe.answer.map { facts.allowed(probe).contains($0) } ?? false }),
              let absent = facts.aAbsentVerifiedMicroseconds,
              facts.probes.contains(where: { $0.startMicroseconds > absent && $0.answer == .second })
        else { return (.replacementInconclusive, .inconclusive) }
        return (.replacementSeamless, .observed)
    }

    public static func readinessFailure(_ facts: NetworkSpikeReadinessFailureFacts) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        if facts.captureValid, facts.otherExposure || facts.probes.contains(where: \.exposed) {
            return (.readinessFailureExposed, .observed)
        }
        guard facts.captureValid, facts.controlsValid, facts.withdrawalVerified, facts.readinessFailed, facts.bNeverAdded,
              facts.aAndGuardsIntact, facts.cleanupClean, !facts.probes.isEmpty, facts.probes.allSatisfy({ $0.answer == .first })
        else { return (.readinessFailureInconclusive, .inconclusive) }
        return (.readinessFailurePreserved, .observed)
    }
}

/// Measurement 14 preflight, per guard pair: no row for the /31 prefix in any scope, the
/// documentation neighbour has no host route, and the neighbour is not used
/// by the fixture or the host's relevant network configuration (resolvers,
/// default gateways, interface addresses). Unknown evidence is a failure.
public struct NetworkSpikeReplacementPreflight: Codable, Equatable, Sendable {
    public enum Failure: String, Codable, Equatable, Sendable {
        case evidenceUnavailable, guardPrefixOccupied, neighbourRouted, neighbourConfigured
    }

    public struct Pair: Codable, Equatable, Sendable {
        public let prefix: NetworkSpikeGuardPrefix
        /// Rows for the pair's /31 prefix in any scope, as the native guard
        /// snapshot counts them (a scoped row for the prefix is a conflict
        /// there too); nil when unreadable.
        public let pairRows: Int?
        /// Host rows for the neighbour address, any scope; nil when unreadable.
        public let neighbourHostRows: Int?
        /// The neighbour appears among the host's resolvers, default gateways
        /// or interface addresses, or the fixture's addresses; nil when unknown.
        public let neighbourConfigured: Bool?
        public init(prefix: NetworkSpikeGuardPrefix, pairRows: Int?, neighbourHostRows: Int?, neighbourConfigured: Bool?) {
            self.prefix = prefix; self.pairRows = pairRows; self.neighbourHostRows = neighbourHostRows
            self.neighbourConfigured = neighbourConfigured
        }
    }

    /// The first failure across both pairs, or nil when both are clear. Both
    /// pairs must be present, each once, and only the two /31 pair guards.
    public static func evaluate(_ pairs: [Pair]) -> Failure? {
        guard pairs.count == 2, Set(pairs.map(\.prefix)) == [.firstServerPair, .secondServerPair] else { return .evidenceUnavailable }
        for pair in pairs {
            guard let rows = pair.pairRows, let hosts = pair.neighbourHostRows, let configured = pair.neighbourConfigured else {
                return .evidenceUnavailable
            }
            if rows != 0 { return .guardPrefixOccupied }
            if hosts != 0 { return .neighbourRouted }
            if configured { return .neighbourConfigured }
        }
        return nil
    }
}

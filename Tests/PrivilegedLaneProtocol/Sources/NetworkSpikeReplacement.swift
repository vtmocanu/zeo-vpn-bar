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

/// Measurement 14 fixture responder (pure): answers IPv4 UDP questions for
/// any armed nonce on either fixture server, and records a receipt bound to
/// the nonce, the destination server and the nonce's kind. A direct
/// readiness query is armed as its own kind, so its receipt never counts as
/// system-resolver evidence. Unarmed nonces are counted, never answered.
public struct NetworkSpikeReplacementResponder: Sendable {
    public enum Kind: String, Codable, Equatable, Sendable { case probe, readiness }

    public struct Receipt: Codable, Equatable, Sendable {
        public let nonce: NetworkSpikeNonce
        public let server: NetworkSpikeDNSServer
        public let kind: Kind
    }

    public static let maximumArmed = 64
    public static let maximumReceipts = 512
    public private(set) var armed: [(NetworkSpikeNonce, Kind)] = []
    public private(set) var receipts: [Receipt] = []
    public private(set) var unarmed: UInt32 = 0
    /// Set when a bound was reached; the case is then invalid.
    public private(set) var overflowed = false

    public init() {}

    public mutating func arm(_ nonce: NetworkSpikeNonce, kind: Kind) {
        guard !armed.contains(where: { $0.0 == nonce }) else { return }
        guard armed.count < Self.maximumArmed else { overflowed = true; return }
        armed.append((nonce, kind))
    }

    /// The reply to write, if any. A fixture-targeted question for an armed
    /// nonce is answered positively by the server it was sent to.
    public mutating func respond(_ packet: Data) -> Data? {
        // IPv4 only, before the shared parser (which also accepts IPv6 fixture packets).
        let prefix = Array(packet.prefix(24))
        guard prefix.count == 24, prefix.prefix(4).elementsEqual([0, 0, 0, 2]) else { return nil }
        for (nonce, kind) in armed {
            for server in [NetworkSpikeDNSServer.first, .second] {
                let fixture = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: server, mode: .positive)
                let observation = fixture.observe(packet)
                guard observation.targetsFixture, case .udpQuery(_, let reply?) = observation.result else { continue }
                if receipts.count < Self.maximumReceipts { receipts.append(.init(nonce: nonce, server: server, kind: kind)) }
                else { overflowed = true }
                return reply
            }
        }
        // An IPv4 packet to either fixture server that no armed nonce answered.
        if [NetworkSpikeDNSServer.first, .second].contains(where: { Array(prefix[20..<24]) == $0.ipv4 }) {
            if unarmed < .max { unarmed += 1 }
        }
        return nil
    }

    /// The DNS payload of a direct A question for `nonce` under the case's
    /// own domain (`<label>.probe.<owner>.a.test`, the lookup's base name),
    /// so the case capture matches it like every probe.
    public static func question(_ nonce: NetworkSpikeNonce, owner: NetworkSpikeNonce, id: UInt16) -> Data {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        let text = nonce.label + ".probe." + owner.label + "." + NetworkSpikeDNSZone.a.rawValue
        for label in text.split(separator: ".") {
            bytes.append(UInt8(label.utf8.count))
            bytes.append(contentsOf: Array(label.utf8))
        }
        bytes.append(contentsOf: [0, 0, 1, 0, 1])
        return Data(bytes)
    }

    /// Whether `reply` answers `question`: same ID, the response bit set, and
    /// the same question section.
    public static func replyMatches(_ reply: Data, question: Data) -> Bool {
        let r = Array(reply), q = Array(question)
        guard r.count >= q.count, q.count > 12, r[0] == q[0], r[1] == q[1], r[2] & 0x80 != 0 else { return false }
        return r[4] == 0 && r[5] == 1 && r[12..<q.count].elementsEqual(q[12...])
    }

    /// The servers whose receipts name `nonce` with `kind`.
    public func servers(for nonce: NetworkSpikeNonce, kind: Kind) -> Set<NetworkSpikeDNSServer> {
        Set(receipts.filter { $0.nonce == nonce && $0.kind == kind }.map(\.server))
    }
}

/// Measurement 14: what the readiness route lookup established. Only a
/// usable selection away from the tunnel, or the kernel's explicit no-route
/// reply (ESRCH), is a refusal; any other lookup error is a harness failure.
public enum NetworkSpikeReadinessRoute: Equatable, Sendable {
    case selectsTunnel
    case refused
    case lookupFailed(Int32)
    case invalidSetup

    /// `status` is the lookup's return (0 on success), `error` its errno,
    /// `index` the selected interface on success.
    public static func classify(status: Int32, error: Int32, index: UInt32, tunnelIndex: UInt32) -> Self {
        guard tunnelIndex != 0 else { return .invalidSetup }
        if status != 0 { return error == ESRCH ? .refused : .lookupFailed(error) }
        guard index != 0 else { return .lookupFailed(0) }
        return index == tunnelIndex ? .selectsTunnel : .refused
    }
}

/// Measurement 14 probe scheduler, as a pure state machine over a caller's
/// clock (microseconds). The caller runs each started lookup and reports its
/// end; `tick` says what to start and which lookups reached their deadline.
/// Probes start at a fixed cadence, at most `maximumOutstanding` at once (a
/// due start waits for capacity). A mutation is bracketed: `prepareMutation`
/// starts a probe if none is outstanding, the caller mutates while it is
/// outstanding, and after `mutationReturned` the next start is due at once.
/// After `stop` no probe starts, and `drained` holds once none is outstanding.
public struct NetworkSpikeReplacementScheduler: Sendable {
    public struct Slot: Equatable, Sendable {
        public let index: Int
        public let startMicroseconds: Int64
        public var endMicroseconds: Int64?
        public var succeeded = false
        public var expired = false
        /// For an expired lookup: the caller confirmed its child stopped.
        public var reaped = false
        public var outstanding: Bool { endMicroseconds == nil && !expired }
        /// Holds one of the live slots: outstanding, or expired and not yet stopped.
        public var live: Bool { outstanding || (expired && !reaped) }
    }

    public enum Action: Equatable, Sendable {
        case start(Int)
        /// The lookup reached its deadline; the caller abandons it.
        case expire(Int)
    }

    public let cadence: Int64
    public let deadline: Int64
    public let maximumOutstanding: Int
    public let maximumProbes: Int
    public private(set) var slots: [Slot] = []
    public private(set) var stopped = false
    /// Set when a start was refused by `maximumProbes`; the case is then invalid.
    public private(set) var exhausted = false
    private var nextStart: Int64?
    private var immediate = false

    public init(cadence: Int64 = 250_000, deadline: Int64 = 5_000_000, maximumOutstanding: Int = 2, maximumProbes: Int = 60) {
        self.cadence = cadence; self.deadline = deadline
        self.maximumOutstanding = maximumOutstanding; self.maximumProbes = maximumProbes
    }

    public var outstanding: Int { slots.filter(\.outstanding).count }
    /// Outstanding plus expired lookups whose children have not stopped yet:
    /// what the capacity limit counts.
    public var live: Int { slots.filter(\.live).count }
    public var drained: Bool { stopped && live == 0 }

    /// Expires overdue lookups, then starts at most one due probe.
    public mutating func tick(now: Int64) -> [Action] {
        var actions: [Action] = []
        for position in slots.indices where slots[position].outstanding && now - slots[position].startMicroseconds >= deadline {
            slots[position].expired = true
            actions.append(.expire(slots[position].index))
        }
        let due = immediate || (nextStart.map { now >= $0 } ?? true)
        if !stopped, due, let started = start(now: now) { actions.append(.start(started)) }
        return actions
    }

    /// A completion at or past the deadline expires the slot instead, the
    /// same cutoff `tick` uses, whichever arrives first.
    public mutating func completed(_ index: Int, at now: Int64, succeeded: Bool) {
        guard let position = slots.firstIndex(where: { $0.index == index }), slots[position].outstanding else { return }
        if now - slots[position].startMicroseconds >= deadline {
            slots[position].expired = true
            // The child has finished: nothing is left to stop.
            slots[position].reaped = true
            return
        }
        slots[position].endMicroseconds = now
        slots[position].succeeded = succeeded
    }

    /// The caller stopped an expired lookup's child; its slot is free.
    public mutating func reaped(_ index: Int) {
        guard let position = slots.firstIndex(where: { $0.index == index }), slots[position].expired else { return }
        slots[position].reaped = true
    }

    /// Before a mutation: the index of an outstanding probe started at or
    /// before `now`, starting one if none is outstanding. The caller begins
    /// the mutation at a strictly later clock reading and records that
    /// reading as its start, so the probe starts before it; the grader checks
    /// that and that the probe was still outstanding when the mutation
    /// returned. Nil (stopped or exhausted) means it cannot be bracketed.
    public mutating func prepareMutation(now: Int64) -> (index: Int, started: Bool)? {
        guard !stopped, !exhausted else { return nil }
        // The same deadline cutoff as `tick` and `completed`: an overdue slot is
        // never a bracket, though it keeps its capacity until `tick` expires it
        // and the caller reaps its child.
        if let open = slots.first(where: { $0.outstanding && $0.startMicroseconds <= now && now - $0.startMicroseconds < deadline }) {
            return (open.index, false)
        }
        guard let started = start(now: now) else { return nil }
        return (started, true)
    }

    /// After a mutation returned: the next start is due immediately.
    public mutating func mutationReturned() { immediate = true }

    public mutating func stop() { stopped = true }

    private mutating func start(now: Int64) -> Int? {
        guard live < maximumOutstanding else { return nil }
        guard slots.count < maximumProbes else { exhausted = true; return nil }
        let index = slots.count
        slots.append(.init(index: index, startMicroseconds: now))
        nextStart = now + cadence
        immediate = false
        return index
    }
}

/// The parent's stdout forms of the measurement 14 facts.
public struct NetworkSpikeReplacementContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "replacementContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let facts: NetworkSpikeReplacementFacts
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, facts: NetworkSpikeReplacementFacts) {
        self.caseID = caseID; self.method = method; self.facts = facts
    }
}

public struct NetworkSpikeReadinessFailureContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "readinessFailureContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let facts: NetworkSpikeReadinessFailureFacts
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, facts: NetworkSpikeReadinessFailureFacts) {
        self.caseID = caseID; self.method = method; self.facts = facts
    }
}

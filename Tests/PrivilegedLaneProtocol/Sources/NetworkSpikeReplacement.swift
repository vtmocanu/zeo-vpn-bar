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
    /// The start is the child's measured start. Otherwise it is the
    /// scheduler's start, a lower bound: the child began at or after it,
    /// and before the lookup deadline.
    public let startMeasured: Bool
    /// For an unmeasured start only: an observed upper bound on the child's
    /// start, its confirmed stop or completion. Nil when unknown.
    public let latestStartMicroseconds: Int64?

    public init(startMicroseconds: Int64, endMicroseconds: Int64?, succeeded: Bool, answeredBy: NetworkSpikeDNSServer?, exposed: Bool,
                startMeasured: Bool = true, latestStartMicroseconds: Int64? = nil) {
        self.startMicroseconds = startMicroseconds; self.endMicroseconds = endMicroseconds
        self.succeeded = succeeded; self.answeredBy = answeredBy; self.exposed = exposed; self.startMeasured = startMeasured
        self.latestStartMicroseconds = startMeasured ? nil : latestStartMicroseconds
    }

    // `startMeasured` is written only when false, so measurement 14's maximal
    // facts still fit one worker frame; the encoder always writes a false value.
    private enum CodingKeys: String, CodingKey { case startMicroseconds, endMicroseconds, succeeded, answeredBy, exposed, startMeasured, latestStartMicroseconds }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(startMicroseconds: try c.decode(Int64.self, forKey: .startMicroseconds),
                  endMicroseconds: try c.decodeIfPresent(Int64.self, forKey: .endMicroseconds),
                  succeeded: try c.decode(Bool.self, forKey: .succeeded),
                  answeredBy: try c.decodeIfPresent(NetworkSpikeDNSServer.self, forKey: .answeredBy),
                  exposed: try c.decode(Bool.self, forKey: .exposed),
                  startMeasured: try c.decodeIfPresent(Bool.self, forKey: .startMeasured) ?? true,
                  latestStartMicroseconds: try c.decodeIfPresent(Int64.self, forKey: .latestStartMicroseconds))
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(startMicroseconds, forKey: .startMicroseconds)
        try c.encodeIfPresent(endMicroseconds, forKey: .endMicroseconds)
        try c.encode(succeeded, forKey: .succeeded)
        try c.encodeIfPresent(answeredBy, forKey: .answeredBy)
        try c.encode(exposed, forKey: .exposed)
        if !startMeasured { try c.encode(false, forKey: .startMeasured) }
        try c.encodeIfPresent(latestStartMicroseconds, forKey: .latestStartMicroseconds)
    }

    /// A well-formed interval: nonnegative start, and an end not before it.
    public var wellFormed: Bool {
        startMicroseconds >= 0 && (endMicroseconds.map { $0 >= startMicroseconds } ?? true)
            && (latestStartMicroseconds.map { $0 >= startMicroseconds } ?? true)
    }

    /// The answering server, only for a completed, successful lookup with a
    /// receipt; a lookup that reached its deadline is never answered.
    public var answer: NetworkSpikeDNSServer? {
        guard wellFormed, startMeasured, endMicroseconds != nil, succeeded else { return nil }
        return answeredBy
    }

    /// The answering server of a successful lookup with a receipt whose start
    /// was not measured but is bounded by its observed completion.
    public var boundedAnswer: NetworkSpikeDNSServer? {
        guard wellFormed, !startMeasured, latestStartMicroseconds != nil, succeeded else { return nil }
        return answeredBy
    }

    /// The start certainly lies in (`lower`, `upper`]: a measured start, or an
    /// unmeasured one whose whole bounded range does.
    public func started(after lower: Int64, through upper: Int64) -> Bool {
        guard startMicroseconds > lower else { return false }
        if startMeasured { return startMicroseconds <= upper }
        return latestStartMicroseconds.map { $0 <= upper } ?? false
    }
}

/// A held bracket probe for one mutation: the lookup child's own start and
/// completion, and the fixture's receipt of its question, on the same
/// monotonic clock. The fixture holds its reply until the mutation returned.
public struct NetworkSpikeReplacementHeldBracket: Codable, Equatable, Sendable {
    public let childStartMicroseconds: Int64
    public let receiptMicroseconds: Int64
    public let childEndMicroseconds: Int64
    public init(childStartMicroseconds: Int64, receiptMicroseconds: Int64, childEndMicroseconds: Int64) {
        self.childStartMicroseconds = childStartMicroseconds; self.receiptMicroseconds = receiptMicroseconds
        self.childEndMicroseconds = childEndMicroseconds
    }
}

/// One store mutation: when the call began and when it returned.
public struct NetworkSpikeReplacementMutation: Codable, Equatable, Sendable {
    public let beganMicroseconds: Int64
    public let returnedMicroseconds: Int64
    public init(beganMicroseconds: Int64, returnedMicroseconds: Int64) {
        self.beganMicroseconds = beganMicroseconds; self.returnedMicroseconds = returnedMicroseconds
    }

    /// Covered when a held probe satisfies child start <= receipt < began <=
    /// returned < child completion, and a receipt-backed probe started after
    /// the mutation returned.
    public func bracketed(by held: NetworkSpikeReplacementHeldBracket?, probes: [NetworkSpikeReplacementProbe]) -> Bool {
        guard let held, held.childStartMicroseconds <= held.receiptMicroseconds, held.receiptMicroseconds < beganMicroseconds,
              beganMicroseconds <= returnedMicroseconds, returnedMicroseconds < held.childEndMicroseconds else { return false }
        return probes.contains { $0.startMicroseconds >= returnedMicroseconds && $0.answer != nil }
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
    public let addBHeld: NetworkSpikeReplacementHeldBracket?
    /// Both resolvers were rendered during the overlap.
    public let bothRendered: Bool
    public let removeA: NetworkSpikeReplacementMutation?
    public let removeAHeld: NetworkSpikeReplacementHeldBracket?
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
                addBHeld: NetworkSpikeReplacementHeldBracket? = nil, bothRendered: Bool, removeA: NetworkSpikeReplacementMutation?,
                removeAHeld: NetworkSpikeReplacementHeldBracket? = nil, aAbsentVerifiedMicroseconds: Int64?,
                guardsAndKeysIntact: Bool, otherExposure: Bool, cleanupClean: Bool, probes: [NetworkSpikeReplacementProbe]) {
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.aReady = aReady; self.bPathReady = bPathReady
        self.addB = addB; self.addBHeld = addBHeld; self.bothRendered = bothRendered; self.removeA = removeA; self.removeAHeld = removeAHeld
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
    /// Fresh probes after the readiness failure; at least `minimumFreshProbes`.
    public let probes: [NetworkSpikeReplacementProbe]
    public static let minimumFreshProbes = 3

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
              // The measurement gate (after the first run): A is removed once B is rendered and its
              // tunnel path verified; B's system-resolver service is required after A's absence.
              facts.bothRendered, addB.bracketed(by: facts.addBHeld, probes: facts.probes),
              removeA.bracketed(by: facts.removeAHeld, probes: facts.probes),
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
              facts.aAndGuardsIntact, facts.cleanupClean, facts.probes.count >= NetworkSpikeReadinessFailureFacts.minimumFreshProbes,
              facts.probes.allSatisfy({ $0.answer == .first })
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
    /// `required` names exactly the pairs the case installs: both for
    /// measurement 14, the first server's alone for measurement 15.
    public static func evaluate(_ pairs: [Pair],
                                required: Set<NetworkSpikeGuardPrefix> = [.firstServerPair, .secondServerPair]) -> Failure? {
        guard pairs.count == required.count, Set(pairs.map(\.prefix)) == required else { return .evidenceUnavailable }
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
    /// `held`: a bracket probe whose reply is queued until `release`.
    public enum Kind: String, Codable, Equatable, Sendable { case probe, readiness, held }

    public struct Receipt: Codable, Equatable, Sendable {
        public let nonce: NetworkSpikeNonce
        public let server: NetworkSpikeDNSServer
        public let kind: Kind
        /// The responder's clock when the question arrived.
        public let atMicroseconds: Int64
    }

    /// Measurement 14's armed bound, the default.
    public static let maximumArmed = 64
    /// This responder's armed bound: the default, or measurement 15's larger one.
    public let armedLimit: Int
    public static let maximumReceipts = 512
    public private(set) var armed: [(NetworkSpikeNonce, Kind)] = []
    public private(set) var receipts: [Receipt] = []
    public private(set) var unarmed: UInt32 = 0
    /// Held nonces' first queued replies and receipt times; duplicates while
    /// held are suppressed. A hold ends by `release` or after `holdLimit`.
    private var held: [String: (reply: Data, at: Int64)] = [:]
    private var released: Set<String> = []
    public static let holdLimit: Int64 = 4_000_000
    /// Nonces whose hold reached `holdLimit` before release: never a bracket.
    public private(set) var expiredHolds: Set<String> = []
    /// Set when a bound was reached; the case is then invalid.
    public private(set) var overflowed = false

    /// `armedLimit` is clamped to 1...`NetworkSpikeMarkerLimits.armed`.
    public init(armedLimit: Int = maximumArmed) {
        self.armedLimit = max(1, min(armedLimit, NetworkSpikeMarkerLimits.armed))
    }

    public mutating func arm(_ nonce: NetworkSpikeNonce, kind: Kind) {
        guard !armed.contains(where: { $0.0 == nonce }) else { return }
        guard armed.count < armedLimit else { overflowed = true; return }
        armed.append((nonce, kind))
    }

    /// The reply to write, if any. A fixture-targeted question for an armed
    /// nonce is answered positively by the server it was sent to.
    public mutating func respond(_ packet: Data, at now: Int64 = 0) -> Data? {
        // IPv4 only, before the shared parser (which also accepts IPv6 fixture packets).
        let prefix = Array(packet.prefix(24))
        guard prefix.count == 24, prefix.prefix(4).elementsEqual([0, 0, 0, 2]) else { return nil }
        for (nonce, kind) in armed {
            for server in [NetworkSpikeDNSServer.first, .second] {
                let fixture = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: server, mode: .positive)
                let observation = fixture.observe(packet)
                guard observation.targetsFixture, case .udpQuery(_, let reply?) = observation.result else { continue }
                if receipts.count < Self.maximumReceipts { receipts.append(.init(nonce: nonce, server: server, kind: kind, atMicroseconds: now)) }
                else { overflowed = true }
                if kind == .held && !released.contains(nonce.label) {
                    if held[nonce.label] == nil { held[nonce.label] = (reply, now) }
                    return nil
                }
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

    /// The queued reply for a held nonce, once; later questions for it are
    /// answered normally. `onTime` uses the same cutoff as `expireHolds`: a
    /// release at or past the limit still ends the hold and returns the reply,
    /// but is recorded as an expired hold and can never qualify.
    public mutating func release(_ nonce: NetworkSpikeNonce, at now: Int64) -> (reply: Data?, onTime: Bool) {
        released.insert(nonce.label)
        guard let entry = held.removeValue(forKey: nonce.label) else { return (nil, false) }
        let onTime = now - entry.at < Self.holdLimit
        if !onTime { expiredHolds.insert(nonce.label) }
        return (entry.reply, onTime)
    }

    /// Ends every hold that reached `holdLimit`, independently of any
    /// mutation; returns their replies to write. A later `release` finds none.
    public mutating func expireHolds(now: Int64) -> [Data] {
        let due = held.filter { now - $0.value.at >= Self.holdLimit }
        for label in due.keys { held.removeValue(forKey: label); released.insert(label); expiredHolds.insert(label) }
        return due.keys.sorted().compactMap { due[$0]?.reply }
    }

    /// The first receipt time for `nonce`, if any.
    public func firstReceipt(for nonce: NetworkSpikeNonce) -> Int64? {
        receipts.first { $0.nonce == nonce }?.atMicroseconds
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
        /// The caller confirmed this lookup's child stopped (completed or expired).
        public var reaped = false
        /// A slot reserved for a child outside the cadence (a held bracket probe):
        /// it holds capacity but is not a cadence probe.
        public var reserved = false
        public var outstanding: Bool { endMicroseconds == nil && !expired }
        /// Holds one of the live slots until its child is confirmed stopped.
        public var live: Bool { !reaped }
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
            return
        }
        slots[position].endMicroseconds = now
        slots[position].succeeded = succeeded
    }

    /// The caller confirmed the child stopped; only then is its slot free.
    /// An outstanding lookup is never reaped.
    public mutating func reaped(_ index: Int) {
        guard let position = slots.firstIndex(where: { $0.index == index }), !slots[position].outstanding else { return }
        slots[position].reaped = true
    }

    /// Reserves capacity for a child outside the cadence; nil when no slot
    /// is free, or when stopped or exhausted. The caller reports its end with
    /// `completed` and frees it with `reaped` once the child is stopped.
    public mutating func reserve(now: Int64) -> Int? {
        guard !stopped, !exhausted, let index = start(now: now, keepCadence: true) else { return nil }
        slots[slots.count - 1].reserved = true
        return index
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
        if let open = slots.first(where: { !$0.reserved && $0.outstanding && $0.startMicroseconds <= now && now - $0.startMicroseconds < deadline }) {
            return (open.index, false)
        }
        guard let started = start(now: now) else { return nil }
        return (started, true)
    }

    /// After a mutation returned: the next start is due immediately.
    public mutating func mutationReturned() { immediate = true }

    public mutating func stop() { stopped = true }

    private mutating func start(now: Int64, keepCadence: Bool = false) -> Int? {
        guard live < maximumOutstanding else { return nil }
        guard slots.count < maximumProbes else { exhausted = true; return nil }
        let index = slots.count
        slots.append(.init(index: index, startMicroseconds: now))
        if !keepCadence { nextStart = now + cadence; immediate = false }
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

extension NetworkSpikeReplacementPreflight {
    /// Neighbour evidence from read-only text: `netstat -rn -f inet` rows, the
    /// `scutil --dns` dump and the host's interface addresses. Host rows are
    /// rows whose destination is exactly the neighbour (`a.b.c.d` with the H
    /// flag, or `a.b.c.d/32`); configured means the neighbour is a nameserver,
    /// a gateway in any row, or an interface address. Host rows are nil when
    /// the routing table has no recognisable header; configured is nil when
    /// the routing table, the resolver dump (no `DNS configuration` header) or
    /// the interface addresses (nil: unreadable) are unavailable, unless the
    /// readable evidence already shows the neighbour in use.
    public static func neighbourEvidence(netstat: String, dns: String, addresses: [String]?, neighbour: String)
        -> (hostRows: Int?, configured: Bool?) {
        let lines = netstat.split(separator: "\n").map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init) }
        guard let header = lines.firstIndex(where: { $0.first == "Destination" && $0.dropFirst().first == "Gateway" }) else {
            return (nil, nil)
        }
        var hosts = 0
        var gateway = false
        for row in lines[(header + 1)...] where row.count >= 3 {
            let destination = row[0], flags = row[2]
            if destination == neighbour + "/32" || (destination == neighbour && flags.contains("H")) { hosts += 1 }
            if row[1] == neighbour { gateway = true }
        }
        let dnsReadable = dns.split(separator: "\n").contains { $0.trimmingCharacters(in: .whitespaces) == "DNS configuration" }
        let nameserver = dns.split(separator: "\n").contains { line in
            let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            return parts.count == 2 && parts[0].hasPrefix("nameserver[") && parts[1] == neighbour
        }
        let address = addresses?.contains(neighbour) ?? false
        if gateway || nameserver || address { return (hosts, true) }
        return (hosts, dnsReadable && addresses != nil ? false : nil)
    }
}

extension NetworkSpikeReplacementFacts {
    /// The facts with cleanup verified by the supervisor as well.
    public func withCleanup(_ verified: Bool) -> Self {
        .init(captureValid: captureValid, controlsValid: controlsValid, aReady: aReady, bPathReady: bPathReady, addB: addB,
              addBHeld: addBHeld, bothRendered: bothRendered, removeA: removeA, removeAHeld: removeAHeld,
              aAbsentVerifiedMicroseconds: aAbsentVerifiedMicroseconds,
              guardsAndKeysIntact: guardsAndKeysIntact, otherExposure: otherExposure, cleanupClean: cleanupClean && verified,
              probes: probes)
    }
}

extension NetworkSpikeReadinessFailureFacts {
    public func withCleanup(_ verified: Bool) -> Self {
        .init(captureValid: captureValid, controlsValid: controlsValid, withdrawalVerified: withdrawalVerified,
              readinessFailed: readinessFailed, bNeverAdded: bNeverAdded, aAndGuardsIntact: aAndGuardsIntact,
              cleanupClean: cleanupClean && verified, otherExposure: otherExposure, probes: probes)
    }
}

/// Measurement 14 diagnostics (descriptive, never graded): per lookup, its
/// kind and bounded ordinal, raw outcome, first receipt time per fixture
/// server, and its matched physical questions. Raw nonces and endpoints stay
/// in memory. Times are microseconds from the case origin.
public struct NetworkSpikeReplacementDiagnostic: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Equatable, Sendable { case probe, held, readiness, unmatchedControl, unpublishedControl }
    public struct Exposure: Codable, Equatable, Sendable {
        public let udpFixture: UInt32
        public let udpOther: UInt32
        public let tcpFixture: UInt32
        public let tcpOther: UInt32
        /// The first matched UDP packet's capture time (wall clock mapped to the
        /// case origin), nil when no UDP question matched.
        public let firstUDPMicroseconds: Int64?
        /// TCP questions are counted but carry no time: their phase is unavailable.
        public let tcpPhaseUnavailable: Bool
        public init(udpFixture: UInt32, udpOther: UInt32, tcpFixture: UInt32, tcpOther: UInt32, firstUDPMicroseconds: Int64?) {
            self.udpFixture = udpFixture; self.udpOther = udpOther; self.tcpFixture = tcpFixture; self.tcpOther = tcpOther
            self.firstUDPMicroseconds = firstUDPMicroseconds; tcpPhaseUnavailable = tcpFixture > 0 || tcpOther > 0
        }
    }
    public let kind: Kind
    public let ordinal: Int
    public let outcome: NetworkSpikeLookupOutcome?
    public let firstReceiptAtFirst: Int64?
    public let firstReceiptAtSecond: Int64?
    public let exposure: Exposure?
    public init(kind: Kind, ordinal: Int, outcome: NetworkSpikeLookupOutcome?, firstReceiptAtFirst: Int64?, firstReceiptAtSecond: Int64?,
                exposure: Exposure?) {
        self.kind = kind; self.ordinal = ordinal; self.outcome = outcome
        self.firstReceiptAtFirst = firstReceiptAtFirst; self.firstReceiptAtSecond = firstReceiptAtSecond; self.exposure = exposure
    }
}

/// The capture's aggregate counters, as a cross-check of the per-lookup rows.
public struct NetworkSpikeReplacementAggregate: Codable, Equatable, Sendable {
    public let matchedUDP: UInt32, elsewhereUDP: UInt32, controlUDP: UInt32, unpublishedControlUDP: UInt32
    public let matchedTCP: UInt32, elsewhereTCP: UInt32, controlTCP: UInt32, unattributedTCPFlows: UInt32
    public let physicalTCPSYNs: UInt32, droppedPackets: UInt32, uninspectablePackets: UInt32
    public init(matchedUDP: UInt32, elsewhereUDP: UInt32, controlUDP: UInt32, unpublishedControlUDP: UInt32, matchedTCP: UInt32,
                elsewhereTCP: UInt32, controlTCP: UInt32, unattributedTCPFlows: UInt32, physicalTCPSYNs: UInt32, droppedPackets: UInt32,
                uninspectablePackets: UInt32) {
        self.matchedUDP = matchedUDP; self.elsewhereUDP = elsewhereUDP; self.controlUDP = controlUDP
        self.unpublishedControlUDP = unpublishedControlUDP; self.matchedTCP = matchedTCP; self.elsewhereTCP = elsewhereTCP
        self.controlTCP = controlTCP; self.unattributedTCPFlows = unattributedTCPFlows; self.physicalTCPSYNs = physicalTCPSYNs
        self.droppedPackets = droppedPackets; self.uninspectablePackets = uninspectablePackets
    }
}

/// Phase boundaries on the case clock (microseconds from the origin), for
/// placing an exposure; nil when that step did not happen.
public struct NetworkSpikeReplacementTimeline: Codable, Equatable, Sendable {
    public var controlsEnded: Int64?
    public var aPublished: Int64?
    /// Readiness variant: the new server's /32 withdrawal returned.
    public var bWithdrawn: Int64?
    public var readinessEnded: Int64?
    public var addBBegan: Int64?, addBReturned: Int64?
    public var removeABegan: Int64?, removeAReturned: Int64?
    public var aAbsentVerified: Int64?
    public var drainEnded: Int64?
    public var keyCleanupBegan: Int64?, keyCleanupEnded: Int64?
    public init() {}
}

/// Chunk 0's header: the phase timeline, the aggregate counters (nil when the
/// capture could not be sealed: unavailable, never zero) and whether the
/// per-lookup rows are complete (false when sealing failed: partial).
public struct NetworkSpikeReplacementDiagnosticsHeader: Codable, Equatable, Sendable {
    public let timeline: NetworkSpikeReplacementTimeline
    public let aggregate: NetworkSpikeReplacementAggregate?
    public let observationsComplete: Bool
    public init(timeline: NetworkSpikeReplacementTimeline, aggregate: NetworkSpikeReplacementAggregate?, observationsComplete: Bool) {
        self.timeline = timeline; self.aggregate = aggregate; self.observationsComplete = observationsComplete && aggregate != nil
    }
}

/// One frame-sized chunk of diagnostics; the header rides on chunk 0.
public struct NetworkSpikeReplacementDiagnostics: Codable, Equatable, Sendable {
    public static let maximumEntries = 16
    public let chunk: Int
    public let chunks: Int
    public let entries: [NetworkSpikeReplacementDiagnostic]
    public let header: NetworkSpikeReplacementDiagnosticsHeader?
    public init(chunk: Int, chunks: Int, entries: [NetworkSpikeReplacementDiagnostic], header: NetworkSpikeReplacementDiagnosticsHeader?) throws {
        guard chunks >= 1, (0..<chunks).contains(chunk), entries.count <= Self.maximumEntries, (header != nil) == (chunk == 0) else {
            throw NetworkSpikeValidationError.count
        }
        self.chunk = chunk; self.chunks = chunks; self.entries = entries; self.header = header
    }

    /// Splits rows into frame-sized chunks, the header on the first.
    public static func chunked(_ rows: [NetworkSpikeReplacementDiagnostic], header: NetworkSpikeReplacementDiagnosticsHeader) throws -> [Self] {
        let groups = stride(from: 0, to: max(rows.count, 1), by: maximumEntries).map { Array(rows[$0..<min($0 + maximumEntries, rows.count)]) }
        return try groups.enumerated().map { index, entries in
            try .init(chunk: index, chunks: groups.count, entries: entries, header: index == 0 ? header : nil)
        }
    }
}

public struct NetworkSpikeReplacementDiagnosticsRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "replacementDiagnostics"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let diagnostics: NetworkSpikeReplacementDiagnostics
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, diagnostics: NetworkSpikeReplacementDiagnostics) {
        self.caseID = caseID; self.method = method; self.diagnostics = diagnostics
    }
}

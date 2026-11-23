import Foundation

/// What the client did with a held flow after the hold fired, observed by
/// the engine that holds it. Descriptive only: every class is an observation
/// of segments or engine events, never a claim about why the client sent
/// them or whether its socket closed.
///
/// The observation is bound to the trigger's identity: this engine, the
/// hold's generation, the client tuple and its initial sequence number. A
/// segment counts for the held flow only when that identity is unambiguous.
/// Offsets are engine milliseconds from the hold event; they are not aligned
/// with any other clock.
///
/// Collection ends, and the observation is frozen as it stands, either at the
/// window boundary (`completeObservation`, before the client is stopped) or
/// early, at the first context change: a new query, a new arm, or a release.
/// One engine yields at most one observation.
public struct NetworkSpikeHeldFlowObservation: Equatable, Sendable {
    /// One observed class: how often, and when first, after the hold.
    public struct Seen: Equatable, Sendable {
        public internal(set) var count: UInt32 = 0
        public internal(set) var firstOffsetMilliseconds: UInt64?
        public init() {}
        public init(count: UInt32, firstOffsetMilliseconds: UInt64?) {
            self.count = count; self.firstOffsetMilliseconds = firstOffsetMilliseconds
        }

        /// At the count bound: later observations may have been lost.
        public var saturated: Bool { count >= NetworkSpikeCaptureCounts.maximumCount }

        mutating func note(_ offset: UInt64) {
            count = min(count &+ 1, NetworkSpikeCaptureCounts.maximumCount)
            if firstOffsetMilliseconds == nil { firstOffsetMilliseconds = offset }
        }
    }

    /// Other SYN epochs tracked after the hold; beyond this the observation
    /// is invalid.
    public static let epochLimit = 32

    public let hold: NetworkSpikeTCPHold
    public let generation: UInt64
    /// Held-flow data whose overlap with the held frame matches it byte for byte.
    public internal(set) var checkpointRetransmit = Seen()
    /// Held-flow data that does not overlap the held frame.
    public internal(set) var otherHeldData = Seen()
    /// Held-flow data whose overlap with the held frame differs from it.
    public internal(set) var conflictingRetransmit = Seen()
    /// A SYN of the held epoch (same tuple and initial sequence) again.
    public internal(set) var synRetransmit = Seen()
    /// A FIN on the held flow. The held branch withholds its processing, so
    /// this is not a completed close.
    public internal(set) var finObserved = Seen()
    /// Any RST on the held flow, whatever its sequence number.
    public internal(set) var rstObserved = Seen()
    /// A RST on the held flow that the engine accepted.
    public internal(set) var resetAccepted = Seen()
    /// The engine expired the held connection.
    public internal(set) var fixtureExpiry = Seen()
    /// The engine gave up retransmitting on the held connection.
    public internal(set) var fixtureRetransmitExhausted = Seen()
    /// Distinct other SYN epochs (full tuple and initial sequence) from the
    /// client to this server after the hold.
    public internal(set) var otherSYNEpochs = Seen()
    /// Other SYN epochs that later carried a question for the current nonce.
    public internal(set) var attributedEpochs = Seen()
    /// Nonce questions over UDP through the tunnel after the hold, reported by
    /// the owning service. The initial truncated exchange precedes the hold.
    public internal(set) var postHoldNonceUDP = Seen()
    /// More than `epochLimit` other epochs: their accounting is incomplete.
    public internal(set) var limitExceeded = false
    /// Why collection ended: at the window boundary, or early through a
    /// lifecycle change. Only a boundary ending covers the whole window.
    public enum Ending: String, Codable, Equatable, Sendable { case windowBoundary, lifecycle }
    public internal(set) var ending: Ending?
    public var frozen: Bool { ending != nil }

    var classes: [Seen] {
        [checkpointRetransmit, otherHeldData, conflictingRetransmit, synRetransmit, finObserved, rstObserved,
         resetAccepted, fixtureExpiry, fixtureRetransmitExhausted, otherSYNEpochs, attributedEpochs, postHoldNonceUDP]
    }

    /// Usable as evidence: complete, unambiguous, unsaturated and without
    /// conflicting bytes.
    public var valid: Bool {
        !limitExceeded && conflictingRetransmit.count == 0 && !classes.contains(where: \.saturated)
    }

    // Identity and state, in memory only; never part of a record.
    /// The trigger that started it: engine, tuple, ISN, generation, hold, checkpoint.
    let anchor: NetworkSpikeTCPAnchor
    let tuple: NetworkSpikeTunnelTCP.Tuple
    let isn: UInt32
    let frame: NetworkSpikeTCPFrameCheckpoint?
    /// The held connection's ordinal (question hold only).
    let ordinal: UInt32?
    let heldAt: UInt64
    var otherEpochs: Set<NetworkSpikeTunnelTCP.Epoch> = []
    var attributed: Set<NetworkSpikeTunnelTCP.Epoch> = []

    init(anchor: NetworkSpikeTCPAnchor, ordinal: UInt32?, at now: UInt64) {
        self.anchor = anchor; hold = anchor.hold; generation = anchor.generation
        tuple = .init(address: anchor.client, port: anchor.clientPort)
        isn = anchor.clientISN; frame = anchor.frame; self.ordinal = ordinal; heldAt = now
    }

    /// Whether this observation was started by exactly this trigger.
    public func belongs(to trigger: NetworkSpikeTCPAnchor) -> Bool { anchor == trigger }

    func offset(_ now: UInt64) -> UInt64 { now >= heldAt ? now - heldAt : 0 }

    /// Classifies one raw segment, before any trimming or state handling.
    /// `liveISN` is the initial sequence of the engine's current connection
    /// for this tuple, if any: held-flow data and flags count only while that
    /// connection is the held epoch.
    mutating func observe(_ s: NetworkSpikeTunnelTCP.Segment, liveISN: UInt32?, now: UInt64) {
        // Only the held client's segments are evidence about it.
        guard !frozen, s.tuple.address == tuple.address else { return }
        let at = offset(now)
        let syn = s.flags & NetworkSpikeTunnelTCP.Flag.syn != 0
        let plainSYN = syn && s.flags & NetworkSpikeTunnelTCP.Flag.ack == 0
        if plainSYN {
            let epoch = NetworkSpikeTunnelTCP.Epoch(tuple: s.tuple, isn: s.seq)
            if s.tuple == tuple, s.seq == isn {
                synRetransmit.note(at)
            } else if !otherEpochs.contains(epoch) {
                guard otherEpochs.count < Self.epochLimit else { limitExceeded = true; return }
                otherEpochs.insert(epoch)
                otherSYNEpochs.note(at)
            }
            return
        }
        // Held-flow data and flags exist only for a held question's live connection.
        guard hold == .completeQuestion, s.tuple == tuple, liveISN == isn, !syn else { return }
        if s.flags & NetworkSpikeTunnelTCP.Flag.rst != 0 { rstObserved.note(at); return }
        if s.flags & NetworkSpikeTunnelTCP.Flag.fin != 0 { finObserved.note(at) }
        guard !s.payload.isEmpty, let frame else { return }
        switch Self.overlap(seq: s.seq, payload: s.payload, frame: frame) {
        case .none: otherHeldData.note(at)
        case .matching: checkpointRetransmit.note(at)
        case .conflicting: conflictingRetransmit.note(at)
        }
    }

    /// A question for the current nonce on connection `epoch`.
    mutating func question(on epoch: NetworkSpikeTunnelTCP.Epoch, now: UInt64) {
        guard !frozen, otherEpochs.contains(epoch), !attributed.contains(epoch) else { return }
        attributed.insert(epoch)
        attributedEpochs.note(offset(now))
    }

    enum Overlap: Equatable { case none, matching, conflicting }

    /// Compares the bytes a segment shares with the held frame, in sequence
    /// space modulo 2^32. Bytes outside the frame are not evidence either way.
    static func overlap(seq: UInt32, payload: [UInt8], frame: NetworkSpikeTCPFrameCheckpoint) -> Overlap {
        // Position of the payload's first byte relative to the frame's first byte.
        let d = Int64(Int32(bitPattern: seq &- frame.start))
        let lower = max(d, 0), upper = min(d + Int64(payload.count), Int64(frame.bytes.count))
        guard lower < upper else { return .none }
        for i in lower..<upper where frame.bytes[Int(i)] != payload[Int(i - d)] { return .conflicting }
        return .matching
    }
}

extension NetworkSpikeHeldFlowObservation.Seen: Codable {
    private enum CodingKeys: String, CodingKey { case count, firstOffsetMilliseconds }
    /// Strict: within the record count bound, and a first offset exactly when counted.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let count = try c.decode(UInt32.self, forKey: .count)
        let first = try c.decodeIfPresent(UInt64.self, forKey: .firstOffsetMilliseconds)
        guard count <= NetworkSpikeCaptureCounts.maximumCount, (count == 0) == (first == nil),
              first.map({ $0 <= 600_000 }) ?? true else { throw NetworkSpikeValidationError.count }
        self.init(count: count, firstOffsetMilliseconds: first)
    }
}

/// The record form of a held-flow observation: counts, states and engine
/// millisecond offsets from the hold only. No address, port or sequence.
public struct NetworkSpikeHeldFlowSummary: Codable, Equatable, Sendable {
    public let hold: NetworkSpikeTCPHold
    public let ending: NetworkSpikeHeldFlowObservation.Ending?
    public let valid: Bool
    public let limitExceeded: Bool
    public let checkpointRetransmit, otherHeldData, conflictingRetransmit, synRetransmit: NetworkSpikeHeldFlowObservation.Seen
    public let finObserved, rstObserved, resetAccepted, fixtureExpiry, fixtureRetransmitExhausted: NetworkSpikeHeldFlowObservation.Seen
    public let otherSYNEpochs, attributedEpochs, postHoldNonceUDP: NetworkSpikeHeldFlowObservation.Seen

    public init(_ o: NetworkSpikeHeldFlowObservation) {
        hold = o.hold
        ending = o.ending
        valid = o.valid; limitExceeded = o.limitExceeded
        checkpointRetransmit = o.checkpointRetransmit; otherHeldData = o.otherHeldData
        conflictingRetransmit = o.conflictingRetransmit; synRetransmit = o.synRetransmit
        finObserved = o.finObserved; rstObserved = o.rstObserved; resetAccepted = o.resetAccepted
        fixtureExpiry = o.fixtureExpiry; fixtureRetransmitExhausted = o.fixtureRetransmitExhausted
        otherSYNEpochs = o.otherSYNEpochs; attributedEpochs = o.attributedEpochs; postHoldNonceUDP = o.postHoldNonceUDP
    }
}

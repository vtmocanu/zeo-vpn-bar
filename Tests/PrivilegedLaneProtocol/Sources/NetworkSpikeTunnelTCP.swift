import Foundation

/// Bounds for one fixture TCP engine. Every table, buffer, timer and message
/// count is finite so a misbehaving client cannot make the engine grow.
public struct NetworkSpikeTCPLimits: Equatable, Sendable {
    public var connections = 8
    /// Bytes buffered per connection before framing; also the advertised window.
    public var receiveWindow = 1_024
    public var messagesPerConnection = 8
    /// Response bytes (framing included) one connection may queue in total.
    public var transmitBytesPerConnection = 8 * (2 + NetworkSpikeDNS.maximumBytes)
    public var retransmissionMilliseconds: UInt64 = 1_000
    public var retransmissionAttempts = 4
    public var handshakeLifetimeMilliseconds: UInt64 = 10_000
    public var idleLifetimeMilliseconds: UInt64 = 30_000
    public init() {}
}

/// A one-shot hold the worker arms before a fault. A held SYN or question
/// segment is never answered or acknowledged; its retransmissions are counted.
public enum NetworkSpikeTCPHold: String, Codable, Equatable, Sendable {
    /// The first new connection's SYN gets no SYN-ACK.
    case firstSYN
    /// The segment that completes the first nonce-bearing DNS frame is
    /// withheld unacknowledged. Earlier partial segments stay acknowledged.
    case completeQuestion
}

/// The held frame as the tunnel saw it. Reference bytes only: they can name
/// the flow and check consistency, never stand in for physically observed bytes.
public struct NetworkSpikeTCPFrameCheckpoint: Equatable, Sendable {
    /// Sequence number of the frame's first length octet.
    public let start: UInt32
    /// The two-octet length followed by the message.
    public let bytes: [UInt8]
}

/// Provenance of a held flow, in memory only. It identifies the flow for the
/// physical capture and is never part of a record.
public struct NetworkSpikeTCPAnchor: Equatable, Sendable {
    public let client: [UInt8]
    public let clientPort: UInt16
    public let server: [UInt8]
    public let serverPort: UInt16
    /// The client's initial sequence number: the connection epoch.
    public let clientISN: UInt32
    /// The engine's tag; a new tunnel has a new engine.
    public let engine: UInt64
    public let generation: UInt64
    public let hold: NetworkSpikeTCPHold
    /// Present for a held question, absent for a held SYN.
    public let frame: NetworkSpikeTCPFrameCheckpoint?
}

/// Engine events. Connections are identified by an opaque ordinal, never by
/// the client address or port.
public enum NetworkSpikeTCPEvent: Equatable, Sendable {
    case established(UInt32)
    case question(UInt32, queryType: UInt16)
    case responseQueued(UInt32)
    case responseAcknowledged(UInt32)
    case closed(UInt32)
    case reset(UInt32)
    case expired(UInt32)
    case heldSYN
    case heldQuestion(UInt32)
}

/// Bounded counters. The quality group lists conditions that can affect a
/// lookup without proving anything about it; any of them invalidates a case.
public struct NetworkSpikeTCPCounts: Equatable, Sendable {
    public init() {}
    public internal(set) var syns: UInt32 = 0
    public internal(set) var synRetransmits: UInt32 = 0
    public internal(set) var handshakes: UInt32 = 0
    /// Complete strict nonce questions received (transport duplicates excluded).
    public internal(set) var questions: UInt32 = 0
    public internal(set) var responsesQueued: UInt32 = 0
    public internal(set) var responsesAcknowledged: UInt32 = 0
    public internal(set) var transportDuplicates: UInt32 = 0
    public internal(set) var outOfOrder: UInt32 = 0
    public internal(set) var retransmissions: UInt32 = 0
    public internal(set) var challengeACKs: UInt32 = 0
    public internal(set) var unknownSegments: UInt32 = 0
    public internal(set) var resetsSent: UInt32 = 0
    public internal(set) var resetsReceived: UInt32 = 0
    public internal(set) var closed: UInt32 = 0
    public internal(set) var expired: UInt32 = 0
    /// Descriptive: a fault can leave the client unable to acknowledge.
    public internal(set) var retransmitExhausted: UInt32 = 0
    public internal(set) var unrelatedQuestions: UInt32 = 0
    public internal(set) var serviceDiscovery: UInt32 = 0
    public internal(set) var synData: UInt32 = 0
    public internal(set) var heldSYNs: UInt32 = 0
    public internal(set) var heldSYNRetransmits: UInt32 = 0
    public internal(set) var heldQuestions: UInt32 = 0
    public internal(set) var heldRetransmits: UInt32 = 0
    /// SYNs repeating a known earlier epoch (tuple and ISN): an epoch this
    /// engine opened, seen while a hold is armed (processed normally), or a
    /// registered prior anchor (never answered). Neither is ever held. A
    /// first-schema record reads as zero: its producer had no such bypass, so
    /// the zero says nothing about stale packets in that run.
    public internal(set) var staleSYNs: UInt32 = 0
    // Quality failures.
    public internal(set) var malformed: UInt32 = 0
    public internal(set) var unsupported: UInt32 = 0
    public internal(set) var fragments: UInt32 = 0
    public internal(set) var rejectedQuestions: UInt32 = 0
    public internal(set) var malformedFrames: UInt32 = 0
    public internal(set) var tableOverflow: UInt32 = 0
    public internal(set) var messageLimit: UInt32 = 0
    public internal(set) var transmitLimit: UInt32 = 0
    public internal(set) var dataAfterFIN: UInt32 = 0
    /// Epoch history was exhausted (recent or held epochs at their bound),
    /// so a first SYN can no longer be shown fresh: no SYN hold triggers
    /// afterwards. A first-schema record reads as zero for the same reason
    /// as `staleSYNs`.
    public internal(set) var epochHistoryLimit: UInt32 = 0

    public var qualityFailures: UInt32 {
        [malformed, unsupported, fragments, rejectedQuestions, malformedFrames, tableOverflow, messageLimit,
         transmitLimit, dataAfterFIN, epochHistoryLimit].reduce(0) { min($0 &+ $1, NetworkSpikeCaptureCounts.maximumCount) }
    }
    public var invalidatesCase: Bool { qualityFailures != 0 }

    mutating func bump(_ path: WritableKeyPath<Self, UInt32>) {
        self[keyPath: path] = min(self[keyPath: path] &+ 1, NetworkSpikeCaptureCounts.maximumCount)
    }

    /// Every counter and its record key. Records carry all of them.
    static var fields: [(String, WritableKeyPath<Self, UInt32>)] { [
        ("syns", \.syns), ("synRetransmits", \.synRetransmits), ("handshakes", \.handshakes), ("questions", \.questions),
        ("responsesQueued", \.responsesQueued), ("responsesAcknowledged", \.responsesAcknowledged),
        ("transportDuplicates", \.transportDuplicates), ("outOfOrder", \.outOfOrder), ("retransmissions", \.retransmissions),
        ("challengeACKs", \.challengeACKs), ("unknownSegments", \.unknownSegments), ("resetsSent", \.resetsSent),
        ("resetsReceived", \.resetsReceived), ("closed", \.closed), ("expired", \.expired),
        ("retransmitExhausted", \.retransmitExhausted), ("unrelatedQuestions", \.unrelatedQuestions),
        ("serviceDiscovery", \.serviceDiscovery), ("synData", \.synData), ("heldSYNs", \.heldSYNs),
        ("heldSYNRetransmits", \.heldSYNRetransmits), ("heldQuestions", \.heldQuestions), ("heldRetransmits", \.heldRetransmits),
        ("malformed", \.malformed), ("unsupported", \.unsupported), ("fragments", \.fragments),
        ("rejectedQuestions", \.rejectedQuestions), ("malformedFrames", \.malformedFrames), ("tableOverflow", \.tableOverflow),
        ("messageLimit", \.messageLimit), ("transmitLimit", \.transmitLimit), ("dataAfterFIN", \.dataAfterFIN),
        ("staleSYNs", \.staleSYNs), ("epochHistoryLimit", \.epochHistoryLimit),
    ] }
    /// Keys added after the first recorded schema; a record without all of them reads as zero.
    static let addedKeys: Set<String> = ["staleSYNs", "epochHistoryLimit"]

    /// Whether any counter reached the saturation bound, after which further
    /// events may have been lost.
    public var saturated: Bool { Self.fields.contains { self[keyPath: $0.1] >= NetworkSpikeCaptureCounts.maximumCount } }

    /// A window delta. Refused when either snapshot is saturated: a capped
    /// counter would turn lost events into a fabricated zero.
    public func delta(from before: Self) throws -> Self {
        guard !saturated, !before.saturated else { throw NetworkSpikeValidationError.count }
        var result = Self()
        for (_, path) in Self.fields {
            guard self[keyPath: path] >= before[keyPath: path] else { throw NetworkSpikeValidationError.count }
            result[keyPath: path] = self[keyPath: path] - before[keyPath: path]
        }
        return result
    }

    public func adding(_ other: Self) throws -> Self {
        var result = self
        for (_, path) in Self.fields {
            let sum = UInt64(self[keyPath: path]) + UInt64(other[keyPath: path])
            guard sum <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            result[keyPath: path] = UInt32(sum)
        }
        return result
    }
}

extension NetworkSpikeTCPCounts: Codable {
    /// Strict: exactly the current keys, or exactly the first schema's keys
    /// (the added ones then read as zero), each within the record count bound.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode([String: UInt32].self)
        let current = Set(Self.fields.map(\.0))
        guard Set(raw.keys) == current || Set(raw.keys) == current.subtracting(Self.addedKeys) else {
            throw NetworkSpikeValidationError.count
        }
        self.init()
        for (key, path) in Self.fields {
            guard let value = raw[key] ?? (Self.addedKeys.contains(key) ? 0 : nil),
                  value <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            self[keyPath: path] = value
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(Dictionary(uniqueKeysWithValues: Self.fields.map { ($0.0, self[keyPath: $0.1]) }))
    }
}

/// What one packet or timer tick produced. `packets` are complete utun
/// packets (four-byte family tag plus IPv4) to write, in order.
public struct NetworkSpikeTCPStep: Equatable, Sendable {
    public var packets: [Data] = []
    public var events: [NetworkSpikeTCPEvent] = []
    /// Set by the step that triggered the armed hold.
    public var trigger: NetworkSpikeTCPAnchor?
}

public enum NetworkSpikeTCPError: Error, Equatable { case truncatedAnswer, limits }

/// Pure, bounded DNS-over-TCP responder for one fixture server on port 53,
/// IPv4 only. It completes handshakes, reassembles two-octet-framed DNS
/// messages (RFC 7766), answers nonce questions with the configured mode,
/// keeps connections open for reuse and pipelining, and retransmits its own
/// SYN-ACK, responses and FIN. Time and initial sequence numbers are injected.
///
/// Declared limits: no window scaling, SACK, timestamps or urgent data are
/// negotiated or accepted; out-of-order segments are dropped (the client
/// retransmits) rather than queued; window updates use the latest segment
/// whose ACK is not older than SND.UNA; there is no congestion control.
public struct NetworkSpikeTunnelTCP: Sendable {
    public static let offeredMSS: UInt16 = 1_200
    public static let defaultPeerMSS = 536

    public private(set) var nonce: NetworkSpikeNonce
    public let zone: NetworkSpikeDNSZone
    public let server: NetworkSpikeDNSServer
    public let answerMode: NetworkSpikeDNSMode
    public let limits: NetworkSpikeTCPLimits
    public private(set) var counts = NetworkSpikeTCPCounts()
    public var connectionCount: Int { connections.count }

    /// Identifies this engine in anchors.
    public let tag: UInt64
    private let isnSeed: UInt32
    private var nextOrdinal: UInt32 = 0
    private var connections: [Tuple: Connection] = [:]
    private var hold: (kind: NetworkSpikeTCPHold, generation: UInt64)?
    /// Held SYN epochs, whose retransmissions stay unanswered. Never evicted.
    private var heldEpochs: [Epoch] = []
    /// Epochs this engine has opened, so a late repeat never triggers a hold.
    private var recentEpochs: [Epoch] = []
    /// Epochs of earlier engines' anchors, registered before arming. Their
    /// SYNs are never answered or held.
    private var priorEpochs: Set<Epoch> = []
    /// Set once recent history overflowed: freshness of a SYN is unprovable.
    private var historyExhausted = false
    /// What the client did with the first held flow after its hold fired.
    public private(set) var heldObservation: NetworkSpikeHeldFlowObservation?
    static let recentMemory = 64, heldMemory = 16, priorMemory = 16

    struct Tuple: Hashable, Sendable { let address: [UInt8]; let port: UInt16 }
    struct Epoch: Hashable, Sendable { let tuple: Tuple; let isn: UInt32 }

    struct Connection: Sendable {
        enum State: Sendable { case synReceived, established, closeWait, lastAck }
        let ordinal: UInt32
        var state = State.synReceived
        /// The client's initial sequence number.
        let irs: UInt32
        let iss: UInt32
        var sndUna: UInt32
        var sndNxt: UInt32
        var rcvNxt: UInt32
        var peerMSS: Int
        var peerWindow: Int
        var receive: [UInt8] = []
        /// Response bytes from SND.UNA on: unacknowledged, then unsent.
        var send: [UInt8] = []
        var finQueued = false
        var finSent = false
        var frameEnds: [UInt32] = []
        var messages = 0
        var transmitted = 0
        var timer: UInt64?
        var backoff: UInt64
        var attempts = 0
        var lastActivity: UInt64
        var held = false
    }

    struct Segment {
        let tuple: Tuple
        let seq: UInt32
        let ack: UInt32
        let flags: UInt8
        let window: Int
        let mss: UInt16?
        let payload: [UInt8]
        var length: UInt32 { UInt32(payload.count) + (flags & Flag.syn != 0 ? 1 : 0) + (flags & Flag.fin != 0 ? 1 : 0) }
    }

    enum Flag {
        static let fin: UInt8 = 1, syn: UInt8 = 2, rst: UInt8 = 4, psh: UInt8 = 8, ack: UInt8 = 16, urg: UInt8 = 32
    }

    public init(nonce: NetworkSpikeNonce, zone: NetworkSpikeDNSZone, server: NetworkSpikeDNSServer,
                answerMode: NetworkSpikeDNSMode, isnSeed: UInt32, tag: UInt64 = 0, limits: NetworkSpikeTCPLimits = .init()) throws {
        // A TCP answer is never truncated: truncation is how the UDP fixture
        // sends a client here.
        guard answerMode != .truncated else { throw NetworkSpikeTCPError.truncatedAnswer }
        guard (1...64).contains(limits.connections),
              (2 + NetworkSpikeDNS.maximumBytes...65_535).contains(limits.receiveWindow),
              (1...64).contains(limits.messagesPerConnection),
              (1...(64 * (2 + NetworkSpikeDNS.maximumBytes))).contains(limits.transmitBytesPerConnection),
              (1...60_000).contains(limits.retransmissionMilliseconds), (0...16).contains(limits.retransmissionAttempts),
              (1...600_000).contains(limits.handshakeLifetimeMilliseconds), (1...600_000).contains(limits.idleLifetimeMilliseconds)
        else { throw NetworkSpikeTCPError.limits }
        self.nonce = nonce; self.zone = zone; self.server = server; self.answerMode = answerMode
        self.isnSeed = isnSeed; self.tag = tag; self.limits = limits
    }

    /// Arms a one-shot hold; the trigger anchor carries this generation.
    public mutating func arm(_ hold: NetworkSpikeTCPHold, generation: UInt64) {
        endObservation(.lifecycle)
        self.hold = (hold, generation)
    }
    /// Cancels an armed hold that has not triggered. Held flows stay held.
    public mutating func disarm() { hold = nil }

    /// Registers earlier engines' anchors for this server (full tuple and
    /// ISN), so their delayed SYNs reaching this engine are recognised as
    /// stale rather than fresh. Bounded; refused beyond the bound.
    public mutating func registerPrior(_ anchors: [NetworkSpikeTCPAnchor]) throws {
        var next = priorEpochs
        for a in anchors {
            guard a.server == server.ipv4, a.serverPort == 53, a.client.count == 4 else { throw NetworkSpikeTCPError.limits }
            next.insert(Epoch(tuple: Tuple(address: a.client, port: a.clientPort), isn: a.clientISN))
        }
        guard next.count <= Self.priorMemory else { throw NetworkSpikeTCPError.limits }
        priorEpochs = next
    }

    /// A new lookup nonce. Open connections stay usable for reuse, but only
    /// questions for this nonce are answered from now on; an old nonce's
    /// question is unrelated.
    public mutating func setQuery(_ nonce: NetworkSpikeNonce) {
        endObservation(.lifecycle)
        self.nonce = nonce
    }

    /// Ends every hold: later retransmissions are processed normally.
    public mutating func release() {
        endObservation(.lifecycle)
        hold = nil
        heldEpochs.removeAll()
        for key in connections.keys { connections[key]?.held = false }
    }

    /// Nil when the packet is not TCP for this fixture server, so the caller
    /// can offer it to the UDP fixture. Otherwise the step to apply.
    public mutating func receive(_ packet: Data, now: UInt64) -> NetworkSpikeTCPStep? {
        switch parse(packet) {
        case .notOurs: return nil
        case .quality(let path): counts.bump(path); return NetworkSpikeTCPStep()
        case .segment(let segment): return handle(segment, now: now)
        }
    }

    /// Retransmission and lifetime timers.
    public mutating func tick(now: UInt64) -> NetworkSpikeTCPStep {
        var step = NetworkSpikeTCPStep()
        for tuple in connections.keys.sorted(by: { connections[$0]!.ordinal < connections[$1]!.ordinal }) {
            guard var c = connections[tuple] else { continue }
            let lifetime = c.state == .synReceived ? limits.handshakeLifetimeMilliseconds : limits.idleLifetimeMilliseconds
            if now >= c.lastActivity &+ lifetime {
                if c.state != .synReceived { step.packets.append(reset(tuple, seq: c.sndNxt)) }
                counts.bump(\.expired)
                step.events.append(.expired(c.ordinal))
                noteHeld(c, \.fixtureExpiry, now: now)
                connections[tuple] = nil
                continue
            }
            guard let deadline = c.timer, now >= deadline else { continue }
            guard c.attempts < limits.retransmissionAttempts else {
                if c.state != .synReceived { step.packets.append(reset(tuple, seq: c.sndNxt)) }
                counts.bump(\.retransmitExhausted)
                step.events.append(.reset(c.ordinal))
                noteHeld(c, \.fixtureRetransmitExhausted, now: now)
                connections[tuple] = nil
                continue
            }
            c.attempts += 1
            c.backoff = c.backoff &* 2
            c.timer = now &+ c.backoff
            counts.bump(\.retransmissions)
            if let first = retransmission(tuple, &c) { step.packets.append(first) } else { c.timer = nil }
            connections[tuple] = c
        }
        return step
    }

    // MARK: Segment handling

    private mutating func handle(_ s: Segment, now: UInt64) -> NetworkSpikeTCPStep {
        guard s.flags & Flag.urg == 0 else { counts.bump(\.unsupported); return .init() }
        heldObservation?.observe(s, liveISN: connections[s.tuple]?.irs, now: now)
        guard var c = connections[s.tuple] else { return unknown(s, now: now) }
        var step = NetworkSpikeTCPStep()
        c.lastActivity = now

        if c.state == .synReceived {
            if s.flags & Flag.rst != 0 {
                if s.seq == c.rcvNxt {
                    counts.bump(\.resetsReceived); step.events.append(.reset(c.ordinal)); connections[s.tuple] = nil
                    noteHeld(c, \.resetAccepted, now: now)
                }
                return step
            }
            if s.flags & Flag.syn != 0 {
                if s.seq == c.rcvNxt &- 1, s.flags & Flag.ack == 0 {
                    counts.bump(\.synRetransmits)
                    step.packets.append(synACK(s.tuple, c))
                    connections[s.tuple] = c
                    return step
                }
                // A different initial sequence: the client started over.
                connections[s.tuple] = nil
                return unknown(s, now: now)
            }
            guard s.flags & Flag.ack != 0 else { return step }
            // RFC 9293 3.10.7.4: the sequence check comes before the ACK
            // changes any state.
            guard Self.acceptable(seq: s.seq, length: s.length, rcvNxt: c.rcvNxt, window: UInt32(receiveWindow(c))) else {
                step.packets.append(pureACK(s.tuple, c))
                connections[s.tuple] = c
                return step
            }
            guard s.ack == c.iss &+ 1 else {
                counts.bump(\.resetsSent)
                step.packets.append(packet(s.tuple, seq: s.ack, ack: 0, flags: Flag.rst, window: 0))
                connections[s.tuple] = c
                return step
            }
            c.state = .established
            c.sndUna = s.ack
            c.peerWindow = s.window
            c.timer = nil; c.attempts = 0; c.backoff = limits.retransmissionMilliseconds
            counts.bump(\.handshakes)
            step.events.append(.established(c.ordinal))
        }
        return synchronized(s, &c, step: step, now: now)
    }

    private mutating func synchronized(_ s: Segment, _ c: inout Connection, step: NetworkSpikeTCPStep, now: UInt64) -> NetworkSpikeTCPStep {
        var step = step
        let window = UInt32(receiveWindow(c))
        let acceptable = Self.acceptable(seq: s.seq, length: s.length, rcvNxt: c.rcvNxt, window: window)
        if s.flags & Flag.rst != 0 {
            if s.seq == c.rcvNxt {
                counts.bump(\.resetsReceived); step.events.append(.reset(c.ordinal)); connections[s.tuple] = nil
                noteHeld(c, \.resetAccepted, now: now)
            } else if acceptable {
                counts.bump(\.challengeACKs); step.packets.append(pureACK(s.tuple, c)); connections[s.tuple] = c
            }
            return step
        }
        if s.flags & Flag.syn != 0 {
            counts.bump(\.challengeACKs)
            step.packets.append(pureACK(s.tuple, c))
            connections[s.tuple] = c
            return step
        }
        guard acceptable else {
            if !s.payload.isEmpty, Self.lessOrEqual(s.seq &+ UInt32(s.payload.count), c.rcvNxt) {
                counts.bump(\.transportDuplicates)
                // The still-unacknowledged response again, at its original sequence.
                if c.sndNxt != c.sndUna, let resend = retransmission(s.tuple, &c) { step.packets.append(resend) }
            }
            step.packets.append(pureACK(s.tuple, c))
            connections[s.tuple] = c
            return step
        }
        guard s.flags & Flag.ack != 0 else { connections[s.tuple] = c; return step }
        if Self.less(c.sndNxt, s.ack) {
            step.packets.append(pureACK(s.tuple, c))
            connections[s.tuple] = c
            return step
        }
        if Self.less(c.sndUna, s.ack) {
            let advanced = Int(s.ack &- c.sndUna)
            c.send.removeFirst(min(advanced, c.send.count))
            c.sndUna = s.ack
            while let end = c.frameEnds.first, Self.lessOrEqual(end, s.ack) {
                c.frameEnds.removeFirst()
                counts.bump(\.responsesAcknowledged)
                step.events.append(.responseAcknowledged(c.ordinal))
            }
            c.attempts = 0; c.backoff = limits.retransmissionMilliseconds
            c.timer = c.sndNxt == c.sndUna ? nil : now &+ c.backoff
            if c.state == .lastAck, c.finSent, s.ack == c.sndNxt {
                counts.bump(\.closed)
                step.events.append(.closed(c.ordinal))
                connections[s.tuple] = nil
                return step
            }
        }
        if Self.lessOrEqual(c.sndUna, s.ack) { c.peerWindow = s.window }

        // Data and FIN, trimmed to RCV.NXT and the receive window.
        var payload = s.payload
        var fin = s.flags & Flag.fin != 0
        var seq = s.seq
        if Self.less(seq, c.rcvNxt) {
            let skip = Int(c.rcvNxt &- seq)
            if skip >= payload.count { payload = [] } else { payload.removeFirst(skip) }
            seq = c.rcvNxt
        }
        if seq != c.rcvNxt {
            counts.bump(\.outOfOrder)
            step.packets.append(pureACK(s.tuple, c))
            connections[s.tuple] = c
            return step
        }
        if payload.count > Int(window) { payload = Array(payload.prefix(Int(window))); fin = false }
        if c.state != .established {
            // Peer EOF is recorded: RFC 9293 ignores later segment text, and no
            // new DNS request is legal. Only ACK, FIN and reset handling continue.
            if !payload.isEmpty { counts.bump(\.dataAfterFIN) }
            payload = []
            fin = false
        }

        if c.held {
            if !payload.isEmpty || fin { counts.bump(\.heldRetransmits) }
            connections[s.tuple] = c
            step.packets += transmit(s.tuple, &c, now: now)
            connections[s.tuple] = c
            return step
        }
        if let armed = hold, armed.kind == .completeQuestion, !payload.isEmpty,
           let match = Self.matchedQuestion(c.receive + payload, nonce: nonce, zone: zone) {
            hold = nil
            c.held = true
            counts.bump(\.heldQuestions)
            step.events.append(.heldQuestion(c.ordinal))
            // The stream passed here starts at RCV.NXT minus the buffered bytes.
            let stream = c.receive + payload
            let start = c.rcvNxt &- UInt32(c.receive.count) &+ UInt32(match.lowerBound)
            let trigger = anchor(s.tuple, isn: c.irs, armed, frame: .init(start: start, bytes: Array(stream[match])))
            step.trigger = trigger
            observe(trigger, ordinal: c.ordinal, now: now)
            connections[s.tuple] = c
            return step
        }

        let accepted = !payload.isEmpty || fin
        c.receive += payload
        c.rcvNxt = c.rcvNxt &+ UInt32(payload.count)
        if !frames(s.tuple, &c, step: &step, now: now) { return step }
        if fin {
            c.rcvNxt = c.rcvNxt &+ 1
            c.state = .closeWait
            c.finQueued = true
        }
        let sent = transmit(s.tuple, &c, now: now)
        step.packets += sent
        if sent.isEmpty, accepted || s.flags & Flag.fin != 0 { step.packets.append(pureACK(s.tuple, c)) }
        connections[s.tuple] = c
        return step
    }

    /// Consumes complete frames. False when the connection was reset.
    private mutating func frames(_ tuple: Tuple, _ c: inout Connection, step: inout NetworkSpikeTCPStep, now: UInt64) -> Bool {
        while c.receive.count >= 2 {
            let length = Int(NetworkSpikeDNS.word(c.receive, 0))
            guard length >= 12, length <= NetworkSpikeDNS.maximumBytes else {
                return abort(tuple, c, \.malformedFrames, step: &step)
            }
            guard c.receive.count >= 2 + length else { break }
            let message = Data(c.receive[2..<(2 + length)])
            c.receive.removeFirst(2 + length)
            guard let question = try? NetworkSpikeDNS.question(message) else {
                counts.bump(NetworkSpikeDNS.isServiceDiscovery(message, excluding: nonce) ? \.serviceDiscovery : \.rejectedQuestions)
                continue
            }
            guard question.matches(nonce: nonce, zone: zone) else { counts.bump(\.unrelatedQuestions); continue }
            c.messages += 1
            guard c.messages <= limits.messagesPerConnection else { return abort(tuple, c, \.messageLimit, step: &step) }
            counts.bump(\.questions)
            step.events.append(.question(c.ordinal, queryType: question.type))
            heldObservation?.question(on: Epoch(tuple: tuple, isn: c.irs), now: now)
            guard let response = NetworkSpikeDNS.response(to: question, mode: answerMode, nonce: nonce, zone: zone, server: server) else {
                continue
            }
            let framed = NetworkSpikeDNS.bytes(UInt16(response.count)) + Array(response)
            guard c.transmitted + framed.count <= limits.transmitBytesPerConnection else {
                return abort(tuple, c, \.transmitLimit, step: &step)
            }
            c.transmitted += framed.count
            c.send += framed
            c.frameEnds.append(c.sndUna &+ UInt32(c.send.count))
            counts.bump(\.responsesQueued)
            step.events.append(.responseQueued(c.ordinal))
        }
        return true
    }

    private mutating func abort(_ tuple: Tuple, _ c: Connection, _ path: WritableKeyPath<NetworkSpikeTCPCounts, UInt32>,
                                step: inout NetworkSpikeTCPStep) -> Bool {
        counts.bump(path)
        step.packets.append(reset(tuple, seq: c.sndNxt))
        step.events.append(.reset(c.ordinal))
        connections[tuple] = nil
        return false
    }

    /// No connection for this tuple: open one for a plain SYN, otherwise
    /// follow the reset rules for a closed port (never answer a RST).
    private mutating func unknown(_ s: Segment, now: UInt64) -> NetworkSpikeTCPStep {
        var step = NetworkSpikeTCPStep()
        if s.flags & Flag.rst != 0 { return step }
        guard s.flags & (Flag.syn | Flag.ack | Flag.fin) == Flag.syn else {
            counts.bump(\.unknownSegments)
            counts.bump(\.resetsSent)
            if s.flags & Flag.ack != 0 {
                step.packets.append(packet(s.tuple, seq: s.ack, ack: 0, flags: Flag.rst, window: 0))
            } else {
                step.packets.append(packet(s.tuple, seq: 0, ack: s.seq &+ s.length, flags: Flag.rst | Flag.ack, window: 0))
            }
            return step
        }
        counts.bump(\.syns)
        let epoch = Epoch(tuple: s.tuple, isn: s.seq)
        if heldEpochs.contains(epoch) { counts.bump(\.heldSYNRetransmits); return step }
        if priorEpochs.contains(epoch) { counts.bump(\.staleSYNs); return step }
        let stale = recentEpochs.contains(epoch)
        if stale, hold != nil { counts.bump(\.staleSYNs) }
        if let armed = hold, armed.kind == .firstSYN, !stale {
            // Fail closed: without complete history a SYN cannot be shown fresh.
            guard !historyExhausted, heldEpochs.count < Self.heldMemory else {
                counts.bump(\.epochHistoryLimit)
                return opened(s, epoch, stale: stale, now: now, step: step)
            }
            hold = nil
            heldEpochs.append(epoch)
            counts.bump(\.heldSYNs)
            step.events.append(.heldSYN)
            let trigger = anchor(s.tuple, isn: s.seq, armed, frame: nil)
            step.trigger = trigger
            observe(trigger, ordinal: nil, now: now)
            return step
        }
        return opened(s, epoch, stale: stale, now: now, step: step)
    }

    /// A new connection for a plain SYN, within the table bound.
    private mutating func opened(_ s: Segment, _ epoch: Epoch, stale: Bool, now: UInt64,
                                 step: NetworkSpikeTCPStep) -> NetworkSpikeTCPStep {
        var step = step
        guard connections.count < limits.connections else {
            counts.bump(\.tableOverflow)
            counts.bump(\.resetsSent)
            step.packets.append(packet(s.tuple, seq: 0, ack: s.seq &+ s.length, flags: Flag.rst | Flag.ack, window: 0))
            return step
        }
        // Data on a SYN is not accepted; the client sends it again after the handshake.
        if !s.payload.isEmpty { counts.bump(\.synData) }
        let ordinal = nextOrdinal
        nextOrdinal &+= 1
        let iss = isnSeed &+ ordinal &* 0x9e37_79b9
        if !stale {
            if recentEpochs.count == Self.recentMemory {
                recentEpochs.removeFirst()
                if !historyExhausted { historyExhausted = true; counts.bump(\.epochHistoryLimit) }
            }
            recentEpochs.append(epoch)
        }
        let c = Connection(ordinal: ordinal, irs: s.seq, iss: iss, sndUna: iss, sndNxt: iss &+ 1, rcvNxt: s.seq &+ 1,
                           peerMSS: max(1, Int(s.mss ?? UInt16(Self.defaultPeerMSS))), peerWindow: s.window,
                           timer: now &+ limits.retransmissionMilliseconds, backoff: limits.retransmissionMilliseconds,
                           lastActivity: now)
        connections[s.tuple] = c
        step.packets.append(synACK(s.tuple, c))
        return step
    }

    // MARK: Transmission

    private func receiveWindow(_ c: Connection) -> Int { max(0, limits.receiveWindow - c.receive.count) }

    /// Sends unsent response bytes within the peer's MSS and window, then a
    /// queued FIN once everything is sent.
    private func transmit(_ tuple: Tuple, _ c: inout Connection, now: UInt64) -> [Data] {
        var out: [Data] = []
        var inFlight = Int(c.sndNxt &- c.sndUna)
        while inFlight < c.send.count {
            let allowance = c.peerWindow - inFlight
            guard allowance > 0 else { break }
            let size = min(c.peerMSS, c.send.count - inFlight, allowance)
            out.append(packet(tuple, seq: c.sndNxt, ack: c.rcvNxt, flags: Flag.ack | Flag.psh, window: receiveWindow(c),
                              payload: Array(c.send[inFlight..<(inFlight + size)])))
            c.sndNxt = c.sndNxt &+ UInt32(size)
            inFlight += size
        }
        if c.finQueued, !c.finSent, inFlight == c.send.count {
            out.append(packet(tuple, seq: c.sndNxt, ack: c.rcvNxt, flags: Flag.fin | Flag.ack, window: receiveWindow(c)))
            c.sndNxt = c.sndNxt &+ 1
            c.finSent = true
            c.state = .lastAck
        }
        if !out.isEmpty, c.timer == nil { c.timer = now &+ c.backoff }
        // A zero window with data waiting keeps the timer as a persist probe.
        if c.timer == nil, inFlight < c.send.count { c.timer = now &+ c.backoff }
        return out
    }

    /// The first unacknowledged segment again, at its original sequence; or a
    /// one-byte window probe when nothing is in flight but data waits.
    private func retransmission(_ tuple: Tuple, _ c: inout Connection) -> Data? {
        if c.state == .synReceived { return synACK(tuple, c) }
        let inFlight = Int(c.sndNxt &- c.sndUna)
        let dataInFlight = min(inFlight, c.send.count)
        if dataInFlight > 0 {
            let size = min(c.peerMSS, dataInFlight)
            return packet(tuple, seq: c.sndUna, ack: c.rcvNxt, flags: Flag.ack | Flag.psh, window: receiveWindow(c),
                          payload: Array(c.send[0..<size]))
        }
        if c.finSent, inFlight > 0 {
            return packet(tuple, seq: c.sndNxt &- 1, ack: c.rcvNxt, flags: Flag.fin | Flag.ack, window: receiveWindow(c))
        }
        if !c.send.isEmpty {
            let probe = packet(tuple, seq: c.sndNxt, ack: c.rcvNxt, flags: Flag.ack | Flag.psh, window: receiveWindow(c),
                               payload: [c.send[0]])
            c.sndNxt = c.sndNxt &+ 1
            return probe
        }
        return nil
    }

    private func synACK(_ tuple: Tuple, _ c: Connection) -> Data {
        packet(tuple, seq: c.iss, ack: c.rcvNxt, flags: Flag.syn | Flag.ack, window: receiveWindow(c), mss: Self.offeredMSS)
    }

    private func pureACK(_ tuple: Tuple, _ c: Connection) -> Data {
        packet(tuple, seq: c.sndNxt, ack: c.rcvNxt, flags: Flag.ack, window: receiveWindow(c))
    }

    private mutating func reset(_ tuple: Tuple, seq: UInt32) -> Data {
        counts.bump(\.resetsSent)
        return packet(tuple, seq: seq, ack: 0, flags: Flag.rst, window: 0)
    }

    private func packet(_ tuple: Tuple, seq: UInt32, ack: UInt32, flags: UInt8, window: Int, mss: UInt16? = nil,
                        payload: [UInt8] = []) -> Data {
        let options: [UInt8] = mss.map { [2, 4] + NetworkSpikeDNS.bytes($0) } ?? []
        var tcp = NetworkSpikeDNS.bytes(53) + NetworkSpikeDNS.bytes(tuple.port) + Self.long(seq) + Self.long(ack)
            + [UInt8((20 + options.count) / 4) << 4, flags] + NetworkSpikeDNS.bytes(UInt16(min(window, 65_535)))
            + [0, 0, 0, 0] + options + payload
        let source = server.ipv4
        let sum = NetworkSpikeTunnelDNS.checksum(NetworkSpikeTunnelDNS.pseudoHeader(source, tuple.address, 6, tcp.count, false) + tcp)
        tcp.replaceSubrange(16..<18, with: NetworkSpikeDNS.bytes(sum))
        var header: [UInt8] = [0x45, 0] + NetworkSpikeDNS.bytes(UInt16(20 + tcp.count))
            + [0, 0, 0x40, 0, 64, 6, 0, 0] + source + tuple.address
        header.replaceSubrange(10..<12, with: NetworkSpikeDNS.bytes(NetworkSpikeTunnelDNS.checksum(header)))
        return Data([0, 0, 0, 2] + header + tcp)
    }

    // MARK: Parsing

    enum Parsed {
        case notOurs
        case quality(WritableKeyPath<NetworkSpikeTCPCounts, UInt32>)
        case segment(Segment)
    }

    func parse(_ packet: Data) -> Parsed {
        let tag = Array(packet.prefix(4))
        if packet.count > NetworkSpikeTunnelDNS.maximumPacketBytes {
            // Inspect only the fixed header fields; never copy an oversized packet.
            let head = Array(packet.prefix(24))
            let ours = tag == [0, 0, 0, 2] && head.count == 24 && head[13] == 6 && Array(head[20..<24]) == server.ipv4
            return ours ? .quality(\.malformed) : .notOurs
        }
        let b = Array(packet.dropFirst(4))
        if tag == [0, 0, 0, 30] {
            // IPv6 is deferred: TCP to the fixture's IPv6 address is refused and counted.
            guard b.count >= 40, b[0] >> 4 == 6, Array(b[24..<40]) == server.ipv6 else { return .notOurs }
            return b[6] == 6 || b[6] == 44 ? .quality(\.unsupported) : .notOurs
        }
        guard tag == [0, 0, 0, 2], b.count >= 20, b[0] >> 4 == 4, b[9] == 6, Array(b[16..<20]) == server.ipv4 else { return .notOurs }
        let headerLength = Int(b[0] & 15) * 4
        guard headerLength >= 20, headerLength <= b.count, Int(NetworkSpikeDNS.word(b, 2)) == b.count,
              NetworkSpikeTunnelDNS.checksum(Array(b[..<headerLength])) == 0 else { return .quality(\.malformed) }
        guard NetworkSpikeDNS.word(b, 6) & 0x3fff == 0 else { return .quality(\.fragments) }
        let t = Array(b[headerLength...])
        guard t.count >= 20 else { return .quality(\.malformed) }
        let dataOffset = Int(t[12] >> 4) * 4
        guard dataOffset >= 20, dataOffset <= t.count,
              NetworkSpikeTunnelDNS.checksum(NetworkSpikeTunnelDNS.pseudoHeader(Array(b[12..<16]), server.ipv4, 6, t.count, false) + t) == 0
        else { return .quality(\.malformed) }
        guard NetworkSpikeDNS.word(t, 2) == 53 else { return .quality(\.unsupported) }
        let flags = t[13] & 0x3f
        var mss: UInt16?
        var i = 20
        while i < dataOffset {
            let kind = t[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < dataOffset else { return .quality(\.malformed) }
            let length = Int(t[i + 1])
            guard length >= 2, i + length <= dataOffset else { return .quality(\.malformed) }
            // Only a SYN may carry options. None is negotiated, so any option
            // after the handshake is unsupported use, not silently accepted.
            guard flags & Flag.syn != 0 else { return .quality(\.unsupported) }
            if kind == 2 {
                guard length == 4 else { return .quality(\.malformed) }
                mss = NetworkSpikeDNS.word(t, i + 2)
            }
            i += length
        }
        return .segment(Segment(tuple: Tuple(address: Array(b[12..<16]), port: NetworkSpikeDNS.word(t, 0)),
                                seq: Self.readLong(t, 4), ack: Self.readLong(t, 8), flags: flags,
                                window: Int(NetworkSpikeDNS.word(t, 14)), mss: flags & Flag.syn != 0 ? mss : nil,
                                payload: Array(t[dataOffset...])))
    }

    /// The range of the first complete strict question for the nonce in the
    /// framed stream (length octets included), under the same policy as
    /// `frames`: only frames that normal consumption treats as non-critical
    /// (unrelated names, service discovery) may precede it. An invalid length
    /// or a rejected question stops the lookahead, so normal consumption
    /// records that quality failure first.
    static func matchedQuestion(_ stream: [UInt8], nonce: NetworkSpikeNonce, zone: NetworkSpikeDNSZone) -> Range<Int>? {
        var offset = 0
        while stream.count - offset >= 2 {
            let length = Int(NetworkSpikeDNS.word(stream, offset))
            guard length >= 12, length <= NetworkSpikeDNS.maximumBytes, stream.count - offset >= 2 + length else { return nil }
            let message = Data(stream[(offset + 2)..<(offset + 2 + length)])
            if let q = try? NetworkSpikeDNS.question(message) {
                if q.matches(nonce: nonce, zone: zone) { return offset..<(offset + 2 + length) }
            } else if !NetworkSpikeDNS.isServiceDiscovery(message, excluding: nonce) {
                return nil
            }
            offset += 2 + length
        }
        return nil
    }

    /// A nonce question over UDP through the tunnel, reported by the service
    /// that owns this engine; counted only while the observation collects.
    public mutating func noteNonceUDP(now: UInt64) {
        guard let o = heldObservation, !o.frozen else { return }
        heldObservation?.postHoldNonceUDP.note(o.offset(now))
    }

    /// Ends held-flow collection at the window boundary, before the client is
    /// stopped, so cleanup traffic never enters it. No effect once ended.
    public mutating func completeObservation() { endObservation(.windowBoundary) }

    private mutating func endObservation(_ ending: NetworkSpikeHeldFlowObservation.Ending) {
        if heldObservation?.ending == nil { heldObservation?.ending = ending }
    }

    /// Starts the held-flow observation for the engine's first hold. A later
    /// hold needs a new arm, which has already frozen it, and never replaces it.
    private mutating func observe(_ trigger: NetworkSpikeTCPAnchor, ordinal: UInt32?, now: UInt64) {
        guard heldObservation == nil else { return }
        heldObservation = .init(anchor: trigger, ordinal: ordinal, at: now)
    }

    /// An engine event on the held question's connection, matched by ordinal
    /// and initial sequence within this engine.
    private mutating func noteHeld(_ c: Connection, _ path: WritableKeyPath<NetworkSpikeHeldFlowObservation, NetworkSpikeHeldFlowObservation.Seen>,
                                   now: UInt64) {
        guard var o = heldObservation, !o.frozen, o.ordinal == c.ordinal, o.isn == c.irs else { return }
        let at = o.offset(now)
        o[keyPath: path].note(at)
        heldObservation = o
    }

    private func anchor(_ tuple: Tuple, isn: UInt32, _ armed: (kind: NetworkSpikeTCPHold, generation: UInt64),
                        frame: NetworkSpikeTCPFrameCheckpoint?) -> NetworkSpikeTCPAnchor {
        NetworkSpikeTCPAnchor(client: tuple.address, clientPort: tuple.port, server: server.ipv4, serverPort: 53, clientISN: isn,
                              engine: tag, generation: armed.generation, hold: armed.kind, frame: frame)
    }

    // MARK: Sequence arithmetic (RFC 9293 section 3.4, modulo 2^32)

    static func less(_ a: UInt32, _ b: UInt32) -> Bool { Int32(bitPattern: a &- b) < 0 }
    static func lessOrEqual(_ a: UInt32, _ b: UInt32) -> Bool { !less(b, a) }

    /// RFC 9293 segment acceptability.
    static func acceptable(seq: UInt32, length: UInt32, rcvNxt: UInt32, window: UInt32) -> Bool {
        let end = rcvNxt &+ window
        func inWindow(_ x: UInt32) -> Bool { lessOrEqual(rcvNxt, x) && less(x, end) }
        switch (length == 0, window == 0) {
        case (true, true): return seq == rcvNxt
        case (true, false): return inWindow(seq)
        case (false, true): return false
        case (false, false): return inWindow(seq) || inWindow(seq &+ length &- 1)
        }
    }

    static func long(_ value: UInt32) -> [UInt8] { [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) } }
    static func readLong(_ b: [UInt8], _ at: Int) -> UInt32 { b[at..<(at + 4)].reduce(0) { $0 << 8 | UInt32($1) } }
}

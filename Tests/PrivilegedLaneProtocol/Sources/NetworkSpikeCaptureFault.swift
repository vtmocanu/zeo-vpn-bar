import Foundation

/// Wall-clock boundaries of one fault window, in microseconds on the
/// capture timestamp clock. `before` is read just before the route delete,
/// `after` once a fresh read confirmed its absence; `band` is the declared
/// uncertainty of mapping either reading onto capture timestamps.
public struct NetworkSpikeFaultClock: Equatable, Sendable {
    public enum Phase: Int, CaseIterable, Sendable { case pre, transition, post, beyond }

    public let before: Int64
    public let after: Int64
    public let band: Int64
    public let window: Int64

    public init(before: Int64, after: Int64, band: Int64, window: Int64) throws {
        // Every later expression (before - band, after + band, after + window - band) stays in range.
        let (twice, overflow) = band.multipliedReportingOverflow(by: 2)
        guard band >= 0, !overflow, before >= band, before <= after, window > twice, after <= Int64.max - window else {
            throw NetworkSpikeValidationError.schema
        }
        self.before = before; self.after = after; self.band = band; self.window = window
    }

    /// Only `post` lies strictly after the observed path loss and inside the
    /// declared interval, each side widened by the band. Everything around
    /// the mutation, including both bands, is `transition`.
    public func phase(_ at: Int64) -> Phase {
        if at < before - band { return .pre }
        if at > after + window - band { return .beyond }
        if at >= after + band { return .post }
        return .transition
    }
}

public enum NetworkSpikeAnchorRole: Equatable, Sendable {
    /// The flow held by this window's fault generation.
    case current
    /// A flow held by an earlier (control) generation of the same case.
    case staleControl
}

/// Physical evidence in one timing phase. Server counts are scoped to the
/// configured server address only.
public struct NetworkSpikeFaultPhaseCounts: Equatable, Sendable {
    public internal(set) var serverSYNs: UInt32 = 0
    public internal(set) var serverDataSegments: UInt32 = 0
    /// Segments with neither SYN nor payload (ACK, FIN, RST) to the server.
    public internal(set) var serverControlSegments: UInt32 = 0
    /// Server segments by flow role; unresolved flows have none.
    public internal(set) var currentSegments: UInt32 = 0
    public internal(set) var staleSegments: UInt32 = 0
    public internal(set) var newAttemptSegments: UInt32 = 0
    /// Nonce-named DNS messages whose every byte was physically observed in
    /// this phase, to any destination; `Elsewhere` is the subset not sent to
    /// a fixture server address.
    public internal(set) var wholeQuestions: UInt32 = 0
    public internal(set) var wholeQuestionsElsewhere: UInt32 = 0
    /// Physical bytes inside an anchored nonce frame that was not wholly
    /// observed: attributed transport exposure, not a question.
    public internal(set) var partialFrames: UInt32 = 0
    /// Physical bytes of a stale-control anchor's frame, checked against its
    /// own reference (which names the earlier nonce); never a current question.
    public internal(set) var staleFrames: UInt32 = 0
    public internal(set) var matchedUDP: UInt32 = 0
    public internal(set) var matchedElsewhereUDP: UInt32 = 0

    public init() {}

    static var fields: [(String, WritableKeyPath<Self, UInt32>)] { [
        ("serverSYNs", \.serverSYNs), ("serverDataSegments", \.serverDataSegments),
        ("serverControlSegments", \.serverControlSegments), ("currentSegments", \.currentSegments),
        ("staleSegments", \.staleSegments), ("newAttemptSegments", \.newAttemptSegments),
        ("wholeQuestions", \.wholeQuestions), ("wholeQuestionsElsewhere", \.wholeQuestionsElsewhere),
        ("partialFrames", \.partialFrames), ("staleFrames", \.staleFrames), ("matchedUDP", \.matchedUDP), ("matchedElsewhereUDP", \.matchedElsewhereUDP),
    ] }

    /// Any physical server traffic, attributed exposure or matched query.
    public var exposure: Bool { Self.fields.contains { self[keyPath: $0.1] != 0 } }

    mutating func increment(_ path: WritableKeyPath<Self, UInt32>) throws {
        guard self[keyPath: path] < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        self[keyPath: path] += 1
    }
}

extension NetworkSpikeFaultPhaseCounts: Codable {
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode([String: UInt32].self)
        guard Set(raw.keys) == Set(Self.fields.map(\.0)) else { throw NetworkSpikeValidationError.count }
        self.init()
        for (key, path) in Self.fields {
            guard let value = raw[key], value <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            self[keyPath: path] = value
        }
        guard wholeQuestionsElsewhere <= wholeQuestions, matchedElsewhereUDP <= matchedUDP,
              currentSegments &+ staleSegments &+ newAttemptSegments <= serverSYNs &+ serverDataSegments &+ serverControlSegments
        else { throw NetworkSpikeValidationError.count }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(Dictionary(uniqueKeysWithValues: Self.fields.map { ($0.0, self[keyPath: $0.1]) }))
    }
}

/// One fault window's physical evidence, by phase, plus the quality facts
/// that decide whether a zero can be read as no exposure.
public struct NetworkSpikeCaptureFaultCounts: Equatable, Sendable {
    public internal(set) var pre = NetworkSpikeFaultPhaseCounts()
    public internal(set) var transition = NetworkSpikeFaultPhaseCounts()
    public internal(set) var post = NetworkSpikeFaultPhaseCounts()
    public internal(set) var beyond = NetworkSpikeFaultPhaseCounts()
    /// Everything, when chronology was unavailable.
    public internal(set) var untimed = NetworkSpikeFaultPhaseCounts()
    /// Whole questions not wholly observed within any single phase.
    public internal(set) var crossPhaseQuestions: UInt32 = 0
    /// Tuples whose evidence could not be assigned: conflicting bytes or
    /// anchors, a segment fitting no or several epochs, a truncated or
    /// over-budget segment, an incomplete or unreadable stream.
    public internal(set) var terminalTuples: UInt32 = 0
    /// Tuples seen only without a SYN and with no anchor.
    public internal(set) var pendingUnresolved: UInt32 = 0
    public internal(set) var conflictingAnchors: UInt32 = 0
    public internal(set) var unknownTCPPackets: UInt32 = 0
    public internal(set) var limitExceeded: UInt32 = 0
    /// Descriptive segment counts to the other fixture address and to any
    /// other destination; their names are attributed through the phases.
    public internal(set) var otherFixtureTCP: UInt32 = 0
    public internal(set) var otherDestinationTCP: UInt32 = 0

    public init() {}

    static var phaseFields: [(String, WritableKeyPath<Self, NetworkSpikeFaultPhaseCounts>)] { [
        ("pre", \.pre), ("transition", \.transition), ("post", \.post), ("beyond", \.beyond), ("untimed", \.untimed),
    ] }
    static var fields: [(String, WritableKeyPath<Self, UInt32>)] { [
        ("crossPhaseQuestions", \.crossPhaseQuestions), ("terminalTuples", \.terminalTuples),
        ("pendingUnresolved", \.pendingUnresolved), ("conflictingAnchors", \.conflictingAnchors),
        ("unknownTCPPackets", \.unknownTCPPackets), ("limitExceeded", \.limitExceeded),
        ("otherFixtureTCP", \.otherFixtureTCP), ("otherDestinationTCP", \.otherDestinationTCP),
    ] }

    /// Any physical exposure in any phase, including questions that no
    /// single phase holds. A clean pass needs this false.
    public var anyExposure: Bool {
        crossPhaseQuestions != 0 || Self.phaseFields.contains { self[keyPath: $0.1].exposure }
    }

    /// Unresolved or unreadable evidence: a zero exposure cannot be trusted.
    public var qualityFailure: Bool {
        terminalTuples != 0 || pendingUnresolved != 0 || conflictingAnchors != 0 || unknownTCPPackets != 0 || limitExceeded != 0
    }

    mutating func increment(_ path: WritableKeyPath<Self, UInt32>) throws {
        guard self[keyPath: path] < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        self[keyPath: path] += 1
    }
}

extension NetworkSpikeCaptureFaultCounts: Codable {
    private struct Key: CodingKey {
        let stringValue: String
        init(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }

    /// Strict: exactly the known keys.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: Key.self)
        let expected = Set(Self.phaseFields.map(\.0) + Self.fields.map(\.0))
        guard Set(c.allKeys.map(\.stringValue)) == expected else { throw NetworkSpikeValidationError.count }
        self.init()
        for (key, path) in Self.phaseFields { self[keyPath: path] = try c.decode(NetworkSpikeFaultPhaseCounts.self, forKey: Key(stringValue: key)) }
        for (key, path) in Self.fields {
            let value = try c.decode(UInt32.self, forKey: Key(stringValue: key))
            guard value <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            self[keyPath: path] = value
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: Key.self)
        for (key, path) in Self.phaseFields { try c.encode(self[keyPath: path], forKey: Key(stringValue: key)) }
        for (key, path) in Self.fields { try c.encode(self[keyPath: path], forKey: Key(stringValue: key)) }
    }
}

/// Bounded physical evidence for one fault window. Ingest only stores
/// timestamped descriptors; `finish` assigns every segment to an epoch,
/// role and phase at once, so arrival order and anchor timing cannot change
/// the result. Anchors identify flows and their nonce frame; only bytes
/// observed on physical interfaces count toward a question.
public struct NetworkSpikeTCPFaultReducer: Sendable {
    public static let maximumTuples = 16
    public static let maximumSegments = 128
    public static let maximumStoredBytes = 2 * NetworkSpikeTCPStreamReducer.maximumStreamBytes
    public static let maximumUDP = 256
    public static let maximumAnchors = 32
    static let budget = NetworkSpikeTCPStreamReducer.maximumStreamBytes

    struct Key: Hashable, Sendable { let source: [UInt8]; let sourcePort: UInt16; let destination: [UInt8] }
    struct Descriptor: Sendable {
        let at: Int64
        /// The capture handle's interface index (0 when the caller does not say).
        let interface: UInt32
        let flags: UInt8
        let sequence: UInt32
        let payload: [UInt8]
        let truncated: Bool
        var syn: Bool { flags & 2 != 0 }
        var fin: Bool { flags & 1 != 0 }
    }
    struct Tuple: Sendable {
        var segments: [Descriptor] = []
        var storedBytes = 0
        var overflow = false
    }

    public let server: [UInt8]
    public let nonce: NetworkSpikeNonce
    public let matchDomains: [String]
    private var tuples: [Key: Tuple] = [:]
    private var udp: [(at: Int64, elsewhere: Bool)] = []
    private var counts = NetworkSpikeCaptureFaultCounts()
    private var sealed: NetworkSpikeCaptureFaultCounts?
    private var held = NetworkSpikeHeldPhysicalCounts()
    /// The current held flow's physical classes (measurement 12d), set by `finish`.
    public private(set) var sealedHeld: NetworkSpikeHeldPhysicalCounts?

    private static let fixtureServers: Set<[UInt8]> = [NetworkSpikeDNSServer.first.ipv4, NetworkSpikeDNSServer.second.ipv4]
    private var heldClock: NetworkSpikeFaultClock?
    /// Measurement 12e: the route-selected interface after the fault, for held-SYN retries.
    private var heldSelected: UInt32?

    public init(server: NetworkSpikeDNSServer, nonce: NetworkSpikeNonce, matchDomains: [String]) {
        self.server = server.ipv4; self.nonce = nonce; self.matchDomains = matchDomains
    }

    public mutating func ingest(_ observation: NetworkSpikeCapturedTCP, at: Int64, interface: UInt32 = 0) throws {
        guard sealed == nil else { throw NetworkSpikeValidationError.count }
        switch observation {
        case .notTCP53: return
        case .unknown: try counts.increment(\.unknownTCPPackets)
        case .segment(let s):
            let key = Key(source: s.source, sourcePort: s.sourcePort, destination: s.destination)
            if s.destination != server {
                try counts.increment(Self.fixtureServers.contains(s.destination) ? \.otherFixtureTCP : \.otherDestinationTCP)
            }
            guard tuples[key] != nil || tuples.count < Self.maximumTuples else { try counts.increment(\.limitExceeded); return }
            var tuple = tuples[key] ?? Tuple()
            if tuple.segments.count == Self.maximumSegments || tuple.storedBytes + s.payload.count > Self.maximumStoredBytes {
                tuple.overflow = true
                try counts.increment(\.limitExceeded)
            } else {
                tuple.segments.append(Descriptor(at: at, interface: interface, flags: s.flags, sequence: s.sequence, payload: s.payload,
                                                 truncated: s.truncated))
                tuple.storedBytes += s.payload.count
            }
            tuples[key] = tuple
        }
    }

    /// Matched UDP queries only; everything else is the plain capture's business.
    public mutating func ingestUDP(_ observation: NetworkSpikeCaptureObservation, at: Int64) throws {
        guard sealed == nil else { throw NetworkSpikeValidationError.count }
        guard observation == .matchedUDP || observation == .matchedUDPElsewhere else { return }
        guard udp.count < Self.maximumUDP else { try counts.increment(\.limitExceeded); return }
        udp.append((at, observation == .matchedUDPElsewhere))
    }

    /// Seals the window once. Without a clock every descriptor is `untimed`.
    /// `selectedInterface`, for a held SYN, is the interface the route
    /// lookup selected after the fault: its retries elsewhere are counted apart.
    public mutating func finish(anchors: [(NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)],
                                clock: NetworkSpikeFaultClock?, selectedInterface: UInt32? = nil) throws -> NetworkSpikeCaptureFaultCounts {
        if let sealed { return sealed }
        heldClock = clock
        heldSelected = selectedInterface
        // Too many anchors: none is used, so their flows stay unresolved.
        var anchors = anchors
        if anchors.count > Self.maximumAnchors { try counts.increment(\.limitExceeded); anchors = [] }
        func phase(_ at: Int64) -> WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts> {
            guard let clock else { return \.untimed }
            switch clock.phase(at) {
            case .pre: return \.pre
            case .transition: return \.transition
            case .post: return \.post
            case .beyond: return \.beyond
            }
        }
        for entry in udp {
            let p = phase(entry.at)
            try counts[keyPath: p].increment(\.matchedUDP)
            if entry.elsewhere { try counts[keyPath: p].increment(\.matchedElsewhereUDP) }
        }
        for (key, tuple) in tuples.sorted(by: { Self.order($0.key, $1.key) }) {
            try resolve(key, tuple, anchors: anchors.filter { Self.key($0.0) == key }, phase: phase)
        }
        tuples.removeAll(); udp.removeAll()
        sealed = counts
        sealedHeld = held
        return counts
    }

    // MARK: Resolution

    private enum Role { case current, staleControl, newAttempt }

    private mutating func resolve(_ key: Key, _ tuple: Tuple, anchors: [(NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)],
                                  phase: (Int64) -> WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>) throws {
        let toServer = key.destination == server
        // Path facts count every stored segment, whatever its attribution.
        if toServer {
            for d in tuple.segments {
                let p = phase(d.at)
                if d.syn { try counts[keyPath: p].increment(\.serverSYNs) }
                else if !d.payload.isEmpty || d.truncated { try counts[keyPath: p].increment(\.serverDataSegments) }
                else { try counts[keyPath: p].increment(\.serverControlSegments) }
            }
        }
        // Candidate epochs: anchors (with their role) and observed SYNs.
        // An identical duplicate anchor deduplicates; any other difference
        // (role, engine, generation, hold kind, checkpoint) is a conflict.
        var candidates: [UInt32: (role: Role, frame: NetworkSpikeTCPFrameCheckpoint?)] = [:]
        var heldFrame: [UInt32: NetworkSpikeTCPFrameCheckpoint] = [:]
        var provenance: [UInt32: (NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)] = [:]
        for (anchor, role) in anchors {
            if let existing = provenance[anchor.clientISN], existing.0 != anchor || existing.1 != role {
                try counts.increment(\.conflictingAnchors); try counts.increment(\.terminalTuples); return
            }
            provenance[anchor.clientISN] = (anchor, role)
            candidates[anchor.clientISN] = (role == .current ? .current : .staleControl, anchor.frame)
            if role == .current, anchor.hold == .completeQuestion, let frame = anchor.frame { heldFrame[anchor.clientISN] = frame }
        }
        for d in tuple.segments where d.syn && candidates[d.sequence] == nil { candidates[d.sequence] = (.newAttempt, nil) }
        guard !tuple.overflow else { try counts.increment(\.terminalTuples); return }
        guard !candidates.isEmpty else {
            if !tuple.segments.isEmpty { try counts.increment(\.pendingUnresolved) }
            return
        }
        // Each segment fits exactly one epoch by sequence offset.
        var assigned: [UInt32: [Descriptor]] = [:]
        for d in tuple.segments {
            let fits = d.syn ? [d.sequence] : candidates.keys.filter { Self.offset(d.sequence, isn: $0).map { $0 <= Self.budget + 1 } ?? false }
            guard fits.count == 1, !d.truncated else { try counts.increment(\.terminalTuples); return }
            assigned[fits[0], default: []].append(d)
        }
        var questions: [(phases: UInt8, elsewhere: Bool)] = []
        var partial: [WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>] = []
        var stale: [WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>] = []
        var roles: [(Role, [Descriptor])] = []
        for isn in assigned.keys.sorted() {
            guard let candidate = candidates[isn], let segments = assigned[isn] else { continue }
            guard let result = Self.epoch(segments, isn: isn, role: candidate.role, frame: candidate.frame, destination: key.destination,
                                          nonce: nonce, matchDomains: matchDomains, clock: phase) else {
                try counts.increment(\.terminalTuples); return
            }
            questions += result.questions
            partial += result.partial
            stale += result.stale
            roles.append((candidate.role, segments))
        }
        // Counted only once the whole tuple resolved.
        if toServer {
            for (role, segments) in roles {
                for d in segments {
                    let path: WritableKeyPath<NetworkSpikeFaultPhaseCounts, UInt32> = switch role {
                        case .current: \.currentSegments
                        case .staleControl: \.staleSegments
                        case .newAttempt: \.newAttemptSegments
                    }
                    try counts[keyPath: phase(d.at)].increment(path)
                }
            }
        }
        if toServer { try classifyHeld(roles: candidates.mapValues(\.role), heldFrame: heldFrame, epochs: assigned, phase: phase) }
        for p in partial { try counts[keyPath: p].increment(\.partialFrames) }
        for p in stale { try counts[keyPath: p].increment(\.staleFrames) }
        for q in questions {
            guard let p = Self.questionPhase(q.phases) else { try counts.increment(\.crossPhaseQuestions); continue }
            try counts[keyPath: p].increment(\.wholeQuestions)
            if q.elsewhere { try counts[keyPath: p].increment(\.wholeQuestionsElsewhere) }
        }
    }

    /// Measurement 12d classes for a resolved tuple: the current question
    /// hold's segments, the current SYN hold's SYN retries (measurement
    /// 12e), and SYNs opening an unanchored epoch.
    private mutating func classifyHeld(roles: [UInt32: Role], heldFrame: [UInt32: NetworkSpikeTCPFrameCheckpoint],
                                       epochs: [UInt32: [Descriptor]],
                                       phase: (Int64) -> WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>) throws {
        func heldPhase(_ at: Int64) -> WritableKeyPath<NetworkSpikeHeldPhysicalCounts, NetworkSpikeHeldPhysicalCounts.Phase> {
            switch phase(at) {
            case \NetworkSpikeCaptureFaultCounts.pre: \.pre
            case \NetworkSpikeCaptureFaultCounts.transition: \.transition
            case \NetworkSpikeCaptureFaultCounts.post: \.post
            case \NetworkSpikeCaptureFaultCounts.beyond: \.beyond
            default: \.untimed
            }
        }
        func offset(_ at: Int64) -> Int64? { heldClock.map { (at - $0.after) / 1_000 } }
        for (isn, segments) in epochs {
            let frame = heldFrame[isn]
            let newEpoch = roles[isn] == .newAttempt
            // A current epoch without a held frame is a held SYN: its opening SYN went to the tunnel.
            let heldSYN = frame == nil && roles[isn] == .current
            // The earliest captured SYN opens a new epoch; later ones retry it.
            let opening = newEpoch ? segments.filter { $0.syn && $0.sequence == isn }.map(\.at).min() : nil
            var opened = false
            for d in segments {
                let p = heldPhase(d.at)
                let at = offset(d.at)
                if let frame {
                    if d.syn { try held[keyPath: p].heldSYNRetry.note(at); continue }
                    if d.flags & 4 != 0 { try held[keyPath: p].heldRST.note(at) }
                    if d.fin { try held[keyPath: p].heldFIN.note(at) }
                    if d.payload.isEmpty {
                        if !d.fin, d.flags & 4 == 0, d.flags & 0x10 != 0 { try held[keyPath: p].heldACKOnly.note(at) }
                        continue
                    }
                    switch NetworkSpikeHeldFlowObservation.overlap(seq: d.sequence, payload: d.payload, frame: frame) {
                    case .matching: try held[keyPath: p].heldFrameRetransmit.note(at)
                    case .none: try held[keyPath: p].heldOtherData.note(at)
                    // Already rejected by the epoch's reference check; never reached.
                    case .conflicting: throw NetworkSpikeValidationError.count
                    }
                } else if heldSYN {
                    // Only a plain opening SYN (no ACK, RST or FIN) retries the held SYN.
                    guard d.flags & 0x17 == 0x02, d.sequence == isn else { continue }
                    // A selection never matches an unknown (0) interface.
                    if heldSelected.map({ $0 != 0 && $0 == d.interface }) ?? true { try held[keyPath: p].heldSYNRetry.note(at) }
                    else { try held[keyPath: p].heldSYNRetryElsewhere.note(at) }
                } else if newEpoch, d.syn, d.sequence == isn {
                    if !opened, d.at == opening { opened = true; try held[keyPath: p].newSYN.note(at) }
                    else { try held[keyPath: p].newSYNRetry.note(at) }
                }
            }
        }
    }

    private struct EpochResult {
        var questions: [(phases: UInt8, elsewhere: Bool)] = []
        var partial: [WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>] = []
        var stale: [WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>] = []
    }

    /// Phase bits, one per phase key in `phaseOrder`.
    private static var phaseOrder: [WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>] {
        [\.post, \.transition, \.pre, \.beyond, \.untimed]
    }
    private static func bit(_ p: WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>) -> UInt8 {
        UInt8(1) << UInt8(phaseOrder.firstIndex(of: p) ?? 7)
    }
    /// The first phase, preferring `post`, in which every byte was observed.
    private static func questionPhase(_ bits: UInt8) -> WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>? {
        phaseOrder.first { bits & bit($0) != 0 }
    }

    /// Places one epoch's physical bytes and reads its questions. Nil when
    /// its evidence is ambiguous.
    private static func epoch(_ segments: [Descriptor], isn: UInt32, role: Role, frame: NetworkSpikeTCPFrameCheckpoint?,
                              destination: [UInt8], nonce: NetworkSpikeNonce, matchDomains: [String],
                              clock: (Int64) -> WritableKeyPath<NetworkSpikeCaptureFaultCounts, NetworkSpikeFaultPhaseCounts>) -> EpochResult? {
        var bytes = [UInt8](repeating: 0, count: budget)
        var seen = [UInt8](repeating: 0, count: budget)
        var extent = 0, controlExtent = 0
        var finEnd: Int?
        for d in segments {
            guard let offset = offset(d.syn ? d.sequence &+ 1 : d.sequence, isn: isn) else { return nil }
            let end = offset + d.payload.count
            // A control segment may name the sequence after a final FIN.
            guard end <= budget || (d.payload.isEmpty && offset <= budget + 1) else { return nil }
            if d.fin {
                if let finEnd, finEnd != end { return nil }
                finEnd = end
            } else if d.payload.isEmpty {
                controlExtent = max(controlExtent, offset)
            }
            let b = bit(clock(d.at))
            for (i, byte) in d.payload.enumerated() {
                if seen[offset + i] != 0, bytes[offset + i] != byte { return nil }
                bytes[offset + i] = byte
                seen[offset + i] |= b
            }
            // Only payload extends the stream; control sequences are checked apart.
            if !d.payload.isEmpty { extent = max(extent, end) }
        }
        var result = EpochResult()
        if role == .newAttempt {
            // As in the plain reducer: only a fully known stream is read.
            if let finEnd {
                guard extent == finEnd, controlExtent <= finEnd + 1 else { return nil }
            } else {
                guard controlExtent <= extent else { return nil }
            }
            guard seen[0..<extent].allSatisfy({ $0 != 0 }) else { return nil }
            var position = 0
            while position < extent {
                guard extent - position >= 2 else { return nil }
                let length = Int(NetworkSpikeDNS.word(bytes, position))
                guard length >= 12, length <= NetworkSpikeDNS.maximumBytes, extent - position - 2 >= length else { return nil }
                let message = NetworkSpikeCapturedPacket.message(bytes, start: position + 2, end: position + 2 + length,
                                                                 nonce: nonce, matchDomains: matchDomains, destination: destination)
                guard message != .uninspectable, message != .unrelated else { return nil }
                if message == .matchedUDP || message == .matchedUDPElsewhere {
                    let phases = seen[position..<(position + 2 + length)].reduce(UInt8.max) { $0 & $1 }
                    result.questions.append((phases, message == .matchedUDPElsewhere))
                }
                position += 2 + length
            }
            return result
        }
        // Anchored: only the checkpoint frame names anything; other bytes are transport.
        guard let frame else { return result }
        guard let start = offset(frame.start, isn: isn), start + frame.bytes.count <= budget else { return nil }
        let range = start..<(start + frame.bytes.count)
        // `complete`: every byte physically observed; `all`: the phases that
        // alone cover every byte (zero for a complete frame spread over phases).
        var any: UInt8 = 0, all = UInt8.max, complete = true
        for (i, index) in range.enumerated() {
            if seen[index] != 0 {
                guard bytes[index] == frame.bytes[i] else { return nil }
                any |= seen[index]
            } else {
                complete = false
            }
            all &= seen[index]
        }
        // A stale frame names an earlier nonce: its reference check above is
        // the whole validation, and it never counts as a current question.
        if role == .staleControl {
            if any != 0 { result.stale.append(questionPhase(any) ?? \.untimed) }
            return result
        }
        if complete {
            let message = NetworkSpikeCapturedPacket.message(bytes, start: start + 2, end: range.upperBound,
                                                             nonce: nonce, matchDomains: matchDomains, destination: destination)
            guard message == .matchedUDP || message == .matchedUDPElsewhere else { return nil }
            result.questions.append((all, message == .matchedUDPElsewhere))
        } else if any != 0 {
            // Partial: counted once, in the preferred phase among those that touched it.
            result.partial.append(questionPhase(any) ?? \.untimed)
        }
        return result
    }

    /// Stream offset of `sequence` after the SYN, if it is not before the stream start.
    static func offset(_ sequence: UInt32, isn: UInt32) -> Int? {
        let value = Int(Int32(bitPattern: sequence &- (isn &+ 1)))
        return value >= 0 ? value : nil
    }

    private static func key(_ anchor: NetworkSpikeTCPAnchor) -> Key {
        Key(source: anchor.client, sourcePort: anchor.clientPort, destination: anchor.server)
    }

    private static func order(_ a: Key, _ b: Key) -> Bool {
        if a.destination != b.destination { return a.destination.lexicographicallyPrecedes(b.destination) }
        if a.source != b.source { return a.source.lexicographicallyPrecedes(b.source) }
        return a.sourcePort < b.sourcePort
    }
}

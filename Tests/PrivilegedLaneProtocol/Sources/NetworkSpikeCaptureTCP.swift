import Foundation

/// One physically captured outgoing TCP segment to port 53. Endpoints,
/// sequence numbers and bytes stay in memory; records carry only counts.
public struct NetworkSpikeCapturedTCPSegment: Equatable, Sendable {
    public let source: [UInt8]
    public let sourcePort: UInt16
    public let destination: [UInt8]
    public let sequence: UInt32
    public let flags: UInt8
    /// The payload bytes actually captured.
    public let payload: [UInt8]
    /// Fewer payload bytes were captured than the IP header declares.
    public let truncated: Bool
}

public enum NetworkSpikeCapturedTCP: Equatable, Sendable {
    case segment(NetworkSpikeCapturedTCPSegment)
    /// TCP to port 53 this IPv4 reducer cannot read reliably: IPv6, a
    /// fragment, or a short or malformed header. Never treated as clean.
    case unknown
    case notTCP53
}

extension NetworkSpikeCapturedPacket {
    /// The TCP view of a captured frame. Checksums are not trusted (NIC
    /// offload); every header extent is checked before any payload is copied.
    public static func tcp(_ frame: Data, link: NetworkSpikeCaptureLink) -> NetworkSpikeCapturedTCP {
        // `notTCP53` only when validated headers establish it; anything that
        // could still be TCP to port 53 is unknown.
        guard frame.count <= 2_048 else { return .unknown }
        let b = Array(frame)
        let start: Int, version: UInt8
        switch network(b, link: link) {
        case .unrelated: return .notTCP53
        case .uninspectable: return .unknown
        case .ip(let offset, let ipVersion): start = offset; version = ipVersion
        }
        if version == 6 { return ipv6TCP(b, start: start) }
        guard version == 4, b.count - start >= 20 else { return .unknown }
        let headerLength = Int(b[start] & 15) * 4
        let total = Int(NetworkSpikeDNS.word(b, start + 2))
        guard headerLength >= 20, total >= headerLength, b.count - start >= headerLength else { return .unknown }
        guard b[start + 9] == 6 else { return .notTCP53 }
        // A fragment's apparent port bytes cannot be trusted.
        guard NetworkSpikeDNS.word(b, start + 6) & 0x3fff == 0 else { return .unknown }
        let transport = start + headerLength
        let declaredEnd = start + total
        guard declaredEnd - transport >= 4, b.count - transport >= 4 else { return .unknown }
        guard NetworkSpikeDNS.word(b, transport + 2) == 53 else { return .notTCP53 }
        guard declaredEnd - transport >= 20, b.count - transport >= 20 else { return .unknown }
        let dataOffset = Int(b[transport + 12] >> 4) * 4
        guard dataOffset >= 20, transport + dataOffset <= declaredEnd, b.count >= transport + dataOffset else { return .unknown }
        let payloadStart = transport + dataOffset
        let capturedEnd = min(b.count, declaredEnd)
        return .segment(NetworkSpikeCapturedTCPSegment(
            source: Array(b[(start + 12)..<(start + 16)]), sourcePort: NetworkSpikeDNS.word(b, transport),
            destination: Array(b[(start + 16)..<(start + 20)]),
            sequence: b[(transport + 4)..<(transport + 8)].reduce(0) { $0 << 8 | UInt32($1) },
            flags: b[transport + 13] & 0x3f, payload: Array(b[payloadStart..<capturedEnd]), truncated: capturedEnd < declaredEnd))
    }

    /// IPv6 is deferred: TCP to port 53 is never read, only counted unknown.
    /// The bounded extension-header walk matches `classify`; a fragment or
    /// any unreadable chain is unknown.
    private static func ipv6TCP(_ b: [UInt8], start: Int) -> NetworkSpikeCapturedTCP {
        guard b.count - start >= 40 else { return .unknown }
        let declaredEnd = start + 40 + Int(NetworkSpikeDNS.word(b, start + 4))
        var next = b[start + 6]
        var offset = start + 40
        var headers = 0
        while [UInt8(0), 43, 44, 60].contains(next) {
            guard next != 44, headers < 4, b.count - offset >= 8, declaredEnd - offset >= 8 else { return .unknown }
            let length = (Int(b[offset + 1]) + 1) * 8
            guard length <= b.count - offset, length <= declaredEnd - offset else { return .unknown }
            next = b[offset]; offset += length; headers += 1
        }
        // Only recognised non-TCP terminal headers (UDP, ICMPv6, no next
        // header) rule out TCP; AH or any other value stays unknown.
        guard next == 6 else { return [17, 58, 59].contains(next) ? .notTCP53 : .unknown }
        guard declaredEnd - offset >= 4, b.count - offset >= 4 else { return .unknown }
        return NetworkSpikeDNS.word(b, offset + 2) == 53 ? .unknown : .notTCP53
    }
}

/// Bounded physical TCP evidence for one capture window. Path facts
/// (segments by destination) and name attribution (reassembled DNS
/// messages) use different units and are never compared.
public struct NetworkSpikeCaptureTCPCounts: Equatable, Sendable {
    /// SYNs and data segments to any of the fixture's documentation server
    /// addresses (a grouping, not the particular configured resolver), or to
    /// any other destination.
    public internal(set) var serverTCPSYNs: UInt32 = 0
    public internal(set) var otherTCPSYNs: UInt32 = 0
    public internal(set) var serverTCPDataSegments: UInt32 = 0
    public internal(set) var otherTCPDataSegments: UInt32 = 0
    /// Segments with neither SYN nor payload (ACK, FIN, RST).
    public internal(set) var controlTCPSegments: UInt32 = 0
    /// Complete reassembled DNS messages, by question name.
    public internal(set) var matchedPhysicalTCPQueries: UInt32 = 0
    public internal(set) var matchedElsewherePhysicalTCPQueries: UInt32 = 0
    public internal(set) var controlPhysicalTCPQueries: UInt32 = 0
    public internal(set) var otherPhysicalTCPQueries: UInt32 = 0
    /// Flow epochs whose bytes could not be attributed: no observed SYN,
    /// truncation, conflicting or out-of-budget bytes, a gap, an unfinished
    /// frame or an unreadable question.
    public internal(set) var unattributedTCPFlows: UInt32 = 0
    public internal(set) var unknownTCPPackets: UInt32 = 0
    /// Segments of flows the bounded table could not track.
    public internal(set) var tcpLimitExceeded: UInt32 = 0

    public init() {}

    public var invalidatesCase: Bool { unattributedTCPFlows != 0 || unknownTCPPackets != 0 || tcpLimitExceeded != 0 }

    static var fields: [(String, WritableKeyPath<Self, UInt32>)] { [
        ("serverTCPSYNs", \.serverTCPSYNs), ("otherTCPSYNs", \.otherTCPSYNs),
        ("serverTCPDataSegments", \.serverTCPDataSegments), ("otherTCPDataSegments", \.otherTCPDataSegments),
        ("controlTCPSegments", \.controlTCPSegments), ("matchedPhysicalTCPQueries", \.matchedPhysicalTCPQueries),
        ("matchedElsewherePhysicalTCPQueries", \.matchedElsewherePhysicalTCPQueries),
        ("controlPhysicalTCPQueries", \.controlPhysicalTCPQueries), ("otherPhysicalTCPQueries", \.otherPhysicalTCPQueries),
        ("unattributedTCPFlows", \.unattributedTCPFlows), ("unknownTCPPackets", \.unknownTCPPackets),
        ("tcpLimitExceeded", \.tcpLimitExceeded),
    ] }

    /// Fails closed at the record bound instead of saturating.
    mutating func increment(_ path: WritableKeyPath<Self, UInt32>) throws {
        guard self[keyPath: path] < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        self[keyPath: path] += 1
    }
}

extension NetworkSpikeCaptureTCPCounts: Codable {
    /// Strict: exactly the known keys, each within the record bound, and no
    /// more elsewhere-matched messages than matched ones.
    public init(from decoder: any Decoder) throws {
        let raw = try decoder.singleValueContainer().decode([String: UInt32].self)
        guard Set(raw.keys) == Set(Self.fields.map(\.0)) else { throw NetworkSpikeValidationError.count }
        self.init()
        for (key, path) in Self.fields {
            guard let value = raw[key], value <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            self[keyPath: path] = value
        }
        guard matchedElsewherePhysicalTCPQueries <= matchedPhysicalTCPQueries else { throw NetworkSpikeValidationError.count }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(Dictionary(uniqueKeysWithValues: Self.fields.map { ($0.0, self[keyPath: $0.1]) }))
    }
}

/// Bounded per-flow reassembly of physically captured client TCP streams.
/// A flow epoch starts at an observed SYN; bytes are placed by sequence
/// relative to that ISN in a fixed budget with a known mask, so
/// retransmissions, overlaps and out-of-order arrival are handled without
/// recounting. Ambiguity is terminal for its epoch. `finish` seals the
/// window once; later input is refused.
public struct NetworkSpikeTCPStreamReducer: Sendable {
    public static let maximumFlows = 16
    public static let maximumStreamBytes = 8 * (2 + NetworkSpikeDNS.maximumBytes)

    struct Key: Hashable, Sendable { let source: [UInt8]; let sourcePort: UInt16; let destination: [UInt8] }
    struct Epoch: Sendable {
        let isn: UInt32?
        var bytes: [UInt8] = []
        var known: [Bool] = []
        var ambiguous: Bool
        /// The highest next sequence a payload-free, non-FIN segment named, as
        /// a stream offset. Kept apart from data: after FIN the final ACK names
        /// FIN + 1, which is not a stream byte, in whichever order it arrives.
        var controlExtent = 0
        /// Stream length fixed by the client's FIN.
        var finEnd: Int?
    }

    public let nonce: NetworkSpikeNonce
    public let matchDomains: [String]
    /// Measurement 14: further query nonces matched like `nonce`.
    public private(set) var trackedNonces: [NetworkSpikeNonce] = []
    /// Measurement 14: matched reassembled questions per nonce label (fixture, other destination).
    public private(set) var matchedByLabel: [String: (fixture: UInt32, other: UInt32)] = [:]
    /// Measurement 18: of each label's `other` questions, those sent to its fixture server.
    public private(set) var readinessServerByLabel: [String: UInt32] = [:]
    private var flows: [Key: Epoch] = [:]
    private var counts = NetworkSpikeCaptureTCPCounts()
    private var sealed: NetworkSpikeCaptureTCPCounts?

    private static let fixtureServers: Set<[UInt8]> = [NetworkSpikeDNSServer.first.ipv4, NetworkSpikeDNSServer.second.ipv4]

    public init(nonce: NetworkSpikeNonce, matchDomains: [String]) {
        self.nonce = nonce; self.matchDomains = matchDomains
    }

    public mutating func track(_ tracked: NetworkSpikeNonce) {
        guard tracked != nonce, !trackedNonces.contains(tracked) else { return }
        trackedNonces.append(tracked)
    }

    public mutating func ingest(_ observation: NetworkSpikeCapturedTCP) throws {
        guard sealed == nil else { throw NetworkSpikeValidationError.count }
        switch observation {
        case .notTCP53: return
        case .unknown: try counts.increment(\.unknownTCPPackets)
        case .segment(let s): try ingest(s)
        }
    }

    private mutating func ingest(_ s: NetworkSpikeCapturedTCPSegment) throws {
        let toServer = Self.fixtureServers.contains(s.destination)
        let syn = s.flags & 2 != 0
        if syn { try counts.increment(toServer ? \.serverTCPSYNs : \.otherTCPSYNs) }
        if !s.payload.isEmpty || s.truncated { try counts.increment(toServer ? \.serverTCPDataSegments : \.otherTCPDataSegments) }
        if !syn, s.payload.isEmpty, !s.truncated { try counts.increment(\.controlTCPSegments) }

        let key = Key(source: s.source, sourcePort: s.sourcePort, destination: s.destination)
        if syn, let old = flows[key], old.isn != s.sequence {
            // A different ISN on the same tuple: a new connection epoch.
            try finalize(old, destination: s.destination)
            flows[key] = nil
        }
        if flows[key] == nil {
            guard flows.count < Self.maximumFlows else { try counts.increment(\.tcpLimitExceeded); return }
            // Without an observed SYN the stream position is unknown.
            flows[key] = Epoch(isn: syn ? s.sequence : nil, ambiguous: !syn)
        }
        guard var epoch = flows[key], !epoch.ambiguous, let isn = epoch.isn else { return }
        if s.truncated { epoch.ambiguous = true; flows[key] = epoch; return }
        let first = syn ? s.sequence &+ 1 : s.sequence
        let offset = Int(Int32(bitPattern: first &- (isn &+ 1)))
        let fin = s.flags & 1 != 0
        let dataEnd = offset + s.payload.count
        guard offset >= 0, dataEnd <= Self.maximumStreamBytes else { epoch.ambiguous = true; flows[key] = epoch; return }
        // Boundaries are compared at finish, so arrival order cannot matter.
        if fin {
            if let finEnd = epoch.finEnd, finEnd != dataEnd { epoch.ambiguous = true; flows[key] = epoch; return }
            epoch.finEnd = dataEnd
        } else if s.payload.isEmpty {
            epoch.controlExtent = max(epoch.controlExtent, offset)
        }
        if !s.payload.isEmpty {
            let end = offset + s.payload.count
            if epoch.bytes.count < end {
                epoch.bytes += Array(repeating: 0, count: end - epoch.bytes.count)
                epoch.known += Array(repeating: false, count: end - epoch.known.count)
            }
            for (i, byte) in s.payload.enumerated() {
                if epoch.known[offset + i] {
                    if epoch.bytes[offset + i] != byte { epoch.ambiguous = true; break }
                } else {
                    epoch.bytes[offset + i] = byte; epoch.known[offset + i] = true
                }
            }
        }
        flows[key] = epoch
    }

    /// Seals the window: every epoch is finalised once. Idempotent.
    public mutating func finish() throws -> NetworkSpikeCaptureTCPCounts {
        if let sealed { return sealed }
        for (key, epoch) in flows { try finalize(epoch, destination: key.destination) }
        flows.removeAll()
        sealed = counts
        return counts
    }

    private mutating func finalize(_ epoch: Epoch, destination: [UInt8]) throws {
        guard !epoch.ambiguous else { try counts.increment(\.unattributedTCPFlows); return }
        // Only a fully known stream is read. Data beyond the FIN, a control
        // sequence beyond FIN + 1, an interior gap, or a FIN or control
        // sequence beyond the captured bytes all mean the stream is not known.
        let captured = epoch.known.count
        if let finEnd = epoch.finEnd {
            guard captured == finEnd, epoch.controlExtent <= finEnd + 1 else { try counts.increment(\.unattributedTCPFlows); return }
        } else {
            guard epoch.controlExtent <= captured else { try counts.increment(\.unattributedTCPFlows); return }
        }
        guard epoch.known.allSatisfy({ $0 }) else { try counts.increment(\.unattributedTCPFlows); return }
        var found: [NetworkSpikeCaptureObservation] = []
        var labels: [String?] = []
        var position = 0
        while position < epoch.bytes.count {
            guard epoch.bytes.count - position >= 2 else { try counts.increment(\.unattributedTCPFlows); return }
            let length = Int(NetworkSpikeDNS.word(epoch.bytes, position))
            guard length >= 12, length <= NetworkSpikeDNS.maximumBytes, epoch.bytes.count - position - 2 >= length else {
                try counts.increment(\.unattributedTCPFlows); return
            }
            var matched: NetworkSpikeNonce?
            let result = NetworkSpikeCapturedPacket.messageAttributed(epoch.bytes, start: position + 2, end: position + 2 + length,
                                                                      nonces: [nonce] + trackedNonces, matchDomains: matchDomains,
                                                                      destination: destination, matched: &matched)
            // A rejected header (response, opcode, question count) is not a
            // readable question, so it cannot establish non-matching attribution.
            guard result != .uninspectable, result != .unrelated else { try counts.increment(\.unattributedTCPFlows); return }
            found.append(result)
            labels.append(matched?.label)
            position += 2 + length
        }
        // Counted only once the whole epoch is attributable.
        for (result, label) in zip(found, labels) {
            if let label, result == .matchedUDP || result == .matchedUDPElsewhere {
                var entry = matchedByLabel[label] ?? (0, 0)
                if result == .matchedUDP { entry.fixture &+= 1 } else { entry.other &+= 1 }
                matchedByLabel[label] = entry
                if destination == NetworkSpikeCapturedPacket.readinessServer { readinessServerByLabel[label, default: 0] &+= 1 }
            }
            switch result {
            case .matchedUDP: try counts.increment(\.matchedPhysicalTCPQueries)
            case .matchedUDPElsewhere:
                try counts.increment(\.matchedPhysicalTCPQueries); try counts.increment(\.matchedElsewherePhysicalTCPQueries)
            case .controlUDP: try counts.increment(\.controlPhysicalTCPQueries)
            default: try counts.increment(\.otherPhysicalTCPQueries)
            }
        }
    }
}

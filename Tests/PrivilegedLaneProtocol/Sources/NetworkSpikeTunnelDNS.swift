import Foundation

public enum NetworkSpikePacketIgnore: String, Codable, CaseIterable, Hashable, Sendable {
    case size, family, ipHeader, checksum, fragmented, transport, destination, dnsQuestion, unrelated
    /// A valid DNS-SD domain-enumeration PTR query without the lookup nonce.
    /// macOS sends these to newly published resolvers; counted, never
    /// answered, and not critical.
    case serviceDiscovery
}

/// Why a DNS question aimed at the fixture was refused. Diagnostics only: the
/// strict parser and the critical-reject rule are unchanged.
public struct NetworkSpikeQuestionReject: Codable, Hashable, Sendable {
    public enum Reason: String, Codable, CaseIterable, Sendable {
        case header, question, compression, label, underscoreLabel, size, trailing, opt, other
    }
    /// From a tolerant walk of the question; never the name itself.
    public enum QueryType: String, Codable, CaseIterable, Sendable { case a, aaaa, soa, ptr, svcb, https, other, unreadable }
    public let reason: Reason
    public let queryType: QueryType
    /// A byte-substring heuristic: whether the case's nonce label appears
    /// anywhere in the question bytes. Not parsed-question attribution.
    public let carriesNonce: Bool
    /// An allowlisted name class from a strict parse, or nil when the
    /// question matches none. Never the name itself.
    public enum NameClass: String, Codable, CaseIterable, Sendable {
        /// Exactly `_dns.resolver.arpa.` IN SVCB (`NetworkSpikeDNS.isResolverDiscovery`).
        case ddr
    }
    public let nameClass: NameClass?
    public init(reason: Reason, queryType: QueryType, carriesNonce: Bool, nameClass: NameClass? = nil) {
        self.reason = reason; self.queryType = queryType; self.carriesNonce = carriesNonce; self.nameClass = nameClass
    }
}

public struct NetworkSpikePacketObservation: Equatable, Sendable {
    public let result: NetworkSpikeTunnelDNSResult
    public let targetsFixture: Bool
    public let questionReject: NetworkSpikeQuestionReject?
    public init(result: NetworkSpikeTunnelDNSResult, targetsFixture: Bool, questionReject: NetworkSpikeQuestionReject? = nil) {
        self.result = result; self.targetsFixture = targetsFixture
        self.questionReject = result == .ignored(.dnsQuestion) ? questionReject : nil
    }
}

/// One bucket of fixture-targeted question rejects.
public struct NetworkSpikeQuestionRejectCount: Codable, Equatable, Sendable {
    public let reject: NetworkSpikeQuestionReject
    public let count: UInt32
}

/// Count every rejection without retaining any packet payload. Critical
/// rejections matter only when the fixed destination address was readable
/// and matched the fixture, so unrelated utun traffic cannot invalidate it.
public struct NetworkSpikeFixtureCounts: Codable, Equatable, Sendable {
    public private(set) var ignored: [NetworkSpikePacketIgnore: UInt32] = Dictionary(
        uniqueKeysWithValues: NetworkSpikePacketIgnore.allCases.map { ($0, 0) })
    public private(set) var criticalFixtureRejects: UInt32 = 0
    public private(set) var udpQueries: UInt32 = 0
    public private(set) var tcpSYNs: UInt32 = 0
    /// Bounded breakdown of fixture-targeted `dnsQuestion` rejects; buckets
    /// beyond the limit go to `questionRejectOverflow`.
    public private(set) var questionRejects: [NetworkSpikeQuestionReject: UInt32] = [:]
    public private(set) var questionRejectOverflow: UInt32 = 0
    /// The fixture TCP engine's counters, when the case ran one. Nil means TCP
    /// exchanges were not measured (the engine was absent, as in every record
    /// before it existed), never zero.
    public private(set) var tcp: NetworkSpikeTCPCounts?
    public static let maximumQuestionRejectBuckets = 16
    public var invalidatesCase: Bool { criticalFixtureRejects != 0 || tcp?.invalidatesCase == true }

    /// The engine's cumulative counters; the service replaces them as they change.
    public mutating func setTCP(_ counts: NetworkSpikeTCPCounts) { tcp = counts }

    /// SYNs that reached the owned tunnel: the UDP fixture's count plus the
    /// TCP engine's when one ran. One total for capture and attempt reporting.
    public func tunnelSYNs() throws -> UInt32 {
        let total = UInt64(tcpSYNs) + UInt64(tcp?.syns ?? 0)
        guard total <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
        return UInt32(total)
    }

    public init() {}

    public mutating func account(_ observation: NetworkSpikePacketObservation) throws {
        func increment(_ value: UInt32) throws -> UInt32 {
            guard value < NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }
            return value + 1
        }
        var next = self
        switch observation.result {
        case .ignored(let reason):
            next.ignored[reason] = try increment(next.ignored[reason] ?? 0)
            if observation.targetsFixture && [.checksum, .ipHeader, .fragmented, .dnsQuestion, .transport].contains(reason) {
                next.criticalFixtureRejects = try increment(next.criticalFixtureRejects)
                if reason == .dnsQuestion, let reject = observation.questionReject {
                    if next.questionRejects[reject] != nil || next.questionRejects.count < Self.maximumQuestionRejectBuckets {
                        next.questionRejects[reject] = try increment(next.questionRejects[reject] ?? 0)
                    } else { next.questionRejectOverflow = try increment(next.questionRejectOverflow) }
                }
            }
        case .udpQuery: next.udpQueries = try increment(next.udpQueries)
        case .tcpSYN: next.tcpSYNs = try increment(next.tcpSYNs)
        }
        self = next
    }

    public func delta(from before: Self) throws -> Self {
        func subtract(_ after: UInt32, _ old: UInt32) throws -> UInt32 {
            guard after >= old else { throw NetworkSpikeValidationError.count }; return after - old
        }
        var result = Self()
        for reason in NetworkSpikePacketIgnore.allCases { result.ignored[reason] = try subtract(ignored[reason] ?? 0, before.ignored[reason] ?? 0) }
        result.udpQueries = try subtract(udpQueries, before.udpQueries)
        result.tcpSYNs = try subtract(tcpSYNs, before.tcpSYNs)
        result.criticalFixtureRejects = try subtract(criticalFixtureRejects, before.criticalFixtureRejects)
        for (reject, value) in questionRejects {
            let delta = try subtract(value, before.questionRejects[reject] ?? 0)
            if delta > 0 { result.questionRejects[reject] = delta }
        }
        guard before.questionRejects.keys.allSatisfy({ questionRejects[$0] != nil }) else { throw NetworkSpikeValidationError.count }
        result.questionRejectOverflow = try subtract(questionRejectOverflow, before.questionRejectOverflow)
        switch (tcp, before.tcp) {
        case (nil, nil): break
        case (let after?, let old?): result.tcp = try after.delta(from: old)
        default: throw NetworkSpikeValidationError.count
        }
        return result
    }
    public func adding(_ other: Self) throws -> Self {
        func sum(_ a: UInt32, _ b: UInt32) throws -> UInt32 {
            guard UInt64(a) + UInt64(b) <= NetworkSpikeCaptureCounts.maximumCount else { throw NetworkSpikeValidationError.count }; return a + b
        }
        var result = self
        for reason in NetworkSpikePacketIgnore.allCases { result.ignored[reason] = try sum(ignored[reason] ?? 0, other.ignored[reason] ?? 0) }
        result.udpQueries = try sum(udpQueries, other.udpQueries)
        result.tcpSYNs = try sum(tcpSYNs, other.tcpSYNs)
        result.criticalFixtureRejects = try sum(criticalFixtureRejects, other.criticalFixtureRejects)
        result.questionRejectOverflow = try sum(questionRejectOverflow, other.questionRejectOverflow)
        // Absent engines contribute nothing; the sum stays nil only if none ran.
        if let extra = other.tcp { result.tcp = try (tcp ?? NetworkSpikeTCPCounts()).adding(extra) }
        for (reject, value) in other.questionRejects {
            if result.questionRejects[reject] != nil || result.questionRejects.count < Self.maximumQuestionRejectBuckets {
                result.questionRejects[reject] = try sum(result.questionRejects[reject] ?? 0, value)
            } else { result.questionRejectOverflow = try sum(result.questionRejectOverflow, value) }
        }
        return result
    }

    private enum CodingKeys: String, CodingKey { case ignored, criticalFixtureRejects, udpQueries, tcpSYNs, questionRejects, questionRejectOverflow, tcp }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let raw = try c.decode([String: UInt32].self, forKey: .ignored)
        for (key, value) in raw {
            guard let reason = NetworkSpikePacketIgnore(rawValue: key), value <= NetworkSpikeCaptureCounts.maximumCount else {
                throw NetworkSpikeValidationError.count
            }
            ignored[reason] = value
        }
        criticalFixtureRejects = try c.decode(UInt32.self, forKey: .criticalFixtureRejects)
        udpQueries = try c.decode(UInt32.self, forKey: .udpQueries)
        tcpSYNs = try c.decode(UInt32.self, forKey: .tcpSYNs)
        let buckets = try c.decodeIfPresent([NetworkSpikeQuestionRejectCount].self, forKey: .questionRejects) ?? []
        questionRejectOverflow = try c.decodeIfPresent(UInt32.self, forKey: .questionRejectOverflow) ?? 0
        // Additive and optional, like questionRejects: schema version 1 records
        // without it decode with TCP unmeasured.
        tcp = try c.decodeIfPresent(NetworkSpikeTCPCounts.self, forKey: .tcp)
        guard buckets.count <= Self.maximumQuestionRejectBuckets, buckets.allSatisfy({ $0.count > 0 }),
              Set(buckets.map(\.reject)).count == buckets.count else { throw NetworkSpikeValidationError.count }
        questionRejects = Dictionary(uniqueKeysWithValues: buckets.map { ($0.reject, $0.count) })
        let rejectTotal = buckets.reduce(UInt64(questionRejectOverflow)) { $0 + UInt64($1.count) }
        guard rejectTotal <= UInt64(criticalFixtureRejects), rejectTotal <= UInt64(ignored[.dnsQuestion] ?? 0) else {
            throw NetworkSpikeValidationError.count
        }
        let criticalTotal = [NetworkSpikePacketIgnore.checksum, .ipHeader, .fragmented, .dnsQuestion, .transport].reduce(UInt32(0)) { $0 + (ignored[$1] ?? 0) }
        guard [criticalFixtureRejects, udpQueries, tcpSYNs].allSatisfy({ $0 <= NetworkSpikeCaptureCounts.maximumCount }),
              criticalFixtureRejects <= criticalTotal else { throw NetworkSpikeValidationError.count }
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        // Emit zeroes too, so every ignore reason is visible in a case report.
        try c.encode(Dictionary(uniqueKeysWithValues: NetworkSpikePacketIgnore.allCases.map { ($0.rawValue, ignored[$0] ?? 0) }), forKey: .ignored)
        try c.encode(criticalFixtureRejects, forKey: .criticalFixtureRejects)
        try c.encode(udpQueries, forKey: .udpQueries)
        try c.encode(tcpSYNs, forKey: .tcpSYNs)
        if !questionRejects.isEmpty {
            let sorted = questionRejects.map { NetworkSpikeQuestionRejectCount(reject: $0.key, count: $0.value) }.sorted {
                ($0.reject.reason.rawValue, $0.reject.queryType.rawValue, $0.reject.carriesNonce ? 1 : 0, $0.reject.nameClass?.rawValue ?? "")
                    < ($1.reject.reason.rawValue, $1.reject.queryType.rawValue, $1.reject.carriesNonce ? 1 : 0, $1.reject.nameClass?.rawValue ?? "")
            }
            try c.encode(sorted, forKey: .questionRejects)
        }
        if questionRejectOverflow > 0 { try c.encode(questionRejectOverflow, forKey: .questionRejectOverflow) }
        try c.encodeIfPresent(tcp, forKey: .tcp)
    }
}

public enum NetworkSpikeTunnelDNSResult: Equatable, Sendable {
    case ignored(NetworkSpikePacketIgnore)
    case udpQuery(type: UInt16, response: Data?)
    case tcpSYN
}

/// Pure utun packet fixture: a four-byte network-order Darwin address family
/// followed by IP. Only configured documentation server destinations are
/// accepted. UDP responses reverse endpoints; TCP SYNs are observed, never
/// answered. No TCP state, reassembly, socket or root operation exists here.
public struct NetworkSpikeTunnelDNS: Sendable {
    public static let maximumPacketBytes = 2_048
    public let nonce: NetworkSpikeNonce
    public let zone: NetworkSpikeDNSZone
    public let server: NetworkSpikeDNSServer
    public let mode: NetworkSpikeDNSMode

    /// One descriptor has one reader. Dispatch by fixed destination before
    /// parsing, so a second silent endpoint cannot race the first responder.
    public static func observe(_ packet: Data, fixtures: [Self]) -> NetworkSpikePacketObservation {
        for fixture in fixtures {
            let observation = fixture.observe(packet)
            if observation.targetsFixture { return observation }
        }
        return fixtures.first?.observe(packet) ?? .init(result: .ignored(.destination), targetsFixture: false)
    }

    public init(nonce: NetworkSpikeNonce, zone: NetworkSpikeDNSZone, server: NetworkSpikeDNSServer, mode: NetworkSpikeDNSMode) {
        self.nonce = nonce
        self.zone = zone
        self.server = server
        self.mode = mode
    }

    public func observe(_ packet: Data) -> NetworkSpikePacketObservation {
        // Destination recognition is separate from checksum/header validation.
        // A bad checksum on a real fixture packet must never look like silence.
        let prefix = Array(packet.prefix(44))
        let targets: Bool
        if prefix.count >= 24, prefix.prefix(4).elementsEqual([0, 0, 0, 2]) {
            targets = Array(prefix[20..<24]) == server.ipv4
        } else if prefix.count >= 44, prefix.prefix(4).elementsEqual([0, 0, 0, 30]) {
            targets = Array(prefix[28..<44]) == server.ipv6
        } else { targets = false }
        let (result, reject) = receiveDetailed(packet)
        return NetworkSpikePacketObservation(result: result, targetsFixture: targets, questionReject: reject)
    }

    public func receive(_ packet: Data) -> NetworkSpikeTunnelDNSResult { receiveDetailed(packet).0 }

    private func receiveDetailed(_ packet: Data) -> (NetworkSpikeTunnelDNSResult, NetworkSpikeQuestionReject?) {
        let result = receiveStrict(packet)
        guard result == .ignored(.dnsQuestion), let payload = Self.udpPayload(packet) else { return (result, nil) }
        return (result, NetworkSpikeDNS.questionReject(payload, nonce: nonce))
    }

    /// The UDP payload of an already-validated IPv4/IPv6 packet, for diagnostics.
    private static func udpPayload(_ packet: Data) -> Data? {
        let b = Array(packet.dropFirst(4))
        let tag = Array(packet.prefix(4))
        let offset: Int
        if tag == [0, 0, 0, 2], b.count >= 20 { offset = Int(b[0] & 15) * 4 }
        else if tag == [0, 0, 0, 30], b.count >= 40 { offset = 40 }
        else { return nil }
        guard offset + 8 <= b.count else { return nil }
        return Data(b[(offset + 8)...])
    }

    private func receiveStrict(_ packet: Data) -> NetworkSpikeTunnelDNSResult {
        guard packet.count <= Self.maximumPacketBytes, packet.count >= 4 else { return .ignored(.size) }
        let b = Array(packet.dropFirst(4))
        let tag = Array(packet.prefix(4))
        let ipv6: Bool
        let protocolNumber: UInt8
        let transportOffset: Int
        let source: [UInt8]
        let destination: [UInt8]
        if tag == [0, 0, 0, 2] {
            ipv6 = false
            guard b.count >= 20, b[0] >> 4 == 4 else { return .ignored(.ipHeader) }
            transportOffset = Int(b[0] & 15) * 4
            guard transportOffset >= 20, transportOffset <= b.count,
                  Int(NetworkSpikeDNS.word(b, 2)) == b.count else { return .ignored(.ipHeader) }
            guard Self.checksum(Array(b[..<transportOffset])) == 0 else { return .ignored(.checksum) }
            guard NetworkSpikeDNS.word(b, 6) & 0x3fff == 0 else { return .ignored(.fragmented) }
            source = Array(b[12..<16]); destination = Array(b[16..<20])
            protocolNumber = b[9]
        } else if tag == [0, 0, 0, 30] {
            ipv6 = true
            guard b.count >= 40, b[0] >> 4 == 6,
                  Int(NetworkSpikeDNS.word(b, 4)) == b.count - 40 else { return .ignored(.ipHeader) }
            source = Array(b[8..<24]); destination = Array(b[24..<40])
            // Ordinary fixture packets have no extension headers. Unsupported
            // extension/fragment chains are refused rather than misparsed.
            guard b[6] == 6 || b[6] == 17 else { return .ignored(b[6] == 44 ? .fragmented : .transport) }
            protocolNumber = b[6]
            transportOffset = 40
        } else { return .ignored(.family) }
        guard destination == (ipv6 ? server.ipv6 : server.ipv4) else { return .ignored(.destination) }
        let transport = Array(b[transportOffset...])
        guard transport.count >= 8, NetworkSpikeDNS.word(transport, 2) == 53 else { return .ignored(.transport) }
        if protocolNumber == 6 {
            guard transport.count >= 20 else { return .ignored(.transport) }
            let headerLength = Int(transport[12] >> 4) * 4
            guard headerLength >= 20, headerLength <= transport.count else { return .ignored(.transport) }
            guard Self.checksum(Self.pseudoHeader(source, destination, protocolNumber, transport.count, ipv6) + transport) == 0 else {
                return .ignored(.checksum)
            }
            // SYN without ACK/RST/FIN. ECN negotiation bits may be present.
            return transport[13] & 0x17 == 2 ? .tcpSYN : .ignored(.transport)
        }
        guard protocolNumber == 17, Int(NetworkSpikeDNS.word(transport, 4)) == transport.count else { return .ignored(.transport) }
        let udpChecksum = NetworkSpikeDNS.word(transport, 6)
        guard (!ipv6 && udpChecksum == 0) || (udpChecksum != 0
            && Self.checksum(Self.pseudoHeader(source, destination, protocolNumber, transport.count, ipv6) + transport) == 0)
        else { return .ignored(.checksum) }
        let payload = Data(transport.dropFirst(8))
        guard let question = try? NetworkSpikeDNS.question(payload) else {
            return NetworkSpikeDNS.isServiceDiscovery(payload, excluding: nonce) ? .ignored(.serviceDiscovery) : .ignored(.dnsQuestion)
        }
        guard question.matches(nonce: nonce, zone: zone) else { return .ignored(.unrelated) }
        let answer = NetworkSpikeDNS.response(to: question, mode: mode, nonce: nonce, zone: zone, server: server)
        let response = answer.map { Self.reply($0, sourcePort: NetworkSpikeDNS.word(transport, 0),
            source: destination, destination: source, ipv6: ipv6) }
        return .udpQuery(type: question.type, response: response)
    }

    private static func reply(_ dns: Data, sourcePort: UInt16, source: [UInt8], destination: [UInt8], ipv6: Bool) -> Data {
        let length = 8 + dns.count
        var udp = NetworkSpikeDNS.bytes(53) + NetworkSpikeDNS.bytes(sourcePort)
            + NetworkSpikeDNS.bytes(UInt16(length)) + [0, 0] + Array(dns)
        let sum = checksum(pseudoHeader(source, destination, 17, length, ipv6) + udp)
        udp.replaceSubrange(6..<8, with: NetworkSpikeDNS.bytes(sum == 0 ? 0xffff : sum))
        if ipv6 {
            let header: [UInt8] = [0x60, 0, 0, 0] + NetworkSpikeDNS.bytes(UInt16(length)) + [17, 64] + source + destination
            return Data([0, 0, 0, 30] + header + udp)
        }
        var header: [UInt8] = [0x45, 0] + NetworkSpikeDNS.bytes(UInt16(20 + length))
            + [0, 0, 0, 0, 64, 17, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: NetworkSpikeDNS.bytes(checksum(header)))
        return Data([0, 0, 0, 2] + header + udp)
    }

    static func pseudoHeader(_ source: [UInt8], _ destination: [UInt8], _ proto: UInt8, _ count: Int, _ ipv6: Bool) -> [UInt8] {
        let length = NetworkSpikeDNS.bytes(UInt16(count))
        return source + destination + (ipv6 ? [0, 0] + length + [0, 0, 0, proto] : [0, proto] + length)
    }

    static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1]); i += 2
        }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }
}

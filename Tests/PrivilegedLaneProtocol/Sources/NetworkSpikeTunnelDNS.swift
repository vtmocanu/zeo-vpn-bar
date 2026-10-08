import Foundation

public enum NetworkSpikePacketIgnore: String, Codable, CaseIterable, Hashable, Sendable {
    case size, family, ipHeader, checksum, fragmented, transport, destination, dnsQuestion, unrelated
}

public struct NetworkSpikePacketObservation: Equatable, Sendable {
    public let result: NetworkSpikeTunnelDNSResult
    public let targetsFixture: Bool
    public init(result: NetworkSpikeTunnelDNSResult, targetsFixture: Bool) {
        self.result = result; self.targetsFixture = targetsFixture
    }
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
    public var invalidatesCase: Bool { criticalFixtureRejects != 0 }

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
        return result
    }

    private enum CodingKeys: String, CodingKey { case ignored, criticalFixtureRejects, udpQueries, tcpSYNs }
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
        return NetworkSpikePacketObservation(result: receive(packet), targetsFixture: targets)
    }

    public func receive(_ packet: Data) -> NetworkSpikeTunnelDNSResult {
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
        guard let question = try? NetworkSpikeDNS.question(Data(transport.dropFirst(8))) else { return .ignored(.dnsQuestion) }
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

    private static func pseudoHeader(_ source: [UInt8], _ destination: [UInt8], _ proto: UInt8, _ count: Int, _ ipv6: Bool) -> [UInt8] {
        let length = NetworkSpikeDNS.bytes(UInt16(count))
        return source + destination + (ipv6 ? [0, 0] + length + [0, 0, 0, proto] : [0, proto] + length)
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt16 {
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

import Foundation

public enum NetworkSpikeCaptureLink: Int32, Sendable { case null = 0, ethernet = 1, raw = 12, loop = 108 }
/// `matchedUDPElsewhere` is a matched query whose destination is not one of
/// the fixture's server addresses; the address itself is never reported.
public enum NetworkSpikeCaptureObservation: Equatable, Sendable { case matchedUDP, matchedUDPElsewhere, controlUDP, otherUDP, tcpSYN, unrelated, uninspectable }

/// Physical capture reducer. No checksums are trusted at NIC offload points.
/// The entire uncompressed question is classified; an EDNS tail is unnecessary.
/// Match domains use label boundaries. `classify` reports TCP as SYNs only;
/// `tcp(_:link:)` and `NetworkSpikeTCPStreamReducer` read TCP streams.
public enum NetworkSpikeCapturedPacket {
    private static let fixtureServers: Set<[UInt8]> = [
        NetworkSpikeDNSServer.first.ipv4, NetworkSpikeDNSServer.second.ipv4, NetworkSpikeDNSServer.first.ipv6, NetworkSpikeDNSServer.second.ipv6,
    ]
    public static func classify(_ frame: Data, link: NetworkSpikeCaptureLink, nonce: NetworkSpikeNonce, matchDomains: [String] = ["a.test"]) -> NetworkSpikeCaptureObservation {
        classify(frame, link: link, nonces: [nonce], matchDomains: matchDomains)
    }

    /// As above, matching a question whose first label is any of `nonces`.
    public static func classify(_ frame: Data, link: NetworkSpikeCaptureLink, nonces: [NetworkSpikeNonce],
                                matchDomains: [String] = ["a.test"]) -> NetworkSpikeCaptureObservation {
        classifyAttributed(frame, link: link, nonces: nonces, matchDomains: matchDomains).observation
    }

    /// As above, also naming the nonce whose question matched (matched or
    /// control results only), so an exposure can be attributed in memory.
    public static func classifyAttributed(_ frame: Data, link: NetworkSpikeCaptureLink, nonces: [NetworkSpikeNonce],
                                          matchDomains: [String] = ["a.test"])
        -> (observation: NetworkSpikeCaptureObservation, nonce: NetworkSpikeNonce?) {
        let result = classifyQuestion(frame, link: link, nonces: nonces, matchDomains: matchDomains)
        return (result.observation, result.nonce)
    }

    /// As above, also the question's QTYPE whenever the whole question was
    /// read (nil for an unreadable or rejected header).
    public static func classifyQuestion(_ frame: Data, link: NetworkSpikeCaptureLink, nonces: [NetworkSpikeNonce],
                                        matchDomains: [String] = ["a.test"])
        -> (observation: NetworkSpikeCaptureObservation, nonce: NetworkSpikeNonce?, questionType: UInt16?) {
        guard frame.count <= 2_048 else { return (.uninspectable, nil, nil) }
        let b = Array(frame)
        let version: UInt8
        var offset: Int
        switch network(b, link: link) {
        case .unrelated: return (.unrelated, nil, nil)
        case .uninspectable: return (.uninspectable, nil, nil)
        case .ip(let start, let ipVersion): offset = start; version = ipVersion
        }
        var proto: UInt8
        var destination: [UInt8] = []
        let declaredEnd: Int
        if version == 4 {
            guard b.count - offset >= 20 else { return (.uninspectable, nil, nil) }
            let length = Int(b[offset] & 15) * 4
            let total = Int(NetworkSpikeDNS.word(b, offset + 2))
            guard length >= 20, total >= length, length <= b.count - offset else { return (.uninspectable, nil, nil) }
            guard NetworkSpikeDNS.word(b, offset + 6) & 0x3fff == 0 else { return (.uninspectable, nil, nil) }
            proto = b[offset + 9]; declaredEnd = offset + total
            destination = Array(b[(offset + 16)..<(offset + 20)]); offset += length
        } else if version == 6 {
            guard b.count - offset >= 40 else { return (.uninspectable, nil, nil) }
            declaredEnd = offset + 40 + Int(NetworkSpikeDNS.word(b, offset + 4))
            proto = b[offset + 6]; destination = Array(b[(offset + 24)..<(offset + 40)]); offset += 40
            var headers = 0
            while [UInt8(0), 43, 44, 60].contains(proto) {
                guard headers < 4, b.count - offset >= 8, declaredEnd - offset >= 8 else { return (.uninspectable, nil, nil) }
                let length: Int
                if proto == 44 {
                    guard NetworkSpikeDNS.word(b, offset + 2) & 0xfff9 == 0 else { return (.uninspectable, nil, nil) }
                    length = 8
                } else { length = (Int(b[offset + 1]) + 1) * 8 }
                guard length <= b.count - offset, length <= declaredEnd - offset else { return (.uninspectable, nil, nil) }
                proto = b[offset]; offset += length; headers += 1
            }
        } else { return (.uninspectable, nil, nil) }
        guard proto == 6 || proto == 17 else { return (.unrelated, nil, nil) }
        let availableEnd = min(b.count, declaredEnd)
        guard availableEnd - offset >= 4 else { return (.uninspectable, nil, nil) }
        guard NetworkSpikeDNS.word(b, offset + 2) == 53 else { return (.unrelated, nil, nil) }
        if proto == 6 {
            guard availableEnd - offset >= 20, b[offset + 12] >> 4 >= 5 else { return (.uninspectable, nil, nil) }
            return (b[offset + 13] & 2 != 0 ? .tcpSYN : .unrelated, nil, nil)
        }
        guard availableEnd - offset >= 8 else { return (.uninspectable, nil, nil) }
        let udpLength = Int(NetworkSpikeDNS.word(b, offset + 4))
        guard udpLength >= 8 + 12, udpLength <= declaredEnd - offset else { return (.uninspectable, nil, nil) }
        offset += 8
        let dnsEnd = min(availableEnd, offset + udpLength - 8)
        var matched: NetworkSpikeNonce?
        var questionType: UInt16?
        let observation = messageAttributed(b, start: offset, end: dnsEnd, nonces: nonces, matchDomains: matchDomains,
                                            destination: destination, matched: &matched, questionType: &questionType)
        return (observation, matched, questionType)
    }

    /// Measurement 18's fixture server, classed apart from the older ones.
    public static let readinessServer: [UInt8] = [192, 0, 2, 53]
    /// Measurement 18's clock-marker destination: a documentation address
    /// nothing answers, reached over the physical interface.
    public static let markerDestination: [UInt8] = [203, 0, 113, 56]

    /// The frame's IP destination address, nil when the frame has no
    /// readable IP header.
    public static func ipDestination(_ frame: Data, link: NetworkSpikeCaptureLink) -> [UInt8]? {
        let b = Array(frame)
        guard case .ip(let offset, let version) = network(b, link: link) else { return nil }
        switch version {
        case 4: return b.count - offset >= 20 ? Array(b[(offset + 16)..<(offset + 20)]) : nil
        case 6: return b.count - offset >= 40 ? Array(b[(offset + 24)..<(offset + 40)]) : nil
        default: return nil
        }
    }

    enum Network: Equatable { case ip(offset: Int, version: UInt8), unrelated, uninspectable }

    /// Locates the IP header after the link header and checks its version
    /// against the link's family.
    static func network(_ b: [UInt8], link: NetworkSpikeCaptureLink) -> Network {
        var offset: Int
        var expectedVersion: UInt8?
        switch link {
        case .raw: offset = 0
        case .null, .loop:
            guard b.count >= 4 else { return .uninspectable }
            let tag: UInt32 = link == .null
                ? UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24
                : UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3])
            guard tag == 2 || tag == 30 else { return .uninspectable }
            expectedVersion = tag == 2 ? 4 : 6
            offset = 4
        case .ethernet:
            guard b.count >= 14 else { return .uninspectable }
            var type = NetworkSpikeDNS.word(b, 12)
            offset = 14
            var tags = 0
            while type == 0x8100 || type == 0x88a8 {
                guard tags < 2, b.count - offset >= 4 else { return .uninspectable }
                type = NetworkSpikeDNS.word(b, offset + 2); offset += 4; tags += 1
            }
            guard type == 0x0800 || type == 0x86dd else { return .unrelated }
            expectedVersion = type == 0x0800 ? 4 : 6
        }
        guard offset < b.count else { return .uninspectable }
        let version = b[offset] >> 4
        guard expectedVersion == nil || expectedVersion == version else { return .uninspectable }
        return .ip(offset: offset, version: version)
    }

    /// Classifies one DNS message's question by its wire labels: matched
    /// (nonce first label and a match domain at a label boundary), the
    /// control name, or other. The UDP and TCP reducers share it.
    static func message(_ b: [UInt8], start: Int, end dnsEnd: Int, nonce: NetworkSpikeNonce, matchDomains: [String],
                        destination: [UInt8]) -> NetworkSpikeCaptureObservation {
        message(b, start: start, end: dnsEnd, nonces: [nonce], matchDomains: matchDomains, destination: destination)
    }

    static func message(_ b: [UInt8], start: Int, end dnsEnd: Int, nonces: [NetworkSpikeNonce], matchDomains: [String],
                        destination: [UInt8]) -> NetworkSpikeCaptureObservation {
        var matched: NetworkSpikeNonce?
        return messageAttributed(b, start: start, end: dnsEnd, nonces: nonces, matchDomains: matchDomains, destination: destination,
                                 matched: &matched)
    }

    /// `matched` names the nonce for a matched or control result.
    static func messageAttributed(_ b: [UInt8], start: Int, end dnsEnd: Int, nonces: [NetworkSpikeNonce], matchDomains: [String],
                                  destination: [UInt8], matched: inout NetworkSpikeNonce?) -> NetworkSpikeCaptureObservation {
        var questionType: UInt16?
        return messageAttributed(b, start: start, end: dnsEnd, nonces: nonces, matchDomains: matchDomains, destination: destination,
                                 matched: &matched, questionType: &questionType)
    }

    /// As above; `questionType` is the QTYPE once the whole question was read.
    static func messageAttributed(_ b: [UInt8], start: Int, end dnsEnd: Int, nonces: [NetworkSpikeNonce], matchDomains: [String],
                                  destination: [UInt8], matched: inout NetworkSpikeNonce?,
                                  questionType: inout UInt16?) -> NetworkSpikeCaptureObservation {
        let offset = start
        guard dnsEnd - offset >= 12 else { return .uninspectable }
        guard NetworkSpikeDNS.word(b, offset + 2) & 0xf800 == 0,
              NetworkSpikeDNS.word(b, offset + 4) == 1 else { return .unrelated }
        let question = offset + 12
        guard question < dnsEnd else { return .uninspectable }
        var cursor = question
        var labels: [String] = []
        while true {
            guard cursor < dnsEnd else { return .uninspectable }
            let length = Int(b[cursor]); cursor += 1
            if length == 0 {
                guard cursor - question <= 255 else { return .uninspectable }; break
            }
            guard length <= 63, cursor + length <= dnsEnd, cursor - question <= 255 else { return .uninspectable }
            let label = b[cursor..<(cursor + length)].map { (65...90).contains($0) ? $0 + 32 : $0 }
            guard label.allSatisfy({ $0 >= 33 && $0 <= 126 }) else { return .otherUDP }
            labels.append(String(decoding: label, as: UTF8.self)); cursor += length
        }
        guard cursor + 4 <= dnsEnd else { return .uninspectable }
        questionType = NetworkSpikeDNS.word(b, cursor)
        guard let first = labels.first, let nonce = nonces.first(where: { $0.label == first }) else { return .otherUDP }
        // Compare wire labels, never joined text: a dot octet within a
        // label must not forge a DNS domain boundary.
        if labels == [nonce.label, "unmatched", "a", "test"] { matched = nonce; return .controlUDP }
        let inDomain = matchDomains.contains(where: { domain in
            let suffix = domain.lowercased().split(separator: ".").map(String.init)
            return suffix.isEmpty || (labels.count >= suffix.count && labels.suffix(suffix.count).elementsEqual(suffix))
        })
        guard inDomain else { return .otherUDP }
        matched = nonce
        return fixtureServers.contains(destination) ? .matchedUDP : .matchedUDPElsewhere
    }
}

import Foundation
import PrivilegedLaneProtocol

/// Answers one kind of DNS query from inside a slot's tunnel: an A, IN
/// question for exactly `n<16 hex>.<slot domain>` (the shared parser
/// lowercases labels, so the nonce and its receipt are lowercase), sent over UDP
/// from the slot's client address to its pushed server on port 53. The
/// answer is the slot's fixed documentation address with TTL 0. The same
/// question for AAAA gets an authoritative empty answer: the name has no
/// IPv6 address, and a client that asks for both (`dscacheutil`) otherwise
/// waits 30 s for that reply before it asks for A. Every other packet is
/// ignored with a reason and never answered. Pure: no socket, no
/// state; the caller frames the reply and bounds how many it sends.
public enum LiveDNSResponder {
    public enum Ignored: String, Sendable, Equatable, CaseIterable {
        case size, ipHeader, checksum, fragmented, transport, source, destination, port, question, name, type
    }

    public enum Outcome: Sendable, Equatable {
        /// The reply as a raw IPv4 packet, and the query's nonce label.
        case answered(reply: [UInt8], nonce: String)
        /// The empty AAAA reply. It is no receipt: only the A answer is.
        case empty(reply: [UInt8])
        case ignored(Ignored)
    }

    /// The largest packet looked at: a 20-byte IPv4 header, 8 bytes of UDP
    /// and the strict parser's DNS maximum.
    public static let maximumPacketBytes = 20 + 8 + NetworkSpikeDNS.maximumBytes

    public static func answer(_ packet: [UInt8], client: [UInt8], dns: LiveSlotDNS) -> Outcome {
        guard packet.count <= maximumPacketBytes else { return .ignored(.size) }
        guard packet.count >= 20, packet[0] == 0x45, Int(word(packet, 2)) == packet.count else { return .ignored(.ipHeader) }
        guard checksum(Array(packet[..<20])) == 0 else { return .ignored(.checksum) }
        guard word(packet, 6) & 0x3fff == 0 else { return .ignored(.fragmented) }
        guard packet[9] == 17 else { return .ignored(.transport) }
        let source = Array(packet[12..<16]), destination = Array(packet[16..<20])
        guard source == client else { return .ignored(.source) }
        guard let server = address(dns.server), destination == server else { return .ignored(.destination) }
        let udp = Array(packet[20...])
        guard udp.count >= 8, Int(word(udp, 4)) == udp.count else { return .ignored(.transport) }
        guard word(udp, 2) == 53 else { return .ignored(.port) }
        guard word(udp, 6) == 0 || checksum(pseudoHeader(source, destination, udp.count) + udp) == 0 else {
            return .ignored(.checksum)
        }
        guard let question = try? NetworkSpikeDNS.question(Data(udp[8...])) else { return .ignored(.question) }
        let domain = dns.domain.split(separator: ".").map(String.init)
        guard question.labels.count == domain.count + 1, question.labels.dropFirst().elementsEqual(domain),
              let nonce = question.labels.first, isNonce(nonce) else { return .ignored(.name) }
        func wrapped(_ reply: [UInt8]) -> [UInt8] {
            ipv4UDP(reply, source: destination, destination: source, sourcePort: 53, destinationPort: word(udp, 0))
        }
        if question.type == 28 { return .empty(reply: wrapped(emptyReply(question, domain: dns.domain))) }
        guard question.type == 1 else { return .ignored(.type) }
        guard let answer = address(dns.answer) else { return .ignored(.destination) }
        return .answered(reply: wrapped(dnsReply(question, address: answer)), nonce: nonce)
    }

    /// `n` and 16 lowercase hexadecimal digits (after the parser lowercased
    /// the label): the only name part a receipt may carry.
    public static func isNonce(_ label: String) -> Bool {
        let bytes = Array(label.utf8)
        return bytes.count == 17 && bytes[0] == UInt8(ascii: "n")
            && bytes.dropFirst().allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Authoritative, recursion-desired and checking-disabled copied, one A
    /// record pointing back at the question name.
    static func dnsReply(_ question: NetworkSpikeDNSQuestion, address: [UInt8]) -> [UInt8] {
        let record: [UInt8] = [0xc0, 0x0c] + bytes(1) + bytes(1) + [0, 0, 0, 0] + bytes(4) + address
        return header(question, answers: 1, authorities: 0) + Array(question.questionBytes) + record
    }

    /// The same header with no answer and the slot domain's SOA as authority.
    static func emptyReply(_ question: NetworkSpikeDNSQuestion, domain: String) -> [UInt8] {
        header(question, answers: 0, authorities: 1) + Array(question.questionBytes) + NetworkSpikeDNS.soa(name: domain)
    }

    /// The slot domain's SOA record as the answer.
    static func startOfAuthorityReply(_ question: NetworkSpikeDNSQuestion, domain: String) -> [UInt8] {
        header(question, answers: 1, authorities: 0) + Array(question.questionBytes) + NetworkSpikeDNS.soa(name: domain)
    }

    /// A whole, undamaged UDP datagram from one address to another one's port.
    static func datagram(_ packet: [UInt8], from source: [UInt8], to destination: [UInt8],
                         port: UInt16) -> (payload: [UInt8], sourcePort: UInt16)? {
        guard packet.count >= 28, packet[0] == 0x45, Int(word(packet, 2)) == packet.count, checksum(Array(packet[..<20])) == 0,
              word(packet, 6) & 0x3fff == 0, packet[9] == 17, packet[12..<16].elementsEqual(source),
              packet[16..<20].elementsEqual(destination) else { return nil }
        let udp = Array(packet[20...])
        guard Int(word(udp, 4)) == udp.count, word(udp, 2) == port,
              word(udp, 6) == 0 || checksum(pseudoHeader(source, destination, udp.count) + udp) == 0 else { return nil }
        return (Array(udp[8...]), word(udp, 0))
    }

    private static func header(_ question: NetworkSpikeDNSQuestion, answers: UInt16, authorities: UInt16) -> [UInt8] {
        let flags: UInt16 = 0x8000 | 0x0400 | (question.flags & 0x0110)
        return bytes(question.id) + bytes(flags) + bytes(1) + bytes(answers) + bytes(authorities) + bytes(0)
    }

    static func ipv4UDP(_ payload: [UInt8], source: [UInt8], destination: [UInt8], sourcePort: UInt16,
                        destinationPort: UInt16) -> [UInt8] {
        let length = 8 + payload.count
        var udp = bytes(sourcePort) + bytes(destinationPort) + bytes(UInt16(length)) + [0, 0] + payload
        let sum = checksum(pseudoHeader(source, destination, length) + udp)
        udp.replaceSubrange(6..<8, with: bytes(sum == 0 ? 0xffff : sum))
        var header: [UInt8] = [0x45, 0] + bytes(UInt16(20 + length)) + [0, 0, 0, 0, 64, 17, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: bytes(checksum(header)))
        return header + udp
    }

    static func address(_ text: String) -> [UInt8]? {
        var raw = in_addr()
        guard inet_pton(AF_INET, text, &raw) == 1 else { return nil }
        return withUnsafeBytes(of: raw.s_addr) { Array($0) }
    }

    static func pseudoHeader(_ source: [UInt8], _ destination: [UInt8], _ length: Int) -> [UInt8] {
        source + destination + [0, 17] + bytes(UInt16(length))
    }

    static func checksum(_ data: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < data.count {
            sum += UInt32(data[index]) << 8 | UInt32(data[index + 1])
            index += 2
        }
        if index < data.count { sum += UInt32(data[index]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(truncatingIfNeeded: sum)
    }

    static func word(_ data: [UInt8], _ offset: Int) -> UInt16 { UInt16(data[offset]) << 8 | UInt16(data[offset + 1]) }
    static func bytes(_ value: UInt16) -> [UInt8] { [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)] }
}

import Foundation

/// One packet that left this Mac, reduced to what PRD #138's root case judges.
public struct WebsiteCheckPacket: Equatable, Sendable {
    public struct TCP: Equatable, Sendable {
        public static let fin: UInt8 = 1, syn: UInt8 = 2, rst: UInt8 = 4, ack: UInt8 = 16

        public let source: [UInt8], sourcePort: UInt16, destinationPort: UInt16
        public let flags: UInt8
        public let sequence: UInt32
        /// Bytes of data, by the packet's own lengths. The capture can hold fewer.
        public let length: Int

        public init(source: [UInt8], sourcePort: UInt16, destinationPort: UInt16, flags: UInt8, sequence: UInt32, length: Int) {
            self.source = source
            (self.sourcePort, self.destinationPort, self.flags) = (sourcePort, destinationPort, flags)
            (self.sequence, self.length) = (sequence, length)
        }

        var isStart: Bool { flags & (Self.syn | Self.ack) == Self.syn }
    }

    public enum Content: Equatable, Sendable {
        case tcp(TCP)
        /// Anything else.
        case other
    }

    /// One of the case's own names, written as in a question to a resolver.
    public enum Name: Equatable, Sendable {
        /// In a packet to port 53.
        case asked(String)
        /// In any other packet: these can be just the same bytes.
        case mentioned(String)
        /// Somebody asks for the name of one of the case's addresses.
        case backwards
    }

    /// Empty when it could not be read, or is IPv6.
    public let destination: [UInt8]
    public let content: Content
    /// Each once.
    public let names: [Name]
    /// A packet to port 53 that does not hold its question whole. A name can be in
    /// two packets, and neither shows it.
    public let isInParts: Bool

    public init(destination: [UInt8], content: Content, names: [Name] = [], isInParts: Bool = false) {
        (self.destination, self.content, self.names, self.isInParts) = (destination, content, names, isInParts)
    }
}

/// Reads what the capture's filter lets through: the case's addresses, and every
/// packet to port 53.
public struct WebsiteCheckReader: Sendable {
    public enum Reading: Equatable, Sendable {
        case packet(WebsiteCheckPacket)
        /// Somebody else's question to a resolver.
        case unrelated
        case unreadable
    }

    /// What each means where nothing shows that it is a question.
    private let names: [(name: WebsiteCheckPacket.Name, labels: [UInt8])]

    /// Every name that the case uses, controls included.
    public init(names: [String]) {
        func labels(_ name: String) -> [UInt8] { name.lowercased().split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } }
        // Backwards: each address, and its whole network.
        self.names = names.map { (.mentioned($0), labels($0)) }
            + ["100.51.198", "113.0.203", "200.2.0.192", "201.2.0.192"].map { (.backwards, labels($0 + ".in-addr.arpa")) }
    }

    /// Two documentation networks, each behind one VPN, and two addresses behind none.
    public static func isOfTheCase(_ address: [UInt8]) -> Bool {
        [[198, 51, 100], [203, 0, 113]].contains(Array(address.prefix(3))) || [[192, 0, 2, 200], [192, 0, 2, 201]].contains(address)
    }

    public func read(_ frame: [UInt8], link: NetworkSpikeCaptureLink) -> Reading {
        // Looked for first: also a packet that cannot be read can hold a name.
        let found = ownNames(in: frame)
        func reading(_ destination: [UInt8], _ content: WebsiteCheckPacket.Content, isQuestion: Bool = false, isInParts: Bool = false) -> Reading {
            let names = found.map { name -> WebsiteCheckPacket.Name in
                if isQuestion, case .mentioned(let text) = name { .asked(text) } else { name }
            }
            return .packet(WebsiteCheckPacket(destination: destination, content: content, names: names, isInParts: isInParts))
        }
        /// To a resolver, by the ports behind an IP header.
        func isQuestion(_ transport: UInt8, _ ports: Int) -> Bool {
            [6, 17].contains(transport) && frame.count >= ports + 4 && NetworkSpikeDNS.word(frame, ports + 2) == 53
        }
        // Asking the local network for an address gives it away as well.
        if link == .ethernet, frame.count >= 42, frame[12] == 8, frame[13] == 6 {
            let target = Array(frame[38..<42])
            return !found.isEmpty || Self.isOfTheCase(target) ? reading(target, .other) : .unrelated
        }
        guard case .ip(let start, let version) = NetworkSpikeCapturedPacket.network(frame, link: link) else {
            return found.isEmpty ? .unreadable : reading([], .other)
        }
        // The filter has no IPv6 address, so this is a question.
        if version == 6 {
            guard frame.count >= start + 40 else { return found.isEmpty ? .unrelated : reading([], .other) }
            let isToResolver = isQuestion(frame[start + 6], start + 40)
            let end = start + 40 + Int(NetworkSpikeDNS.word(frame, start + 4))
            let isCut = isToResolver && isInParts(frame, frame[start + 6], from: start + 40, to: end)
            return !found.isEmpty || isCut ? reading([], .other, isQuestion: isToResolver, isInParts: isCut) : .unrelated
        }
        let header = Int(frame[start] & 15) * 4
        guard header >= 20, frame.count >= start + header else { return found.isEmpty ? .unreadable : reading([], .other) }
        let destination = Array(frame[(start + 16)..<(start + 20)])
        // A later part of a packet has no ports.
        let part = NetworkSpikeDNS.word(frame, start + 6), end = start + Int(NetworkSpikeDNS.word(frame, start + 2))
        let isToResolver = part & 0x1fff == 0 && isQuestion(frame[start + 9], start + header)
        // The capture sees a later part only if its address is the case's.
        let isCut = isToResolver && (part & 0x2000 != 0 || isInParts(frame, frame[start + 9], from: start + header, to: end))
        guard !found.isEmpty || isCut || Self.isOfTheCase(destination) else { return .unrelated }
        return reading(destination, tcp(frame, start: start, header: header).map { .tcp($0) } ?? .other,
                       isQuestion: isToResolver, isInParts: isCut)
    }

    /// Whether the packet was not captured to its end or, over TCP, its data is
    /// anything else than whole messages, each with its length in front.
    private func isInParts(_ frame: [UInt8], _ transport: UInt8, from begin: Int, to end: Int) -> Bool {
        if frame.count < end { return true }
        // A length that ends before the data begins is none: a capture can show 0 there.
        guard transport == 6 else { return end < begin + 8 }
        guard frame.count > begin + 12 else { return true }
        var next = begin + Int(frame[begin + 12] >> 4) * 4
        guard end >= next else { return true }
        while next + 2 <= end { next += 2 + Int(NetworkSpikeDNS.word(frame, next)) }
        return next != end
    }

    /// Nil when it is no TCP, a part of a packet, or not whole up to its data.
    private func tcp(_ frame: [UInt8], start: Int, header: Int) -> WebsiteCheckPacket.TCP? {
        func word(_ offset: Int) -> UInt16 { NetworkSpikeDNS.word(frame, offset) }
        let begin = start + header, total = Int(word(start + 2))
        guard frame[start + 9] == 6, word(start + 6) & 0x3fff == 0, frame.count >= begin + 20 else { return nil }
        let own = Int(frame[begin + 12] >> 4) * 4
        guard own >= 20, total >= header + own else { return nil }
        return WebsiteCheckPacket.TCP(
            source: Array(frame[(start + 12)..<(start + 16)]), sourcePort: word(begin), destinationPort: word(begin + 2), flags: frame[begin + 13],
            sequence: UInt32(word(begin + 4)) << 16 | UInt32(word(begin + 6)), length: total - header - own
        )
    }

    /// Whole labels, in any case. A name in front of it or a domain behind it does
    /// not hide it.
    private func ownNames(in frame: [UInt8]) -> [WebsiteCheckPacket.Name] {
        let lowered = frame.map { (65...90).contains($0) ? $0 + 32 : $0 }
        let found = names.filter { entry in
            guard !entry.labels.isEmpty, lowered.count >= entry.labels.count else { return false }
            return (0...(lowered.count - entry.labels.count)).contains { start in
                lowered[start] == entry.labels[0] && lowered[start..<(start + entry.labels.count)].elementsEqual(entry.labels)
            }
        }.map(\.name)
        // Backwards has several entries.
        return found.enumerated().filter { !found[..<$0.offset].contains($0.element) }.map(\.element)
    }
}

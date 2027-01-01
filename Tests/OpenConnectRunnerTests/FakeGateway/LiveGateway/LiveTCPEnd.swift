/// The server's end of one TCP connection from inside a slot's tunnel, for one
/// address and port. Packets and the server's bytes go in, packets and the
/// client's bytes come out. Pure: no socket, no clock.
///
/// The tunnel carries every packet in order and loses none, so this repeats
/// nothing and keeps no clock. A client that had to wait can repeat what arrived
/// already: that is reported and changes nothing. Anything else that does not
/// follow on what came before ends the connection with a reason.
/// It offers no option but its segment size, so the client's window counts as it
/// is written.
public struct LiveTCPEnd: Sendable {
    /// Not a packet of this connection.
    public enum Ignored: Sendable, Equatable {
        case ipHeader, transport, source, destination, port
        /// The connection is over, and this opens no other one.
        case over
    }

    public enum Failure: Sendable, Equatable {
        case fragmented, length, checksum, options, flags
        /// A second connection, or a packet from another port of the client.
        case secondConnection
        /// The client began in the middle, or its bytes do not follow on.
        case sequence
        /// It confirms what was never sent, or takes a confirmation back.
        case acknowledgement
        /// The server's bytes came after its end, or there are too many.
        case serverBytes
    }

    public enum Event: Sendable, Equatable {
        case opened
        case bytes([UInt8])
        /// The client sent again what had arrived.
        case repeated
        /// The client sends nothing more.
        case clientFinished
        /// The client broke the connection off.
        case reset
        /// Both sides finished, and each knows it of the other.
        case closed
    }

    public struct Step: Sendable, Equatable {
        public var packets: [[UInt8]] = []
        public var events: [Event] = []

        public init(packets: [[UInt8]] = [], events: [Event] = []) { (self.packets, self.events) = (packets, events) }
    }

    public enum Outcome: Sendable, Equatable {
        case ignored(Ignored)
        case step(Step)
        /// Stays the answer to everything that follows.
        case failed(Failure)
    }

    private enum State: Equatable { case listening, opening, open, over, failed(Failure) }

    private enum Flag {
        static let fin: UInt8 = 1, syn: UInt8 = 2, reset: UInt8 = 4, push: UInt8 = 8, acknowledge: UInt8 = 16, urgent: UInt8 = 32
    }

    /// The tunnel's MTU without the two headers.
    public static let segmentBytes = 1_360
    /// A client that names no segment size.
    static let defaultSegmentBytes = 536
    static let window: UInt16 = 65_535
    /// How much of the server's bytes may wait for the client.
    public static let maximumWaiting = 65_536

    private let client: [UInt8], server: [UInt8], port: UInt16
    private var clientPort: UInt16 = 0
    private var state = State.listening
    private var segment = defaultSegmentBytes
    /// The first byte not confirmed yet, and the next one to send.
    private var unconfirmed: UInt32, next: UInt32
    /// The server's first sequence number.
    private let begin: UInt32
    /// The client's first sequence number, and the next one expected from it.
    private var first: UInt32 = 0, expected: UInt32 = 0
    private var clientWindow = 0
    private var waiting: [UInt8] = []
    private var clientHasFinished = false, serverHasFinished = false, hasSentEnd = false

    /// `first` is the server's first sequence number.
    public init(client: [UInt8], server: [UInt8], port: UInt16, first: UInt32) {
        (self.client, self.server, self.port) = (client, server, port)
        (begin, unconfirmed, next) = (first, first, first)
    }

    public var isListening: Bool { state == .listening }
    public var isOver: Bool { state == .over }
    /// The server's bytes that were given to ``send(_:)``, and how many of those
    /// the client has confirmed.
    public private(set) var givenBytes = 0
    public var confirmedBytes: Int {
        // Its first number belongs to the opening, and one after the last byte to the end.
        unconfirmed == begin ? 0 : min(Int(unconfirmed &- begin &- 1), givenBytes)
    }

    /// How many more of the server's bytes it takes now.
    public var room: Int { Self.maximumWaiting - waiting.count }

    public mutating func receive(_ packet: [UInt8]) -> Outcome {
        guard packet.count >= 20, packet[0] == 0x45, Int(Self.word(packet, 2)) == packet.count,
              LiveDNSResponder.checksum(Array(packet[..<20])) == 0 else { return .ignored(.ipHeader) }
        guard packet[9] == 6 else { return .ignored(.transport) }
        guard Array(packet[12..<16]) == client else { return .ignored(.source) }
        guard Array(packet[16..<20]) == server else { return .ignored(.destination) }
        if case .failed(let failure) = state { return .failed(failure) }
        guard Self.word(packet, 6) & 0x3fff == 0 else { return fail(.fragmented) }
        let tcp = Array(packet[20...])
        guard tcp.count >= 20 else { return fail(.length) }
        let header = Int(tcp[12] >> 4) * 4
        guard header >= 20, header <= tcp.count else { return fail(.length) }
        guard LiveDNSResponder.checksum(Self.pseudoHeader(client, server, tcp.count) + tcp) == 0 else { return fail(.checksum) }
        guard Self.word(tcp, 2) == port else { return .ignored(.port) }
        return receive(tcp, header: header)
    }

    /// The server's next bytes.
    public mutating func send(_ bytes: [UInt8]) -> Outcome {
        if case .failed(let failure) = state { return .failed(failure) }
        // The client was faster with its end.
        guard state != .over, !bytes.isEmpty else { return .step(Step()) }
        guard !serverHasFinished, bytes.count <= room else { return fail(.serverBytes) }
        waiting += bytes
        givenBytes += bytes.count
        return .step(Step(packets: flush()))
    }

    /// The server sends nothing more: its end follows what still waits.
    public mutating func finish() -> Outcome {
        if case .failed(let failure) = state { return .failed(failure) }
        guard state != .over else { return .step(Step()) }
        serverHasFinished = true
        return .step(Step(packets: flush()))
    }

    private mutating func receive(_ tcp: [UInt8], header: Int) -> Outcome {
        let flags = tcp[13], sequence = Self.long(tcp, 4), payload = Array(tcp[header...])
        if flags & Flag.syn != 0 {
            if state == .opening || state == .open, Self.word(tcp, 0) == clientPort, sequence == first, flags & Flag.acknowledge == 0, payload.isEmpty {
                return .step(Step(events: [.repeated]))
            }
            guard state == .listening else { return fail(.secondConnection) }
            guard flags & (Flag.fin | Flag.reset | Flag.acknowledge | Flag.urgent) == 0, payload.isEmpty else { return fail(.flags) }
            guard let size = Self.segmentSize(Array(tcp[20..<header])) else { return fail(.options) }
            clientPort = Self.word(tcp, 0)
            segment = min(size, Self.segmentBytes)
            (first, expected) = (sequence, sequence &+ 1)
            clientWindow = Int(Self.word(tcp, 14))
            state = .opening
            let answer = packet(Flag.syn | Flag.acknowledge, options: [2, 4] + LiveDNSResponder.bytes(UInt16(Self.segmentBytes)))
            next = next &+ 1
            return .step(Step(packets: [answer]))
        }
        guard state != .over else { return .ignored(.over) }
        guard state != .listening else { return fail(.sequence) }
        guard Self.word(tcp, 0) == clientPort else { return fail(.secondConnection) }
        if flags & Flag.reset != 0 {
            // It can answer a packet that was sent before the client's last bytes came.
            guard expected &- sequence <= UInt32(Self.window) else { return fail(.sequence) }
            state = .over
            waiting = []
            return .step(Step(events: [.reset]))
        }
        guard flags & Flag.acknowledge != 0, flags & Flag.urgent == 0 else { return fail(.flags) }
        let confirmed = Self.long(tcp, 8), isEnd = flags & Flag.fin != 0
        let length = payload.count + (isEnd ? 1 : 0), behind = Int(expected &- sequence)
        let isRepeat = state == .open && behind > 0 && behind <= Int(Self.window) && length <= behind
        if confirmed &- unconfirmed <= next &- unconfirmed {
            guard isRepeat || sequence == expected else { return fail(.sequence) }
        } else {
            // Only a repeat can still confirm less than the client did since.
            guard isRepeat, next &- confirmed <= UInt32(Self.maximumWaiting) else { return fail(.acknowledgement) }
            return .step(Step(packets: length == 0 ? [] : [packet(Flag.acknowledge)], events: [.repeated]))
        }
        var step = Step()
        if state == .opening {
            guard confirmed == next else { return fail(.acknowledgement) }
            state = .open
            step.events.append(.opened)
        }
        // What a repeat says about the window can be older than the last word about it.
        if !isRepeat { clientWindow = Int(Self.word(tcp, 14)) }
        unconfirmed = confirmed
        if isRepeat {
            step.events.append(.repeated)
        } else if length > 0 {
            guard !clientHasFinished else { return fail(.sequence) }
            expected = expected &+ UInt32(length)
            if !payload.isEmpty { step.events.append(.bytes(payload)) }
            if isEnd {
                clientHasFinished = true
                step.events.append(.clientFinished)
            }
        }
        step.packets = flush()
        // What the server had to send carries the confirmation already.
        if step.packets.isEmpty, length > 0 { step.packets = [packet(Flag.acknowledge)] }
        if clientHasFinished, hasSentEnd, unconfirmed == next {
            state = .over
            step.events.append(.closed)
        }
        return .step(step)
    }

    /// What the client's window and segment size allow now.
    private mutating func flush() -> [[UInt8]] {
        guard state == .open else { return [] }
        var packets: [[UInt8]] = []
        while !waiting.isEmpty {
            let count = min(segment, waiting.count, clientWindow - Int(next &- unconfirmed))
            guard count > 0 else { return packets }
            packets.append(packet(Flag.acknowledge | Flag.push, Array(waiting.prefix(count))))
            waiting.removeFirst(count)
            next = next &+ UInt32(count)
        }
        // The end takes a number of its own, and so a place in the window.
        if serverHasFinished, !hasSentEnd, Int(next &- unconfirmed) < clientWindow {
            packets.append(packet(Flag.acknowledge | Flag.fin))
            hasSentEnd = true
            next = next &+ 1
        }
        return packets
    }

    private mutating func fail(_ failure: Failure) -> Outcome {
        state = .failed(failure)
        waiting = []
        return .failed(failure)
    }

    private func packet(_ flags: UInt8, _ payload: [UInt8] = [], options: [UInt8] = []) -> [UInt8] {
        let acknowledged = Self.bytes(expected), size = UInt8((20 + options.count) / 4) << 4
        var tcp = LiveDNSResponder.bytes(port) + LiveDNSResponder.bytes(clientPort) + Self.bytes(next) + acknowledged
        tcp += [size, flags] + LiveDNSResponder.bytes(Self.window) + [0, 0, 0, 0] + options + payload
        let sum = LiveDNSResponder.checksum(Self.pseudoHeader(server, client, tcp.count) + tcp)
        tcp.replaceSubrange(16..<18, with: LiveDNSResponder.bytes(sum))
        var header: [UInt8] = [0x45, 0] + LiveDNSResponder.bytes(UInt16(20 + tcp.count)) + [0, 0, 0, 0, 64, 6, 0, 0] + server + client
        header.replaceSubrange(10..<12, with: LiveDNSResponder.bytes(LiveDNSResponder.checksum(header)))
        return header + tcp
    }

    /// The segment size in the options of a first packet. Nil if they are cut
    /// short or name one that no client has.
    private static func segmentSize(_ options: [UInt8]) -> Int? {
        var index = 0, size = defaultSegmentBytes
        while index < options.count {
            switch options[index] {
            case 0: return size
            case 1: index += 1
            default:
                guard index + 1 < options.count else { return nil }
                let length = Int(options[index + 1])
                guard length >= 2, index + length <= options.count else { return nil }
                if options[index] == 2 {
                    guard length == 4 else { return nil }
                    size = Int(word(options, index + 2))
                    guard size >= 64 else { return nil }
                }
                index += length
            }
        }
        return size
    }

    private static func pseudoHeader(_ source: [UInt8], _ destination: [UInt8], _ length: Int) -> [UInt8] {
        source + destination + [0, 6] + LiveDNSResponder.bytes(UInt16(length))
    }

    private static func word(_ data: [UInt8], _ offset: Int) -> UInt16 { LiveDNSResponder.word(data, offset) }
    private static func long(_ data: [UInt8], _ offset: Int) -> UInt32 { UInt32(word(data, offset)) << 16 | UInt32(word(data, offset + 2)) }
    private static func bytes(_ value: UInt32) -> [UInt8] {
        LiveDNSResponder.bytes(UInt16(truncatingIfNeeded: value >> 16)) + LiveDNSResponder.bytes(UInt16(truncatingIfNeeded: value))
    }
}

import LiveFixtureGateway
import Testing

let tcpTestClientAddress: [UInt8] = [192, 0, 2, 10], tcpTestServerAddress: [UInt8] = [198, 51, 100, 31]

enum TCPTestFlag { static let fin: UInt8 = 1, syn: UInt8 = 2, rst: UInt8 = 4, psh: UInt8 = 8, ack: UInt8 = 16, urg: UInt8 = 32 }
private let (fin, syn) = (TCPTestFlag.fin, TCPTestFlag.syn), ack = TCPTestFlag.ack

private func be(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xff)] }
private func be(_ value: UInt32) -> [UInt8] { be(UInt16(value >> 16)) + be(UInt16(value & 0xffff)) }
private func sum16(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    for index in stride(from: 0, to: bytes.count, by: 2) {
        sum += UInt32(bytes[index]) << 8 | (index + 1 < bytes.count ? UInt32(bytes[index + 1]) : 0)
    }
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(sum)
}

/// A packet of the client, built without the code under test.
struct TCPTestSegment {
    var source = tcpTestClientAddress, destination = tcpTestServerAddress
    var sourcePort: UInt16 = 50_000, destinationPort: UInt16 = 443
    var sequence: UInt32, acknowledged: UInt32 = 0
    var flags: UInt8
    var window: UInt16 = 65_535
    var options: [UInt8] = []
    var payload: [UInt8] = []
    var transport: UInt8 = 6
    var fragment: UInt16 = 0x4000
    var service: UInt8 = 0
    var isDamaged = false

    var packet: [UInt8] {
        var tcp = be(sourcePort) + be(destinationPort) + be(sequence) + be(acknowledged)
        tcp += [UInt8((20 + options.count) / 4) << 4, flags] + be(window) + [0, 0, 0, 0] + options + payload
        tcp.replaceSubrange(16..<18, with: be(sum16(source + destination + [0, 6] + be(UInt16(tcp.count)) + tcp)))
        if isDamaged { tcp[16] ^= 0xff }
        var header: [UInt8] = [0x45, service] + be(UInt16(20 + tcp.count)) + [0, 7] + be(fragment) + [64, transport, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: be(sum16(header)))
        return header + tcp
    }
}

/// A packet of the server, read without the code under test.
struct TCPTestAnswer: Equatable {
    var sequence: UInt32, acknowledged: UInt32, flags: UInt8, window: UInt16, options: [UInt8], payload: [UInt8]

    init?(_ packet: [UInt8]) {
        func word(_ offset: Int) -> UInt16 { UInt16(packet[offset]) << 8 | UInt16(packet[offset + 1]) }
        func long(_ offset: Int) -> UInt32 { UInt32(word(offset)) << 16 | UInt32(word(offset + 2)) }
        guard packet.count >= 40, packet.count <= 1_400, packet[0] == 0x45, Int(word(2)) == packet.count, packet[9] == 6,
              sum16(Array(packet[..<20])) == 0, Array(packet[12..<16]) == tcpTestServerAddress, Array(packet[16..<20]) == tcpTestClientAddress,
              sum16(Array(packet[12..<20]) + [0, 6] + be(UInt16(packet.count - 20)) + Array(packet[20...])) == 0,
              word(20) == 443, word(22) == 50_000 else { return nil }
        let start = 20 + Int(packet[32] >> 4) * 4
        guard start >= 40, start <= packet.count else { return nil }
        (sequence, acknowledged, flags, window) = (long(24), long(28), packet[33], word(34))
        (options, payload) = (Array(packet[40..<start]), Array(packet[start...]))
    }
}

/// A client that follows the rules, and what the server answers it.
struct TCPTestClient {
    var end: LiveTCPEnd
    var sequence: UInt32, acknowledged: UInt32 = 0
    var window: UInt16 = 65_535

    init(first: UInt32 = 1_000, server: UInt32 = 9_000) {
        end = LiveTCPEnd(client: tcpTestClientAddress, server: tcpTestServerAddress, port: 443, first: server)
        sequence = first
    }

    func segment(_ flags: UInt8, _ payload: [UInt8] = []) -> TCPTestSegment {
        TCPTestSegment(sequence: sequence, acknowledged: acknowledged, flags: flags, window: window, payload: payload)
    }

    /// Sends one packet and returns the server's answers and events.
    mutating func give(_ flags: UInt8, _ payload: [UInt8] = []) throws -> (answers: [TCPTestAnswer], events: [LiveTCPEnd.Event]) {
        let packet = segment(flags, payload).packet
        sequence = sequence &+ UInt32(payload.count) &+ (flags & fin == 0 ? 0 : 1)
        return try read(end.receive(packet))
    }

    func read(_ outcome: LiveTCPEnd.Outcome) throws -> (answers: [TCPTestAnswer], events: [LiveTCPEnd.Event]) {
        guard case .step(let step) = outcome else { throw TCPTestUnexpected(outcome: outcome) }
        return (try step.packets.map { try #require(TCPTestAnswer($0)) }, step.events)
    }

    /// Notes that everything up to the end of `answer` has arrived.
    mutating func take(_ answer: TCPTestAnswer) {
        acknowledged = answer.sequence &+ UInt32(answer.payload.count) &+ (answer.flags & (fin | syn) == 0 ? 0 : 1)
    }

    /// The three packets that open a connection.
    mutating func open(segmentSize: UInt16? = 1_360) throws {
        var first = segment(syn)
        first.options = segmentSize.map { [2, 4] + be($0) } ?? []
        let (answers, events) = try read(end.receive(first.packet))
        sequence = sequence &+ 1
        #expect(events.isEmpty && answers.count == 1)
        take(try #require(answers.first))
        let opened = try give(ack)
        #expect(opened.answers.isEmpty && opened.events == [.opened])
    }
}

struct TCPTestUnexpected: Error { let outcome: LiveTCPEnd.Outcome }

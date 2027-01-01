import Foundation
import LiveFixtureGateway
import Testing

/// A query packet built independently of the responder: IPv4 from `source`
/// to `destination`, UDP from port 50000, one question for `name`.
private struct Query {
    var source: [UInt8] = [192, 0, 2, 10]
    var destination: [UInt8] = [192, 0, 2, 53]
    var destinationPort: UInt16 = 53
    var name = "n0123456789abcdef.a.fixture.test"
    var type: UInt16 = 1
    var id: UInt16 = 0x1234
    var flags: UInt16 = 0x0100
    var questions: UInt16 = 1
    var zeroUDPChecksum = false

    var dns: [UInt8] {
        var bytes = be(id) + be(flags) + be(questions) + be(0) + be(0) + be(0)
        bytes += name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
        return bytes + be(type) + be(1)
    }

    func packet(dns payload: [UInt8]? = nil) -> [UInt8] {
        let payload = payload ?? dns
        var udp = be(50_000) + be(destinationPort) + be(UInt16(8 + payload.count)) + [0, 0] + payload
        if !zeroUDPChecksum {
            let sum = sum16(source + destination + [0, 17] + be(UInt16(udp.count)) + udp)
            udp.replaceSubrange(6..<8, with: be(sum == 0 ? 0xffff : sum))
        }
        var header: [UInt8] = [0x45, 0] + be(UInt16(20 + udp.count)) + [0, 1, 0, 0, 64, 17, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: be(sum16(header)))
        return header + udp
    }
}

private func be(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xff)] }
private func word(_ bytes: [UInt8], _ offset: Int) -> UInt16 { UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1]) }
private func sum16(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    for index in stride(from: 0, to: bytes.count, by: 2) {
        sum += UInt32(bytes[index]) << 8 | (index + 1 < bytes.count ? UInt32(bytes[index + 1]) : 0)
    }
    while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(sum)
}

/// Rewrites the IPv4 header checksum after a test edits a header byte.
private func resealed(_ packet: [UInt8]) -> [UInt8] {
    var packet = packet
    packet.replaceSubrange(10..<12, with: [0, 0])
    packet.replaceSubrange(10..<12, with: be(sum16(Array(packet[..<20]))))
    return packet
}

private let slotA = LiveSlotConfiguration.slotA.pushingDNS()
private let dnsA = slotA.dns!
private let clientA: [UInt8] = [192, 0, 2, 10]

@Suite("Live fixture: in-tunnel DNS responder")
struct LiveDNSResponderTests {
    @Test func aStrictQueryGetsTheSlotsAnswerWithBothChecksums() throws {
        let query = Query()
        let outcome = LiveDNSResponder.answer(query.packet(), client: clientA, dns: dnsA)
        guard case .answered(let reply, let nonce) = outcome else { Issue.record("\(outcome)"); return }
        #expect(nonce == "n0123456789abcdef")
        // IPv4: swapped addresses, valid header checksum, UDP, no fragment.
        #expect(reply[0] == 0x45 && reply[9] == 17 && Int(word(reply, 2)) == reply.count)
        #expect(sum16(Array(reply[..<20])) == 0)
        #expect(Array(reply[12..<16]) == [192, 0, 2, 53] && Array(reply[16..<20]) == clientA)
        let udp = Array(reply[20...])
        #expect(word(udp, 0) == 53 && word(udp, 2) == 50_000 && Int(word(udp, 4)) == udp.count)
        #expect(sum16([192, 0, 2, 53] + clientA + [0, 17] + be(UInt16(udp.count)) + udp) == 0)
        // DNS: the same id, authoritative, RD copied, one question echoed, one A.
        let dns = Array(udp[8...])
        #expect(word(dns, 0) == 0x1234 && word(dns, 2) == 0x8500)
        #expect(Array(dns[4..<12]) == be(1) + be(1) + be(0) + be(0))
        let question = Array(query.dns[12...])
        #expect(Array(dns[12..<(12 + question.count)]) == question)
        let record = Array(dns[(12 + question.count)...])
        #expect(record == [0xc0, 0x0c] + be(1) + be(1) + [0, 0, 0, 0] + be(4) + [203, 0, 113, 65])
    }

    @Test func aZeroUDPChecksumIsAccepted() {
        var query = Query()
        query.zeroUDPChecksum = true
        guard case .answered = LiveDNSResponder.answer(query.packet(), client: clientA, dns: dnsA) else {
            Issue.record("not answered"); return
        }
    }

    @Test func slotBAnswersOnlyItsOwnServerAndDomain() {
        let slotB = LiveSlotConfiguration.slotB.pushingDNS()
        var query = Query()
        query.source = [198, 51, 100, 10]
        query.destination = [198, 51, 100, 53]
        query.name = "nfedcba9876543210.b.fixture.test"
        guard case .answered(let reply, _) = LiveDNSResponder.answer(query.packet(), client: [198, 51, 100, 10], dns: slotB.dns!)
        else { Issue.record("not answered"); return }
        #expect(Array(reply.suffix(4)) == [203, 0, 113, 66])
        query.name = "nfedcba9876543210.a.fixture.test"
        #expect(LiveDNSResponder.answer(query.packet(), client: [198, 51, 100, 10], dns: slotB.dns!) == .ignored(.name))
    }

    @Test("a check's question with a known label behind the receipt is answered at its own server; without the receipt, or for another server, it is not")
    func aCheckQuestionIsAnswered() {
        let dns = LiveSlotDNS(server: "198.51.100.20", domain: "zeo-bound-check-query-198-51-100-20.example.test", answer: "192.0.2.65")
        var query = Query()
        query.destination = [198, 51, 100, 20]
        query.name = "n0053005300530053." + dns.domain
        guard case .answered(let reply, let nonce) = LiveDNSResponder.answer(query.packet(), client: clientA, dns: dns)
        else { Issue.record("not answered"); return }
        #expect(nonce == "n0053005300530053" && Array(reply.suffix(4)) == [192, 0, 2, 65])
        query.name = dns.domain
        #expect(LiveDNSResponder.answer(query.packet(), client: clientA, dns: dns) == .ignored(.name))
        query.name = "zeo-bound-check-query-198-51-100-11.example.test"
        query.destination = [198, 51, 100, 11]
        #expect(LiveDNSResponder.answer(query.packet(), client: clientA, dns: dns) == .ignored(.destination))
    }

    @Test func everyOtherPacketIsIgnoredWithItsReason() {
        let good = Query().packet()
        var cases: [(String, [UInt8], LiveDNSResponder.Ignored)] = []
        cases.append(("oversize", good + [UInt8](repeating: 0, count: LiveDNSResponder.maximumPacketBytes), .size))
        cases.append(("short", Array(good.prefix(19)), .ipHeader))
        cases.append(("IPv6", resealed([0x60] + good.dropFirst()), .ipHeader))
        cases.append(("options", resealed([0x46] + good.dropFirst()), .ipHeader))
        cases.append(("length", resealed(Array(good[..<2]) + be(UInt16(good.count + 1)) + good[4...]), .ipHeader))
        var badHeader = good
        badHeader[10] ^= 0xff
        cases.append(("header checksum", badHeader, .checksum))
        var fragment = good
        fragment[6] = 0x20
        cases.append(("more fragments", resealed(fragment), .fragmented))
        var tcp = good
        tcp[9] = 6
        cases.append(("TCP", resealed(tcp), .transport))
        var other = Query()
        other.source = [192, 0, 2, 11]
        cases.append(("another source", other.packet(), .source))
        other = Query()
        other.destination = [198, 51, 100, 53]
        cases.append(("slot B's server", other.packet(), .destination))
        other = Query()
        other.destinationPort = 5353
        cases.append(("port", other.packet(), .port))
        var badUDP = good
        badUDP[good.count - 1] ^= 0x01
        cases.append(("UDP checksum", badUDP, .checksum))
        other = Query()
        other.questions = 2
        cases.append(("two questions", other.packet(), .question))
        cases.append(("not DNS", Query().packet(dns: [1, 2, 3]), .question))
        for name in ["a.fixture.test", "n0123456789abcdef.x.a.fixture.test", "n0123456789abcde.a.fixture.test",
                     "x0123456789abcdef.a.fixture.test", "n0123456789abcdeg.a.fixture.test",
                     "n0123456789abcdef.b.fixture.test", "n0123456789abcdef.fixture.test"] {
            other = Query()
            other.name = name
            cases.append((name, other.packet(), .name))
        }
        for type: UInt16 in [2, 6, 16, 64, 65, 255] {
            other = Query()
            other.type = type
            cases.append(("type \(type)", other.packet(), .type))
        }
        // An AAAA question for any other name is still ignored.
        other = Query()
        other.type = 28
        other.name = "n0123456789abcdef.b.fixture.test"
        cases.append(("another domain's AAAA", other.packet(), .name))
        other = Query()
        other.flags = 0x8100
        cases.append(("a response", other.packet(), .question))
        for (label, packet, reason) in cases {
            #expect(LiveDNSResponder.answer(packet, client: clientA, dns: dnsA) == .ignored(reason), "\(label)")
        }
    }

    @Test func anAAAAQuestionGetsAnAuthoritativeEmptyAnswerWithTheDomainsSOA() {
        var query = Query()
        query.type = 28
        guard case .empty(let reply) = LiveDNSResponder.answer(query.packet(), client: clientA, dns: dnsA) else {
            Issue.record("not an empty answer"); return
        }
        #expect(Int(word(reply, 2)) == reply.count && sum16(Array(reply[..<20])) == 0)
        #expect(Array(reply[12..<16]) == [192, 0, 2, 53] && Array(reply[16..<20]) == clientA)
        let udp = Array(reply[20...])
        #expect(word(udp, 0) == 53 && word(udp, 2) == 50_000 && Int(word(udp, 4)) == udp.count)
        #expect(sum16([192, 0, 2, 53] + clientA + [0, 17] + be(UInt16(udp.count)) + udp) == 0)
        // NOERROR, authoritative, no answer, one authority.
        let dns = Array(udp[8...])
        #expect(word(dns, 0) == 0x1234 && word(dns, 2) == 0x8500)
        #expect(Array(dns[4..<12]) == be(1) + be(0) + be(1) + be(0))
        let question = Array(query.dns[12...])
        #expect(Array(dns[12..<(12 + question.count)]) == question)
        let owner: [UInt8] = [1] + Array("a".utf8) + [7] + Array("fixture".utf8) + [4] + Array("test".utf8) + [0]
        let record = Array(dns[(12 + question.count)...])
        #expect(Array(record.prefix(owner.count + 4)) == owner + be(6) + be(1))
        #expect(record.count == owner.count + 10 + Int(word(record, owner.count + 8)))
    }

    @Test func anEmptyReplyIsSentWithoutAReceiptAndCountedApart() {
        var query = Query()
        query.type = 28
        var replies = LiveSlotServer.Replies(answered: LiveSlotServer.maximumAnswersPerTunnel)
        var sends = 0
        func respond(_ sent: Bool = true) -> Bool {
            LiveSlotServer.respond(to: query.packet(), slot: slotA, replies: &replies, send: { _ in sends += 1; return sent },
                                   events: { Issue.record("a receipt: \($0)") })
        }
        #expect(!respond(false) && replies.empty == 0)
        #expect(respond() && replies.empty == 1 && sends == 2)
        replies.empty = LiveSlotServer.maximumAnswersPerTunnel
        #expect(respond() && sends == 2)
        #expect(replies == .init(answered: LiveSlotServer.maximumAnswersPerTunnel, empty: LiveSlotServer.maximumAnswersPerTunnel))
    }

    @Test func theReceiptFollowsOnlyASuccessfulSend() {
        let packet = Query().packet()
        var replies = LiveSlotServer.Replies()
        var events: [LiveGatewayEvent] = []
        var sent: [[UInt8]] = []
        // A failed send: no receipt, no count, and the tunnel ends.
        #expect(!LiveSlotServer.respond(to: packet, slot: slotA, replies: &replies,
                                        send: { sent.append($0); return false }, events: { events.append($0) }))
        #expect(events.isEmpty && replies == .init() && sent.count == 1)
        // A sent reply: one whole data frame, then the receipt.
        sent = []
        #expect(LiveSlotServer.respond(to: packet, slot: slotA, replies: &replies,
                                       send: { sent.append($0); return events.isEmpty }, events: { events.append($0) }))
        #expect(events == [.dnsQuery(nonce: "n0123456789abcdef")] && replies == .init(answered: 1))
        guard case .answered(let reply, _) = LiveDNSResponder.answer(packet, client: clientA, dns: dnsA) else { return }
        #expect(sent == [LiveCSTPHeader.encode(.data, length: reply.count) + reply])
        // An ignored packet sends nothing and keeps the tunnel.
        #expect(LiveSlotServer.respond(to: [0x45], slot: slotA, replies: &replies,
                                       send: { sent.append($0); return true }, events: { events.append($0) }))
        #expect(sent.count == 1 && events.count == 1)
    }

    @Test func answersStopAtTheCap() {
        var replies = LiveSlotServer.Replies(answered: LiveSlotServer.maximumAnswersPerTunnel)
        var sends = 0
        #expect(LiveSlotServer.respond(to: Query().packet(), slot: slotA, replies: &replies,
                                       send: { _ in sends += 1; return true }, events: { _ in }))
        #expect(sends == 0 && replies.answered == LiveSlotServer.maximumAnswersPerTunnel)
    }

    @Test func theReceiptLineCarriesOnlyTheNonce() {
        #expect(LiveGatewayOutput.eventLine(slot: "A", event: .dnsQuery(nonce: "n0123456789abcdef"))
            == #"{"event":"dns-query","nonce":"n0123456789abcdef","slot":"A"}"#)
        #expect(LiveGatewayOutput.eventLine(slot: "A", event: .tunnelOpen) == #"{"event":"tunnel-open","slot":"A"}"#)
    }
}

@Suite("Live fixture: in-tunnel DNS over a session", .serialized, .offCooperativePool, .timeLimit(.minutes(1)))
struct LiveDNSSessionTests {
    @Test func aQueryInTheTunnelIsAnsweredAndReceipted() throws {
        let harness = try LiveHarness(slot: slotA, answersDNS: true)
        let client = try #require(try openTunnel(harness))
        let packet = Query().packet()
        #expect(client.send(LiveCSTPHeader.encode(.data, length: packet.count) + packet) == 0)
        let header = try #require(client.receive(exactly: 8))
        let frame = try #require(LiveCSTPHeader.parse(header, maximumLength: 1_024))
        #expect(frame.kind == .data)
        let reply = try #require(client.receive(exactly: frame.length))
        #expect(Array(reply.suffix(4)) == [203, 0, 113, 65])
        #expect(eventually(seconds: 5) { harness.log.events.contains(.dnsQuery(nonce: "n0123456789abcdef")) })
        // The tunnel still answers DPD afterwards.
        #expect(client.send(LiveCSTPHeader.encode(.dpdRequest)) == 0)
        #expect(client.receive(exactly: 8) == LiveCSTPHeader.encode(.dpdResponse))
        #expect(client.send(LiveCSTPHeader.encode(.disconnect, length: 1) + [0xb0]) == 0)
        #expect(client.closedByServer())
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .tunnelOpen, .dnsQuery(nonce: "n0123456789abcdef"), .tunnelClosed])
    }

    @Test func withoutTheFlagADataFrameIsStillDiscarded() throws {
        let harness = try LiveHarness(slot: slotA)
        let client = try #require(try openTunnel(harness))
        let packet = Query().packet()
        #expect(client.send(LiveCSTPHeader.encode(.data, length: packet.count) + packet) == 0)
        // The next frame the client sees answers its DPD, not the query.
        #expect(client.send(LiveCSTPHeader.encode(.dpdRequest)) == 0)
        #expect(client.receive(exactly: 8) == LiveCSTPHeader.encode(.dpdResponse))
        #expect(client.send(LiveCSTPHeader.encode(.disconnect, length: 1) + [0xb0]) == 0)
        #expect(client.closedByServer())
        #expect(harness.stop() == .requested)
        #expect(harness.log.events == [.loginAccepted, .tunnelOpen, .tunnelClosed])
    }

    @Test func aSlotWithoutPushedDNSNeverAnswers() throws {
        let harness = try LiveHarness(slot: .slotA, answersDNS: true)
        #expect(!harness.server.answersDNS)
        #expect(harness.stop() == .requested)
    }
}

/// Measurement 18's synthetic-gateway loop over scripted receives.
private final class Script {
    var chunks: [FixtureTunnelDNS.Received]
    var sent: [[UInt8]] = []
    var events: [FixtureTunnelDNS.Event] = []
    var clock: Int64 = 0
    var sendResult = FixtureTunnelDNS.Sent.sent
    var eventDelivered = true
    /// Milliseconds the clock moves during the receive at each index.
    var delays: [Int: Int64] = [:]
    /// The servers that see each data frame first, if there are any.
    var pages: LiveTunnelPages?
    private var receives = 0
    init(_ chunks: [FixtureTunnelDNS.Received]) { self.chunks = chunks }

    func run() -> FixtureTunnelDNS.End {
        FixtureTunnelDNS.run(slot: slotA, limits: .fixture, now: { self.clock }, receive: { count, _ in
            self.clock += self.delays[self.receives] ?? 0
            self.receives += 1
            // Past the script every receive fails, so a loop that ignores an end cannot spin.
            guard !self.chunks.isEmpty else { return .failed }
            let next = self.chunks.removeFirst()
            if case .bytes(let bytes) = next, bytes.count > count {
                self.chunks.insert(.bytes(Array(bytes[count...])), at: 0)
                return .bytes(Array(bytes[..<count]))
            }
            return next
        }, send: { bytes in
            self.sent.append(bytes)
            return self.sendResult
        }, event: { self.events.append($0); return self.eventDelivered }, pages: pages)
    }
}

private func frame(_ kind: LiveCSTPHeader.Kind, _ payload: [UInt8] = []) -> [UInt8] {
    LiveCSTPHeader.encode(kind, length: payload.count) + payload
}

@Suite("Synthetic gateway: in-tunnel DNS answers")
struct FixtureTunnelDNSTests {
    @Test("a query split across reads is answered, the reply sent as one data frame, then its receipt")
    func answers() throws {
        let bytes = frame(.data, Query().packet())
        let script = Script([.bytes(Array(bytes[..<3])), .bytes(Array(bytes[3...])), .stopped])
        #expect(script.run() == .stopped)
        #expect(script.events == [.answered(nonce: "n0123456789abcdef")])
        let reply = try #require(script.sent.first)
        #expect(script.sent.count == 1 && LiveCSTPHeader.parse(Array(reply.prefix(8)), maximumLength: 65_535)?.kind == .data)
    }

    @Test("stop in the middle of a frame drops it: no reply, no receipt")
    func stopDuringPartialFrame() {
        let bytes = frame(.data, Query().packet())
        let script = Script([.bytes(Array(bytes[..<20])), .stopped])
        #expect(script.run() == .stopped)
        #expect(script.sent.isEmpty && script.events.isEmpty)
    }

    @Test("a failed reply send ends the loop with no receipt")
    func failedSend() {
        let script = Script([.bytes(frame(.data, Query().packet()))])
        script.sendResult = .failed
        #expect(script.run() == .sendFailed)
        #expect(script.sent.count == 1 && script.events.isEmpty)
    }

    @Test("a stop during the reply send is a stop, with no receipt")
    func stopDuringSend() {
        let script = Script([.bytes(frame(.data, Query().packet()))])
        script.sendResult = .stopped
        #expect(script.run() == .stopped)
        #expect(script.events.isEmpty)
        let dpd = Script([.bytes(frame(.dpdRequest))])
        dpd.sendResult = .stopped
        #expect(dpd.run() == .stopped)
    }

    @Test("a receipt the caller cannot deliver ends the loop at once")
    func receiptUndelivered() {
        let query = frame(.data, Query().packet())
        let script = Script([.bytes(query), .bytes(query), .stopped])
        script.eventDelivered = false
        #expect(script.run() == .receiptFailed)
        #expect(script.sent.count == 1 && script.events.count == 1)
    }

    @Test("bytes that arrive after their deadline are late: idle before a frame, timed out within one")
    func lateResults() {
        let bytes = frame(.data, Query().packet())
        let idle = Script([.bytes(bytes)])
        idle.delays[0] = FixtureTunnelDNS.Limits.fixture.idleMilliseconds + 1
        #expect(idle.run() == .idle && idle.sent.isEmpty)
        let late = Script([.bytes(Array(bytes[..<10])), .bytes(Array(bytes[10...]))])
        late.delays[1] = FixtureTunnelDNS.Limits.fixture.frameMilliseconds + 1
        #expect(late.run() == .frameTimedOut && late.sent.isEmpty && late.events.isEmpty)
    }

    @Test("DPD is answered, keepalives and other traffic are ignored, a disconnect ends the loop")
    func control() {
        var other = Query(); other.name = "n0123456789abcdef.b.fixture.test"
        let script = Script([.bytes(frame(.dpdRequest) + frame(.keepalive) + frame(.data, other.packet()) + frame(.disconnect))])
        #expect(script.run() == .disconnected)
        #expect(script.sent == [LiveCSTPHeader.encode(.dpdResponse)] && script.events.isEmpty)
    }

    @Test("beside pages, a question is still answered with its receipt, and so is DPD")
    func besidePages() throws {
        let script = Script([.bytes(frame(.data, Query().packet()) + frame(.dpdRequest)), .stopped])
        script.pages = LiveTunnelPages(client: clientA, servers: [[198, 51, 100, 31]: .silent])
        #expect(script.run() == .stopped)
        #expect(script.events == [.answered(nonce: "n0123456789abcdef")] && script.sent.count == 2)
        let reply = try #require(script.sent.first)
        #expect(LiveCSTPHeader.parse(Array(reply.prefix(8)), maximumLength: 65_535)?.kind == .data)
        #expect(script.sent.last == LiveCSTPHeader.encode(.dpdResponse))
    }

    @Test("past the answer cap nothing more is answered and exhaustion is reported once")
    func cap() {
        let cap = LiveSlotServer.maximumAnswersPerTunnel
        let query = frame(.data, Query().packet())
        let script = Script(Array(repeating: FixtureTunnelDNS.Received.bytes(query), count: cap + 3) + [.stopped])
        #expect(script.run() == .stopped)
        #expect(script.sent.count == cap)
        #expect(script.events.filter { $0 == .exhausted }.count == 1 && script.events.count == cap + 1)
    }

    @Test("a bad header, a frame cut by end of stream or by time, and idleness each end the loop")
    func ends() {
        #expect(Script([.bytes([0x53, 0x54, 0x46, 2, 0, 0, 0, 0])]).run() == .invalidFrame)
        let bytes = frame(.data, Query().packet())
        #expect(Script([.bytes(Array(bytes[..<10])), .closed]).run() == .invalidFrame)
        // End of stream right after a complete header that promised a payload.
        #expect(Script([.bytes(Array(bytes[..<8])), .closed]).run() == .invalidFrame)
        #expect(Script([.bytes(Array(bytes[..<10])), .timedOut]).run() == .frameTimedOut)
        #expect(Script([.timedOut]).run() == .idle)
        #expect(Script([.closed]).run() == .closed)
        #expect(Script([.failed]).run() == .receiveFailed)
    }
}

/// PRD #4's case for a DNS server that stops answering and answers again.
@Suite("Fixture gateway: a DNS server that falls silent")
struct FixtureSilentDNSTests {
    private func presence() -> [UInt8] {
        var query = Query()
        (query.name, query.type) = ("a.fixture.test", 6)
        return query.packet()
    }

    private func echo(_ payload: [UInt8]) -> [UInt8] {
        var query = Query()
        (query.destination, query.destinationPort) = ([192, 0, 2, 77], 7)
        return query.packet(dns: payload)
    }

    @Test("it answers, is silent and answers again, and tells what came")
    func phases() throws {
        let inside = try #require(FixtureSilentDNS(client: "192.0.2.10", dns: dnsA))
        let answer = try #require(inside.reply(to: presence()))
        // An answer to this question, from the server, with the domain's record.
        #expect(Array(answer[12..<16]) == [192, 0, 2, 53] && Array(answer[16..<20]) == clientA && sum16(Array(answer[..<20])) == 0)
        #expect(word(answer, 28) == 0x1234 && answer[30] & 0x80 != 0 && answer[31] & 0x0F == 0 && word(answer, 34) == 1)
        #expect(inside.reply(to: Query().packet()) != nil)
        #expect(inside.told.presenceAnswered == 1 && inside.told.namesAnswered == ["n0123456789abcdef"])

        inside.isSilent = true
        var other = Query()
        other.name = "nfedcba9876543210.a.fixture.test"
        #expect(inside.reply(to: presence()) == nil && inside.reply(to: other.packet()) == nil)
        other.type = 28
        #expect(inside.reply(to: other.packet()) == nil)
        #expect(inside.told.presenceUnanswered == 1 && inside.told.namesUnanswered == ["nfedcba9876543210"])
        #expect(inside.told.presenceAnswered == 1 && inside.told.namesAnswered == ["n0123456789abcdef"])

        inside.isSilent = false
        #expect(inside.reply(to: presence()) != nil && inside.told.presenceAnswered == 2)
    }

    @Test("the echo service works while the DNS server is silent")
    func echoes() throws {
        let inside = try #require(FixtureSilentDNS(client: "192.0.2.10", dns: dnsA))
        inside.isSilent = true
        let back = try #require(inside.reply(to: echo([1, 2, 3])))
        #expect(Array(back[12..<16]) == [192, 0, 2, 77] && Array(back[16..<20]) == clientA)
        #expect(word(back, 20) == 7 && word(back, 22) == 50_000 && Array(back[28...]) == [1, 2, 3])
        #expect(sum16([192, 0, 2, 77] + clientA + [0, 17] + be(11) + Array(back[20...])) == 0)
        #expect(inside.reply(to: echo([UInt8](repeating: 0, count: 65))) == nil && inside.told.echoed == 1)
        var damaged = echo([1, 2, 3])
        damaged[damaged.count - 1] ^= 1
        #expect(inside.reply(to: damaged) == nil && inside.told.echoed == 1)
    }

    @Test("frames in pieces are read, keep-alives answered while it is silent, and the end is told")
    func frames() throws {
        let inside = try #require(FixtureSilentDNS(client: "192.0.2.10", dns: dnsA))
        inside.isSilent = true
        let question = presence()
        func run(_ stream: [UInt8], then last: FixtureTunnelDNS.Received) -> (FixtureTunnelDNS.End, [[UInt8]]) {
            var left = stream[...], sent: [[UInt8]] = []
            let end = inside.run(receive: { count in
                guard !left.isEmpty else { return last }
                let piece = left.prefix(min(count, 3))
                left = left.dropFirst(piece.count)
                return .bytes(Array(piece))
            }, send: { sent.append($0); return true })
            return (end, sent)
        }
        let data = LiveCSTPHeader.encode(.data, length: question.count) + question
        let (end, sent) = run(data + LiveCSTPHeader.encode(.dpdRequest) + LiveCSTPHeader.encode(.disconnect), then: .failed)
        #expect(end == .disconnected && sent == [LiveCSTPHeader.encode(.dpdResponse)] && inside.told.presenceUnanswered == 1)
        #expect(run([], then: .closed).0 == .closed && run([], then: .stopped).0 == .stopped)
        #expect(run(Array(data.prefix(4)), then: .closed).0 == .invalidFrame)
        #expect(run(LiveCSTPHeader.encode(.data, length: 20), then: .closed).0 == .invalidFrame)
        #expect(run([UInt8](repeating: 0, count: 8), then: .closed).0 == .invalidFrame)
    }
}

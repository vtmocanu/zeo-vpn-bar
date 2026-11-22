import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// A scripted client against the pure fixture TCP engine. Every emitted
/// packet is checksum-verified and decoded; nothing touches a socket.
struct NetworkSpikeTunnelTCPTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let client: [UInt8] = [192, 0, 2, 10]

    struct Out: Equatable {
        let seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16, mss: UInt16?, payload: [UInt8], port: UInt16
        var syn: Bool { flags & 2 != 0 }
        var rst: Bool { flags & 4 != 0 }
        var fin: Bool { flags & 1 != 0 }
        var hasACK: Bool { flags & 16 != 0 }
    }

    private func word(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
    private func long(_ v: UInt32) -> [UInt8] { [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: v >> $0) } }
    private func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < bytes.count { sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1]); i += 2 }
        if i < bytes.count { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }
    private func name(_ text: String) -> [UInt8] { text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }
    private func query(id: UInt16 = 0x1234, type: UInt16 = 1, domain: String? = nil) -> [UInt8] {
        word(id) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name(domain ?? nonce.label + ".probe.a.test") + word(type) + word(1)
    }
    private func framed(_ message: [UInt8]) -> [UInt8] { word(UInt16(message.count)) + message }

    private func segment(seq: UInt32, ack: UInt32 = 0, flags: UInt8, window: UInt16 = 65_535, port: UInt16 = 50_000,
                         options: [UInt8] = [], payload: [UInt8] = [], destination: [UInt8]? = nil,
                         badChecksum: Bool = false, fragment: Bool = false, dataOffset: UInt8? = nil) -> Data {
        let dst = destination ?? NetworkSpikeDNSServer.second.ipv4
        let offset = dataOffset ?? UInt8((20 + options.count) / 4)
        var tcp = word(port) + word(53) + long(seq) + long(ack) + [offset << 4, flags] + word(window) + [0, 0, 0, 0] + options + payload
        let pseudo = client + dst + [0, 6] + word(UInt16(tcp.count))
        var sum = checksum(pseudo + tcp)
        if badChecksum { sum ^= 0x0101 }
        tcp.replaceSubrange(16..<18, with: word(sum))
        var ip: [UInt8] = [0x45, 0] + word(UInt16(20 + tcp.count)) + [0, 0] + (fragment ? [0x20, 0] : [0x40, 0]) + [64, 6, 0, 0] + client + dst
        ip.replaceSubrange(10..<12, with: word(checksum(ip)))
        return Data([0, 0, 0, 2] + ip + tcp)
    }

    private func decode(_ packet: Data) throws -> Out {
        let b = Array(packet)
        try #require(b.count >= 44 && b[0..<4] == [0, 0, 0, 2])
        let ip = Array(b[4...])
        #expect(checksum(Array(ip[0..<20])) == 0)
        #expect(Int(ip[2]) << 8 | Int(ip[3]) == ip.count)
        #expect(Array(ip[12..<16]) == NetworkSpikeDNSServer.second.ipv4 && Array(ip[16..<20]) == client && ip[9] == 6)
        let t = Array(ip[20...])
        #expect(checksum(Array(ip[12..<20]) + [0, 6] + word(UInt16(t.count)) + t) == 0)
        let offset = Int(t[12] >> 4) * 4
        var mss: UInt16?
        if offset == 24, t[20] == 2, t[21] == 4 { mss = UInt16(t[22]) << 8 | UInt16(t[23]) }
        func rl(_ at: Int) -> UInt32 { t[at..<(at + 4)].reduce(0) { $0 << 8 | UInt32($1) } }
        #expect(t[0] == 0 && t[1] == 53)
        return Out(seq: rl(4), ack: rl(8), flags: t[13], window: UInt16(t[14]) << 8 | UInt16(t[15]), mss: mss,
                   payload: Array(t[offset...]), port: UInt16(t[2]) << 8 | UInt16(t[3]))
    }

    private func engine(seed: UInt32 = 1_000, limits: NetworkSpikeTCPLimits = .init(), mode: NetworkSpikeDNSMode = .positive) throws -> NetworkSpikeTunnelTCP {
        try NetworkSpikeTunnelTCP(nonce: nonce, zone: .a, server: .second, answerMode: mode, isnSeed: seed, limits: limits)
    }

    private func send(_ e: inout NetworkSpikeTunnelTCP, _ packet: Data, now: UInt64 = 0) throws -> (out: [Out], events: [NetworkSpikeTCPEvent]) {
        let received = e.receive(packet, now: now)
        let step = try #require(received)
        return (try step.packets.map(decode), step.events)
    }

    /// Handshake; returns (client next seq, server next seq).
    private func open(_ e: inout NetworkSpikeTunnelTCP, isn: UInt32 = 5_000, port: UInt16 = 50_000, mss: UInt16 = 1_460,
                      window: UInt16 = 65_535) throws -> (UInt32, UInt32) {
        let synAck = try send(&e, segment(seq: isn, flags: 2, window: window, port: port, options: [2, 4] + word(mss))).out
        try #require(synAck.count == 1 && synAck[0].syn && synAck[0].hasACK && synAck[0].ack == isn &+ 1)
        let done = try send(&e, segment(seq: isn &+ 1, ack: synAck[0].seq &+ 1, flags: 16, window: window, port: port))
        #expect(done.out.isEmpty)
        #expect(done.events.contains { if case .established = $0 { return true }; return false })
        return (isn &+ 1, synAck[0].seq &+ 1)
    }

    /// Reassembles the server's stream into DNS frames.
    private func frames(_ outs: [Out]) -> [[UInt8]] {
        var stream = outs.filter { !$0.payload.isEmpty }.sorted { Int32(bitPattern: $0.seq &- $1.seq) < 0 }
            .reduce(into: [UInt8]()) { $0 += $1.payload }
        var result: [[UInt8]] = []
        while stream.count >= 2 {
            let n = Int(stream[0]) << 8 | Int(stream[1])
            guard stream.count >= 2 + n else { break }
            result.append(Array(stream[2..<(2 + n)])); stream.removeFirst(2 + n)
        }
        return result
    }

    private func answerAddress(_ frame: [UInt8]) -> [UInt8] { Array(frame.suffix(4)) }

    @Test("Handshake offers MSS 1200, acknowledges the client SYN and needs an exact ACK of the SYN-ACK")
    func handshake() throws {
        var e = try engine()
        let synAck = try send(&e, segment(seq: 7, flags: 2, options: [2, 4] + word(1_460))).out
        #expect(synAck.count == 1 && synAck[0].mss == 1_200 && synAck[0].ack == 8 && synAck[0].flags == 0x12)
        let iss = synAck[0].seq
        let wrong = try send(&e, segment(seq: 8, ack: iss &+ 2, flags: 16)).out
        #expect(wrong.count == 1 && wrong[0].rst && wrong[0].seq == iss &+ 2 && !wrong[0].hasACK)
        #expect(e.counts.handshakes == 0 && e.connectionCount == 1)
        let ok = try send(&e, segment(seq: 8, ack: iss &+ 1, flags: 16))
        #expect(ok.events == [.established(0)] && e.counts.handshakes == 1)
    }

    @Test("A framed nonce question gets one framed positive answer with its ID, and the stream stays open")
    func answersQuestion() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query(id: 0xbeef))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q))
        #expect(r.events == [.question(0, queryType: 1), .responseQueued(0)])
        #expect(r.out.count == 1 && r.out[0].seq == sseq && r.out[0].ack == cseq &+ UInt32(q.count) && !r.out[0].fin)
        let f = frames(r.out)
        #expect(f.count == 1 && f[0][0] == 0xbe && f[0][1] == 0xef && f[0][2] & 0x02 == 0)
        #expect(answerAddress(f[0]) == [203, 0, 113, 80])
        let ack = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq &+ UInt32(r.out[0].payload.count), flags: 16))
        #expect(ack.events == [.responseAcknowledged(0)] && ack.out.isEmpty)
        #expect(e.counts.questions == 1 && e.counts.responsesAcknowledged == 1 && e.connectionCount == 1)
    }

    @Test("Splitting the frame at every byte boundary yields exactly one answer")
    func everySplit() throws {
        let q = framed(query())
        for cut in 1..<q.count {
            var e = try engine()
            let (cseq, sseq) = try open(&e)
            let first = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, payload: Array(q[..<cut])))
            #expect(first.out.count == 1 && first.out[0].payload.isEmpty && first.out[0].ack == cseq &+ UInt32(cut))
            #expect(first.events.isEmpty)
            let second = try send(&e, segment(seq: cseq &+ UInt32(cut), ack: sseq, flags: 24, payload: Array(q[cut...])))
            #expect(frames(second.out).count == 1, "cut \(cut)")
            #expect(e.counts.questions == 1)
        }
    }

    @Test("One-byte segments reassemble, including across the length prefix")
    func oneByteSegments() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        var outs: [Out] = []
        for (i, byte) in q.enumerated() { outs += try send(&e, segment(seq: cseq &+ UInt32(i), ack: sseq, flags: 16, payload: [byte])).out }
        #expect(frames(outs).count == 1 && e.counts.questions == 1)
    }

    @Test("Coalesced and sequential questions on one connection are answered in order with matching IDs")
    func pipeliningAndReuse() throws {
        var e = try engine()
        var (cseq, sseq) = try open(&e)
        let both = framed(query(id: 1)) + framed(query(id: 2, type: 28))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: both))
        let f = frames(r.out)
        #expect(f.map { UInt16($0[0]) << 8 | UInt16($0[1]) } == [1, 2] && f[1].count > f[0].count)
        cseq &+= UInt32(both.count)
        sseq &+= UInt32(r.out.reduce(0) { $0 + $1.payload.count })
        _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 16))
        let third = framed(query(id: 3))
        let r3 = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: third))
        #expect(frames(r3.out).first.map { $0[1] } == 3 && r3.out[0].seq == sseq)
        #expect(e.counts.questions == 3 && e.counts.responsesAcknowledged == 2 && e.counts.handshakes == 1)
    }

    @Test("A duplicate of an acknowledged question is re-ACKed and never answered twice")
    func duplicateAfterAck() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q))
        let rlen = UInt32(r.out[0].payload.count)
        _ = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq &+ rlen, flags: 16))
        let dup = try send(&e, segment(seq: cseq, ack: sseq &+ rlen, flags: 24, payload: q))
        #expect(dup.out.count == 1 && dup.out[0].payload.isEmpty && dup.out[0].ack == cseq &+ UInt32(q.count))
        #expect(dup.events.isEmpty && e.counts.questions == 1 && e.counts.transportDuplicates == 1)
    }

    @Test("A duplicate before the response is acknowledged resends the original response at its original sequence")
    func duplicateBeforeAck() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q))
        let dup = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q))
        let data = dup.out.filter { !$0.payload.isEmpty }
        #expect(data.count == 1 && data[0].seq == sseq && data[0].payload == r.out[0].payload)
        #expect(e.counts.questions == 1 && e.counts.responsesQueued == 1)
    }

    @Test("A partially overlapping segment contributes only its new suffix")
    func partialOverlap() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, payload: Array(q[..<10])))
        let r = try send(&e, segment(seq: cseq &+ 4, ack: sseq, flags: 24, payload: Array(q[4...])))
        #expect(frames(r.out).count == 1 && e.counts.questions == 1 && e.counts.rejectedQuestions == 0)
    }

    @Test("An out-of-order segment is dropped with an ACK for RCV.NXT, and the retry is answered")
    func outOfOrder() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        let ooo = try send(&e, segment(seq: cseq &+ 5, ack: sseq, flags: 24, payload: Array(q[5...])))
        #expect(ooo.out.count == 1 && ooo.out[0].ack == cseq && e.counts.outOfOrder == 1)
        _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, payload: Array(q[..<5])))
        let r = try send(&e, segment(seq: cseq &+ 5, ack: sseq, flags: 24, payload: Array(q[5...])))
        #expect(frames(r.out).count == 1)
    }

    @Test("A lost response is retransmitted with backoff, then the connection is reset after the attempt bound")
    func responseRetransmission() throws {
        var limits = NetworkSpikeTCPLimits()
        limits.retransmissionAttempts = 2
        var e = try engine(limits: limits)
        let (cseq, sseq) = try open(&e)
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: framed(query())), now: 100)
        let result1 = e.tick(now: 1_099)
        #expect(result1.packets.isEmpty)
        let first = try e.tick(now: 1_100).packets.map(decode)
        #expect(first.count == 1 && first[0].seq == sseq && first[0].payload == r.out[0].payload)
        let result2 = e.tick(now: 3_099)
        #expect(result2.packets.isEmpty)
        let result3 = e.tick(now: 3_100)
        #expect(try result3.packets.map(decode).first?.payload == r.out[0].payload)
        let final = e.tick(now: 7_100)
        let rst = try final.packets.map(decode)
        #expect(rst.count == 1 && rst[0].rst && final.events == [.reset(0)])
        #expect(e.connectionCount == 0 && e.counts.retransmitExhausted == 1 && !e.counts.invalidatesCase)
    }

    @Test("A lost SYN-ACK is retransmitted unchanged")
    func synAckRetransmission() throws {
        var e = try engine()
        let a = try send(&e, segment(seq: 9, flags: 2)).out
        let b = try e.tick(now: 1_000).packets.map(decode)
        #expect(b == a && b[0].mss == 1_200)
        let dup = try send(&e, segment(seq: 9, flags: 2), now: 1_001).out
        #expect(dup == a && e.counts.synRetransmits == 1)
    }

    @Test("Replies respect the peer MSS and window, and resume on partial ACKs and window updates")
    func mssAndWindow() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e, mss: 40, window: 60)
        let q = framed(query(type: 28))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, window: 60, payload: q))
        #expect(r.out.map(\.payload.count) == [40, 20])
        let total = 2 + NetworkSpikeDNS.response(to: try NetworkSpikeDNS.question(Data(query(type: 28))), mode: .positive,
                                                 nonce: nonce, zone: .a, server: .second)!.count
        var got = r.out
        var acked: UInt32 = 0
        while got.reduce(0, { $0 + $1.payload.count }) < total {
            acked &+= 40
            let more = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq &+ acked, flags: 16, window: 60)).out
            #expect(more.allSatisfy { $0.payload.count <= 40 })
            #expect(!more.isEmpty)
            got += more
        }
        #expect(frames(got).count == 1)
    }

    @Test("A zero window holds the reply until the window opens")
    func zeroWindow() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e, window: 0)
        let q = framed(query())
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, window: 0, payload: q))
        #expect(r.out.count == 1 && r.out[0].payload.isEmpty)
        let opened = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq, flags: 16, window: 1_000)).out
        #expect(frames(opened).count == 1)
    }

    @Test("Client FIN, with or without data, gets the answer, then ACK and FIN; the final ACK closes; duplicate FIN is re-ACKed")
    func finHandling() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let q = framed(query())
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 25, payload: q))
        let fin = try #require(r.out.last)
        #expect(frames(r.out).count == 1 && fin.fin && fin.ack == cseq &+ UInt32(q.count) &+ 1)
        let dup = try send(&e, segment(seq: cseq, ack: sseq, flags: 25, payload: q))
        #expect(e.counts.questions == 1 && dup.out.contains { $0.payload.isEmpty || $0.fin })
        let closed = try send(&e, segment(seq: cseq &+ UInt32(q.count) &+ 1, ack: fin.seq &+ 1, flags: 16))
        #expect(closed.events.contains(.closed(0)) && e.connectionCount == 0)
    }

    @Test("RST rules: exact sequence resets, in-window gets a challenge ACK, out-of-window is ignored")
    func resetRules() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let outside = try send(&e, segment(seq: cseq &+ 100_000, flags: 4))
        #expect(outside.out.isEmpty && e.connectionCount == 1)
        let inside = try send(&e, segment(seq: cseq &+ 10, flags: 4))
        #expect(inside.out.count == 1 && inside.out[0].flags == 16 && e.counts.challengeACKs == 1 && e.connectionCount == 1)
        let exact = try send(&e, segment(seq: cseq, ack: sseq, flags: 4))
        #expect(exact.out.isEmpty && exact.events == [.reset(0)] && e.connectionCount == 0)
    }

    @Test("Unknown connections: ACK gets RST at SEG.ACK, no ACK gets RST|ACK, and a RST is never answered")
    func unknownConnections() throws {
        var e = try engine()
        let a = try send(&e, segment(seq: 10, ack: 77, flags: 16, payload: [1, 2])).out
        #expect(a.count == 1 && a[0].flags == 4 && a[0].seq == 77)
        let f = try send(&e, segment(seq: 10, flags: 1, payload: [1, 2])).out
        #expect(f.count == 1 && f[0].flags == 20 && f[0].seq == 0 && f[0].ack == 13)
        let result4 = try send(&e, segment(seq: 10, flags: 4))
        #expect(result4.out.isEmpty)
        #expect(e.counts.unknownSegments == 2 && e.connectionCount == 0)
    }

    @Test("A SYN on an established connection gets a challenge ACK; a new ISN during the handshake replaces it")
    func synRules() throws {
        var e = try engine()
        let (cseq, _) = try open(&e)
        let c = try send(&e, segment(seq: 1, flags: 2)).out
        #expect(c.count == 1 && c[0].flags == 16 && c[0].ack == cseq && e.counts.challengeACKs == 1)
        _ = try send(&e, segment(seq: 100, flags: 2, port: 50_001))
        let replaced = try send(&e, segment(seq: 900, flags: 2, port: 50_001)).out
        #expect(replaced.count == 1 && replaced[0].syn && replaced[0].ack == 901 && e.connectionCount == 2)
    }

    @Test("Table overflow refuses with RST|ACK and invalidates the case")
    func overflow() throws {
        var limits = NetworkSpikeTCPLimits()
        limits.connections = 2
        var e = try engine(limits: limits)
        for port: UInt16 in [1, 2] { _ = try send(&e, segment(seq: 1, flags: 2, port: port)) }
        let r = try send(&e, segment(seq: 1, flags: 2, port: 3)).out
        #expect(r.count == 1 && r[0].flags == 20 && r[0].ack == 2 && e.counts.tableOverflow == 1 && e.counts.invalidatesCase)
    }

    @Test("Malformed, fragmented, urgent and IPv6 traffic for the fixture is counted as a quality failure without a reply")
    func qualityFailures() throws {
        var e = try engine()
        let result5 = try send(&e, segment(seq: 1, flags: 2, badChecksum: true))
        #expect(result5.out.isEmpty)
        let result6 = try send(&e, segment(seq: 1, flags: 2, options: [2, 0, 0, 0]))
        #expect(result6.out.isEmpty)
        let result7 = try send(&e, segment(seq: 1, flags: 2, options: [8, 12, 0, 0]))
        #expect(result7.out.isEmpty)
        let result8 = try send(&e, segment(seq: 1, flags: 2, dataOffset: 15))
        #expect(result8.out.isEmpty)
        let result9 = try send(&e, segment(seq: 1, flags: 2, fragment: true))
        #expect(result9.out.isEmpty)
        let result10 = try send(&e, segment(seq: 1, flags: 34))
        #expect(result10.out.isEmpty)
        #expect(e.counts.malformed == 4 && e.counts.fragments == 1 && e.counts.unsupported == 1 && e.connectionCount == 0)
        var v6 = Data([0, 0, 0, 30, 0x60, 0, 0, 0, 0, 20, 6, 64]) + Data(repeating: 0, count: 16)
        v6 += Data(NetworkSpikeDNSServer.second.ipv6) + Data(repeating: 0, count: 20)
        let result11 = e.receive(v6, now: 0)
        #expect(result11 == NetworkSpikeTCPStep())
        #expect(e.counts.unsupported == 2)
        let result12 = e.receive(segment(seq: 1, flags: 2, destination: [192, 0, 2, 99]), now: 0)
        #expect(result12 == nil)
    }

    @Test("Valid unsupported options are ignored, not fatal")
    func ignoredOptions() throws {
        var e = try engine()
        let r = try send(&e, segment(seq: 1, flags: 2, options: [1, 3, 3, 7, 4, 2, 8, 10] + Array(repeating: 0, count: 8) + [0, 0, 0, 0])).out
        #expect(r.count == 1 && r[0].syn && r[0].mss == 1_200 && !e.counts.invalidatesCase)
    }

    @Test("Unrelated names are consumed without an answer; malformed questions are critical; bad frame lengths reset")
    func frameRules() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let other = framed(query(domain: "elsewhere.a.test"))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: other))
        #expect(frames(r.out).isEmpty && e.counts.unrelatedQuestions == 1 && !e.counts.invalidatesCase)
        let bad = framed(Array(repeating: 0, count: 12))
        _ = try send(&e, segment(seq: cseq &+ UInt32(other.count), ack: sseq, flags: 24, payload: bad))
        #expect(e.counts.rejectedQuestions == 1 && e.counts.invalidatesCase)
        let zero = try send(&e, segment(seq: cseq &+ UInt32(other.count + bad.count), ack: sseq, flags: 24, payload: [0, 0]))
        #expect(zero.out.contains { $0.rst } && e.counts.malformedFrames == 1 && e.connectionCount == 0)
    }

    @Test("The per-connection message bound resets and invalidates the case")
    func messageLimit() throws {
        var limits = NetworkSpikeTCPLimits()
        limits.messagesPerConnection = 1
        var e = try engine(limits: limits)
        let (cseq, sseq) = try open(&e)
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: framed(query(id: 1)) + framed(query(id: 2))))
        #expect(r.out.contains { $0.rst } && e.counts.messageLimit == 1 && e.counts.invalidatesCase && e.connectionCount == 0)
    }

    @Test("Held first SYN: no SYN-ACK, retransmits counted, later connections normal, release resumes")
    func holdFirstSYN() throws {
        var e = try engine()
        e.arm(.firstSYN)
        let held = try send(&e, segment(seq: 1, flags: 2))
        #expect(held.out.isEmpty && held.events == [.heldSYN])
        let result13 = try send(&e, segment(seq: 1, flags: 2))
        #expect(result13.out.isEmpty && e.counts.heldSYNRetransmits == 1)
        let result14 = try send(&e, segment(seq: 1, flags: 2, port: 50_002))
        #expect(result14.out.first?.syn == true)
        e.release()
        let result15 = try send(&e, segment(seq: 1, flags: 2))
        #expect(result15.out.first?.syn == true)
    }

    @Test("Held question: earlier partial bytes stay ACKed, the completing segment is withheld unACKed, release answers once")
    func holdQuestion() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        e.arm(.completeQuestion)
        let q = framed(query())
        let part = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, payload: [q[0]]))
        #expect(part.out.count == 1 && part.out[0].ack == cseq &+ 1)
        let held = try send(&e, segment(seq: cseq &+ 1, ack: sseq, flags: 24, payload: Array(q[1...])))
        #expect(held.out.isEmpty && held.events == [.heldQuestion(0)] && e.counts.questions == 0)
        let result16 = try send(&e, segment(seq: cseq &+ 1, ack: sseq, flags: 24, payload: Array(q[1...])))
        #expect(result16.out.isEmpty)
        #expect(e.counts.heldRetransmits == 1)
        e.release()
        let r = try send(&e, segment(seq: cseq &+ 1, ack: sseq, flags: 24, payload: Array(q[1...])))
        #expect(frames(r.out).count == 1 && e.counts.questions == 1)
    }

    @Test("Sequence numbers wrap on both sides through a full exchange")
    func wraparound() throws {
        var e = try engine(seed: 0xffff_fff0)
        let (cseq, sseq) = try open(&e, isn: 0xffff_fff8)
        let q = framed(query())
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q))
        #expect(frames(r.out).count == 1)
        let len = UInt32(r.out[0].payload.count)
        let a = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq &+ len, flags: 16))
        #expect(a.events == [.responseAcknowledged(0)])
        let r2 = try send(&e, segment(seq: cseq &+ UInt32(q.count), ack: sseq &+ len, flags: 24, payload: framed(query(id: 9))))
        #expect(frames(r2.out).count == 1 && r2.out[0].seq == sseq &+ len)
    }

    @Test("Handshake and idle lifetimes expire connections")
    func lifetimes() throws {
        var e = try engine()
        _ = try send(&e, segment(seq: 1, flags: 2, port: 1))
        let h = e.tick(now: 10_000)
        #expect(h.events == [.expired(0)] && h.packets.isEmpty)
        _ = try open(&e, port: 2)
        let i = e.tick(now: 30_000)
        let expiredOut = try i.packets.map(decode)
        #expect(i.events == [.expired(1)] && expiredOut.first?.rst == true && e.connectionCount == 0)
    }

    @Test("SYN data is not acknowledged, and a truncation answer mode is refused")
    func synDataAndMode() throws {
        var e = try engine()
        let r = try send(&e, segment(seq: 1, flags: 2, payload: [1, 2, 3])).out
        #expect(r[0].ack == 2 && e.counts.synData == 1)
        #expect(throws: NetworkSpikeTCPError.truncatedAnswer) { try engine(mode: .truncated) }
    }

    @Test("completesQuestion needs a complete strict nonce frame")
    func completes() {
        let q = framed(query())
        #expect(NetworkSpikeTunnelTCP.completesQuestion(q, nonce: nonce, zone: .a))
        #expect(!NetworkSpikeTunnelTCP.completesQuestion(Array(q.dropLast()), nonce: nonce, zone: .a))
        #expect(NetworkSpikeTunnelTCP.completesQuestion(framed(query(domain: "x.a.test")) + q, nonce: nonce, zone: .a))
        #expect(!NetworkSpikeTunnelTCP.completesQuestion(framed(query(domain: "x.a.test")), nonce: nonce, zone: .a))
    }

    @Test("A critical frame before the nonce frame is never hidden by the question hold; retransmission cannot recount or clear it")
    func holdHonoursQualityPolicy() throws {
        let critical: [[UInt8]] = [Array(repeating: 0, count: 12), query(type: 64, domain: "_dns.resolver.arpa")]
        for prefix in critical {
            var e = try engine()
            let (cseq, sseq) = try open(&e)
            e.arm(.completeQuestion)
            let payload = framed(prefix) + framed(query())
            let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: payload))
            #expect(!r.events.contains(.heldQuestion(0)) && e.counts.heldQuestions == 0)
            #expect(e.counts.rejectedQuestions == 1 && e.counts.invalidatesCase)
            _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: payload))
            #expect(e.counts.rejectedQuestions == 1 && e.counts.invalidatesCase && e.counts.heldQuestions == 0)
        }
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        e.arm(.completeQuestion)
        let benign = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: framed(query(domain: "x.a.test")) + framed(query())))
        #expect(benign.events == [.heldQuestion(0)] && benign.out.isEmpty && !e.counts.invalidatesCase)
    }

    @Test("An exact ACK of the SYN-ACK with an out-of-window sequence does not complete the handshake")
    func handshakeSequenceCheck() throws {
        var e = try engine()
        let iss = try send(&e, segment(seq: 7, flags: 2)).out[0].seq
        let bad = try send(&e, segment(seq: 100_000, ack: iss &+ 1, flags: 16))
        #expect(bad.events.isEmpty && bad.out.count == 1 && bad.out[0].flags == 16 && e.counts.handshakes == 0)
        let again = try e.tick(now: 1_000).packets.map(decode)
        #expect(again.count == 1 && again[0].syn)
        let ok = try send(&e, segment(seq: 8, ack: iss &+ 1, flags: 16), now: 1_001)
        #expect(ok.events == [.established(0)] && e.counts.handshakes == 1)
        _ = try send(&e, segment(seq: 8, ack: iss &+ 1, flags: 16), now: 1_002)
        #expect(e.counts.handshakes == 1)

        var w = try engine()
        let wiss = try send(&w, segment(seq: 0xffff_ffff, flags: 2)).out[0].seq
        let before = try send(&w, segment(seq: 0xffff_fffe, ack: wiss &+ 1, flags: 16))
        #expect(before.events.isEmpty && w.counts.handshakes == 0)
        let atWrap = try send(&w, segment(seq: 0, ack: wiss &+ 1, flags: 16))
        #expect(atWrap.events == [.established(0)])
    }

    @Test("After peer FIN no text is parsed: LAST-ACK before the final ACK, and CLOSE-WAIT behind a zero window")
    func noTextAfterFIN() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let fin = try send(&e, segment(seq: cseq, ack: sseq, flags: 17)).out
        #expect(fin.count == 1 && fin[0].fin && fin[0].ack == cseq &+ 1)
        let late = try send(&e, segment(seq: cseq &+ 1, ack: sseq, flags: 24, payload: framed(query())))
        #expect(late.events.isEmpty && late.out.allSatisfy { $0.payload.isEmpty } && e.counts.questions == 0)
        #expect(e.counts.dataAfterFIN == 1 && e.counts.invalidatesCase)
        let dupFIN = try send(&e, segment(seq: cseq, ack: sseq, flags: 17)).out
        #expect(dupFIN.count == 1 && dupFIN[0].ack == cseq &+ 1 && dupFIN[0].payload.isEmpty)
        let closed = try send(&e, segment(seq: cseq &+ 1, ack: sseq &+ 1, flags: 16))
        #expect(closed.events == [.closed(0)])

        var z = try engine()
        let (zc, zs) = try open(&z, window: 0)
        let q = framed(query(id: 1))
        let r = try send(&z, segment(seq: zc, ack: zs, flags: 25, window: 0, payload: q))
        #expect(r.out.count == 1 && !r.out[0].fin && r.out[0].payload.isEmpty && z.counts.questions == 1)
        let after = zc &+ UInt32(q.count) &+ 1
        let ignored = try send(&z, segment(seq: after, ack: zs, flags: 24, window: 0, payload: framed(query(id: 2))))
        #expect(ignored.events.isEmpty && z.counts.questions == 1 && z.counts.dataAfterFIN == 1)
        let opened = try send(&z, segment(seq: after, ack: zs, flags: 16, window: 4_000)).out
        let f = frames(opened)
        #expect(f.count == 1 && f[0][1] == 1 && opened.last?.fin == true)
    }

    @Test("Limits are bounded above and below, options after the handshake are unsupported, and oversize fixture packets are quality failures")
    func boundsAndOptions() throws {
        for change: (inout NetworkSpikeTCPLimits) -> Void in [{ $0.connections = 65 }, { $0.retransmissionMilliseconds = 0 },
                                                              { $0.retransmissionAttempts = 17 }, { $0.idleLifetimeMilliseconds = 0 },
                                                              { $0.messagesPerConnection = 0 }, { $0.receiveWindow = 100 }] {
            var limits = NetworkSpikeTCPLimits()
            change(&limits)
            #expect(throws: NetworkSpikeTCPError.limits) { try engine(limits: limits) }
        }
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        let ts = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, options: [1, 1, 8, 10] + Array(repeating: 0, count: 8)))
        #expect(ts.out.isEmpty && e.counts.unsupported == 1)
        let big = segment(seq: 1, flags: 2, payload: Array(repeating: 0, count: 2_100))
        let r = e.receive(big, now: 0)
        #expect(r == NetworkSpikeTCPStep() && e.counts.malformed == 1)
        let elsewhere = e.receive(segment(seq: 1, flags: 2, payload: Array(repeating: 0, count: 2_100), destination: [192, 0, 2, 99]), now: 0)
        #expect(elsewhere == nil)
    }

    @Test("The TCP counter table names every counter exactly once")
    func countFields() {
        let labels = Mirror(reflecting: NetworkSpikeTCPCounts()).children.compactMap(\.label)
        #expect(Set(labels) == Set(NetworkSpikeTCPCounts.fields.map(\.0)) && labels.count == NetworkSpikeTCPCounts.fields.count)
    }

    @Test("TCP counts round-trip and decode strictly: missing, extra and oversized values are refused")
    func countCodec() throws {
        var counts = NetworkSpikeTCPCounts()
        counts.bump(\.questions); counts.bump(\.handshakes); counts.bump(\.malformed)
        let data = try JSONEncoder().encode(counts)
        #expect(try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: data) == counts)
        var raw = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        for change: (inout [String: Any]) -> Void in [{ $0["questions"] = nil }, { $0["extra"] = 0 },
                                                     { $0["questions"] = NetworkSpikeCaptureCounts.maximumCount + 1 }] {
            var copy = raw
            change(&copy)
            let bad = try JSONSerialization.data(withJSONObject: copy)
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: bad) }
        }
        raw["questions"] = 0
        #expect(try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: JSONSerialization.data(withJSONObject: raw)).questions == 0)
    }

    @Test("Fixture counts: TCP is nil when unmeasured (legacy records), round-trips when present, and its quality failures invalidate")
    func fixtureCountsTCP() throws {
        let legacy = try JSONEncoder().encode(NetworkSpikeFixtureCounts())
        #expect(!String(decoding: legacy, as: UTF8.self).contains("\"tcp\""))
        #expect(try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: legacy).tcp == nil)
        var fixture = NetworkSpikeFixtureCounts()
        var tcp = NetworkSpikeTCPCounts()
        tcp.bump(\.questions)
        fixture.setTCP(tcp)
        #expect(!fixture.invalidatesCase)
        let decoded = try JSONDecoder().decode(NetworkSpikeFixtureCounts.self, from: JSONEncoder().encode(fixture))
        #expect(decoded == fixture && decoded.tcp?.questions == 1)
        tcp.bump(\.dataAfterFIN)
        fixture.setTCP(tcp)
        #expect(fixture.invalidatesCase)
        let record = try NetworkSpikeRecord(caseID: .udpTruncation, method: .getaddrinfo, confidence: .measured, observation: .tcpAttempt,
            macOSBuild: try .init("26B131"), elapsedMilliseconds: 1, capture: .init(), fixture: fixture)
        #expect(record.disposition == .inconclusive)
    }

    @Test("Fixture count deltas and sums keep TCP unmeasured unless an engine ran")
    func fixtureCountsArithmetic() throws {
        let none = NetworkSpikeFixtureCounts()
        #expect(try none.delta(from: none).tcp == nil && none.adding(none).tcp == nil)
        var before = NetworkSpikeFixtureCounts()
        var tcp = NetworkSpikeTCPCounts()
        before.setTCP(tcp)
        tcp.bump(\.questions); tcp.bump(\.questions)
        var after = before
        after.setTCP(tcp)
        #expect(try after.delta(from: before).tcp?.questions == 2)
        #expect(throws: NetworkSpikeValidationError.count) { try after.delta(from: none) }
        #expect(try none.adding(after).tcp?.questions == 2 && after.adding(none).tcp?.questions == 2)
        #expect(try after.adding(after).tcp?.questions == 4)
    }

    @Test("A new query keeps the connection open but answers only the new nonce")
    func setQuery() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        e.setQuery(try NetworkSpikeNonce(hex: "fedcba9876543210"))
        let old = framed(query(id: 1))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: old))
        #expect(frames(r.out).isEmpty && e.counts.unrelatedQuestions == 1 && e.counts.questions == 0)
        let fresh = word(2) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name("nfedcba9876543210.probe.a.test") + word(1) + word(1)
        let r2 = try send(&e, segment(seq: cseq &+ UInt32(old.count), ack: sseq, flags: 24, payload: framed(fresh)))
        #expect(frames(r2.out).count == 1 && e.counts.questions == 1 && e.counts.handshakes == 1)
    }

    @Test("A saturated counter refuses window deltas instead of hiding events, for quality and event fields alike")
    func saturation() throws {
        for path in [\NetworkSpikeTCPCounts.malformed, \NetworkSpikeTCPCounts.questions] {
            var before = NetworkSpikeTCPCounts()
            before[keyPath: path] = NetworkSpikeCaptureCounts.maximumCount
            var after = before
            after.bump(path)
            #expect(before.saturated && after[keyPath: path] == NetworkSpikeCaptureCounts.maximumCount)
            #expect(throws: NetworkSpikeValidationError.count) { try after.delta(from: before) }
            #expect(throws: NetworkSpikeValidationError.count) { try before.delta(from: NetworkSpikeTCPCounts()) }
            var fixtureBefore = NetworkSpikeFixtureCounts(), fixtureAfter = NetworkSpikeFixtureCounts()
            fixtureBefore.setTCP(before); fixtureAfter.setTCP(after)
            #expect(throws: NetworkSpikeValidationError.count) { try fixtureAfter.delta(from: fixtureBefore) }
        }
        var low = NetworkSpikeTCPCounts(), high = NetworkSpikeTCPCounts()
        high.bump(\.questions)
        #expect(throws: NetworkSpikeValidationError.count) { try low.delta(from: high) }
        low.questions = NetworkSpikeCaptureCounts.maximumCount - 1
        #expect(throws: NetworkSpikeValidationError.count) { try low.adding(high).adding(high) }
        #expect(try high.delta(from: NetworkSpikeTCPCounts()).questions == 1)
    }

    @Test("Tunnel SYNs combine the UDP fixture and the engine, so a timed-out lookup with engine SYNs is a TCP attempt")
    func tunnelSYNTotal() throws {
        var engineOnly = NetworkSpikeFixtureCounts()
        var tcp = NetworkSpikeTCPCounts()
        tcp.bump(\.syns); tcp.bump(\.syns)
        engineOnly.setTCP(tcp)
        let engineTotal = try engineOnly.tunnelSYNs()
        #expect(engineOnly.tcpSYNs == 0 && engineTotal == 2)
        #expect(NetworkSpikeInterpretation.observation(outcome: .deadline, receipts: 0, tunnelSYNs: engineTotal) == .tcpAttempt)
        var legacy = NetworkSpikeFixtureCounts()
        try legacy.account(.init(result: .tcpSYN, targetsFixture: true))
        let legacyTotal = try legacy.tunnelSYNs()
        #expect(legacy.tcp == nil && legacyTotal == 1)
        let noneTotal = try NetworkSpikeFixtureCounts().tunnelSYNs()
        #expect(noneTotal == 0)
        #expect(NetworkSpikeInterpretation.observation(outcome: .deadline, receipts: 0, tunnelSYNs: noneTotal) == .timeout)
    }

    private func workingInputs() throws -> (NetworkSpikeFixtureCounts, NetworkSpikeCaptureCounts) {
        var fixture = NetworkSpikeFixtureCounts()
        try fixture.account(.init(result: .udpQuery(type: 1, response: nil), targetsFixture: true))
        var tcp = NetworkSpikeTCPCounts()
        for path in [\NetworkSpikeTCPCounts.syns, \.handshakes, \.questions, \.responsesQueued, \.responsesAcknowledged] { tcp.bump(path) }
        fixture.setTCP(tcp)
        return (fixture, try NetworkSpikeCaptureCounts(tcp: NetworkSpikeCaptureTCPCounts()))
    }

    @Test("Only an observed tcpAnswered passes; missing provenance or exposure with a positive answer is inconclusive, never a failure")
    func tcpWorkingVerdict() throws {
        let (fixture, capture) = try workingInputs()
        func verdict(_ outcome: NetworkSpikeLookupOutcome = .firstAnswer, _ f: NetworkSpikeFixtureCounts? = nil, _ c: NetworkSpikeCaptureCounts? = nil,
                     prerequisites: Bool = true, covered: Bool = true) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
            NetworkSpikeInterpretation.tcpWorking(outcome: outcome, fixture: f ?? fixture, capture: c ?? capture,
                                                  prerequisites: prerequisites, captureCovered: covered)
        }
        #expect(verdict() == (.tcpAnswered, .observed))
        for outcome in [NetworkSpikeLookupOutcome.secondAnswer, .otherAnswer, .noSuchHost, .temporaryFailure] {
            #expect(verdict(outcome) == (.tcpUnanswered, .observed))
        }
        #expect(verdict(.deadline) == (.tcpUnanswered, .inconclusive))
        for path in [\NetworkSpikeTCPCounts.handshakes, \.questions, \.responsesQueued, \.responsesAcknowledged] {
            var f = fixture, tcp = try #require(fixture.tcp)
            tcp[keyPath: path] = 0
            f.setTCP(tcp)
            #expect(verdict(.firstAnswer, f) == (.tcpUnanswered, .inconclusive))
        }
        var noUDP = NetworkSpikeFixtureCounts(); noUDP.setTCP(try #require(fixture.tcp))
        #expect(verdict(.firstAnswer, noUDP) == (.tcpUnanswered, .inconclusive))
        #expect(verdict(.firstAnswer, NetworkSpikeFixtureCounts()) == (.tcpUnanswered, .inconclusive))
        #expect(verdict(.firstAnswer, nil, try NetworkSpikeCaptureCounts()) == (.tcpUnanswered, .inconclusive))
        #expect(verdict(prerequisites: false) == (.tcpAnswered, .inconclusive))
        #expect(verdict(covered: false) == (.tcpAnswered, .inconclusive))
        for path in [\NetworkSpikeCaptureTCPCounts.serverTCPSYNs, \.otherTCPSYNs, \.serverTCPDataSegments, \.otherTCPDataSegments,
                     \.controlTCPSegments, \.matchedPhysicalTCPQueries] {
            var streams = NetworkSpikeCaptureTCPCounts(); try streams.increment(path)
            if path == \.matchedPhysicalTCPQueries { try streams.increment(\.serverTCPDataSegments) }
            #expect(verdict(.firstAnswer, nil, try NetworkSpikeCaptureCounts(tcp: streams)) == (.tcpUnanswered, .inconclusive))
        }
        #expect(verdict(.firstAnswer, nil, try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: 1, tcp: .init())) == (.tcpUnanswered, .inconclusive))
        #expect(verdict(.firstAnswer, nil, try NetworkSpikeCaptureCounts(physicalTCPSYNs: 1, tcp: .init())) == (.tcpUnanswered, .inconclusive))
        var bad = fixture, badTCP = try #require(fixture.tcp)
        badTCP.bump(\.malformed); bad.setTCP(badTCP)
        #expect(verdict(.firstAnswer, bad) == (.tcpAnswered, .inconclusive))
        var capped = fixture, cappedTCP = try #require(fixture.tcp)
        cappedTCP.questions = NetworkSpikeCaptureCounts.maximumCount; capped.setTCP(cappedTCP)
        #expect(verdict(.firstAnswer, capped).1 == .inconclusive)
    }
}

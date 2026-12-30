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
        e.arm(.firstSYN, generation: 1)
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
        e.arm(.completeQuestion, generation: 1)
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

    @Test("matchedQuestion returns the range of the first complete strict nonce frame")
    func completes() {
        let q = framed(query())
        let benign = framed(query(domain: "x.a.test"))
        #expect(NetworkSpikeTunnelTCP.matchedQuestion(q, nonce: nonce, zone: .a) == 0..<q.count)
        #expect(NetworkSpikeTunnelTCP.matchedQuestion(Array(q.dropLast()), nonce: nonce, zone: .a) == nil)
        #expect(NetworkSpikeTunnelTCP.matchedQuestion(benign + q, nonce: nonce, zone: .a) == benign.count..<(benign.count + q.count))
        #expect(NetworkSpikeTunnelTCP.matchedQuestion(q + framed(query(id: 2)), nonce: nonce, zone: .a) == 0..<q.count)
        #expect(NetworkSpikeTunnelTCP.matchedQuestion(benign, nonce: nonce, zone: .a) == nil)
    }

    @Test("A critical frame before the nonce frame is never hidden by the question hold; retransmission cannot recount or clear it")
    func holdHonoursQualityPolicy() throws {
        let critical: [[UInt8]] = [Array(repeating: 0, count: 12), query(type: 64, domain: "_dns.resolver.arpa")]
        for prefix in critical {
            var e = try engine()
            let (cseq, sseq) = try open(&e)
            e.arm(.completeQuestion, generation: 1)
            let payload = framed(prefix) + framed(query())
            let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: payload))
            #expect(!r.events.contains(.heldQuestion(0)) && e.counts.heldQuestions == 0)
            #expect(e.counts.rejectedQuestions == 1 && e.counts.invalidatesCase)
            _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: payload))
            #expect(e.counts.rejectedQuestions == 1 && e.counts.invalidatesCase && e.counts.heldQuestions == 0)
        }
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        e.arm(.completeQuestion, generation: 1)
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

/// Held-flow anchors and generation-bound arming.
extension NetworkSpikeTunnelTCPTests {
    private func tagged(seed: UInt32 = 1_000) throws -> NetworkSpikeTunnelTCP {
        try NetworkSpikeTunnelTCP(nonce: nonce, zone: .a, server: .second, answerMode: .positive, isnSeed: seed, tag: 77)
    }
    private func trigger(_ e: inout NetworkSpikeTunnelTCP, _ packet: Data) throws -> NetworkSpikeTCPAnchor? {
        let received = e.receive(packet, now: 0)
        let step = try #require(received)
        return step.trigger
    }
    /// An IPv4 UDP query from the test client to the second server.
    private func udp(_ dns: [UInt8], port: UInt16 = 40_000) -> Data {
        let dst = NetworkSpikeDNSServer.second.ipv4
        let transport = word(port) + word(53) + word(UInt16(8 + dns.count)) + [0, 0] + dns
        var ip: [UInt8] = [0x45, 0] + word(UInt16(20 + transport.count)) + [0, 0, 0x40, 0, 64, 17, 0, 0] + client + dst
        ip.replaceSubrange(10..<12, with: word(checksum(ip)))
        return Data([0, 0, 0, 2] + ip + transport)
    }

    @Test("A held SYN's anchor names the full tuple, epoch, engine, generation and kind, with no frame")
    func synAnchor() throws {
        var e = try tagged()
        e.arm(.firstSYN, generation: 4)
        let anchorValue = try trigger(&e, segment(seq: 0xdead_beef, flags: 2, port: 50_123))
        let anchor = try #require(anchorValue)
        #expect(anchor == NetworkSpikeTCPAnchor(client: client, clientPort: 50_123, server: NetworkSpikeDNSServer.second.ipv4, serverPort: 53,
                                                clientISN: 0xdead_beef, engine: 77, generation: 4, hold: .firstSYN, frame: nil))
        let value1 = try trigger(&e, segment(seq: 0xdead_beef, flags: 2, port: 50_123))
        #expect(value1 == nil && e.counts.heldSYNRetransmits == 1)
    }

    @Test("A held SYN's retransmission is matched by tuple and ISN: another ISN on that tuple is a new connection")
    func heldEpochIdentity() throws {
        var e = try tagged()
        e.arm(.firstSYN, generation: 1)
        _ = try send(&e, segment(seq: 10, flags: 2))
        let other = try send(&e, segment(seq: 99, flags: 2))
        #expect(other.out.first?.syn == true && e.counts.heldSYNRetransmits == 0)
    }

    @Test("A question checkpoint locates the matched frame after benign, split and earlier frames")
    func questionCheckpoints() throws {
        let q = framed(query())
        let benign = [framed(query(domain: "x.a.test")), framed(query(type: 12, domain: "b._dns-sd._udp.a.test"))]
        for prefix in benign {
            var e = try tagged()
            let (cseq, sseq) = try open(&e)
            e.arm(.completeQuestion, generation: 2)
            let anchorValue = try trigger(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: prefix + q))
            let anchor = try #require(anchorValue)
            #expect(anchor.frame == NetworkSpikeTCPFrameCheckpoint(start: cseq &+ UInt32(prefix.count), bytes: q))
            #expect(anchor.clientISN == cseq &- 1 && anchor.generation == 2 && anchor.hold == .completeQuestion)
        }
        // A benign frame split across segments: its first half is acknowledged and buffered.
        var split = try tagged()
        let (cseq, sseq) = try open(&split)
        split.arm(.completeQuestion, generation: 1)
        let prefix = benign[0]
        _ = try send(&split, segment(seq: cseq, ack: sseq, flags: 24, payload: Array(prefix.prefix(5))))
        let rest = Array(prefix.dropFirst(5)) + q
        let anchorValue = try trigger(&split, segment(seq: cseq &+ 5, ack: sseq, flags: 24, payload: rest))
        let anchor = try #require(anchorValue)
        #expect(anchor.frame == NetworkSpikeTCPFrameCheckpoint(start: cseq &+ UInt32(prefix.count), bytes: q))
        // Two coalesced nonce questions: the first is held.
        var two = try tagged()
        let (tseq, tsack) = try open(&two)
        two.arm(.completeQuestion, generation: 1)
        let second = framed(query(id: 2))
        let firstValue = try trigger(&two, segment(seq: tseq, ack: tsack, flags: 24, payload: q + second))
        let first = try #require(firstValue)
        #expect(first.frame == NetworkSpikeTCPFrameCheckpoint(start: tseq, bytes: q))
    }

    @Test("On a reused connection the checkpoint follows the consumed frames, and wraps modulo 2^32")
    func reuseAndWrap() throws {
        var e = try tagged()
        let (cseq, sseq) = try open(&e, isn: 0xffff_fff0)
        let q1 = framed(query(id: 1))
        let r = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: q1))
        let len = UInt32(try #require(r.out.first).payload.count)
        e.arm(.completeQuestion, generation: 3)
        let q2 = framed(query(id: 2))
        let next = cseq &+ UInt32(q1.count)
        let anchorValue = try trigger(&e, segment(seq: next, ack: sseq &+ len, flags: 24, payload: q2))
        let anchor = try #require(anchorValue)
        #expect(anchor.frame == NetworkSpikeTCPFrameCheckpoint(start: next, bytes: q2))
        #expect(next < cseq && anchor.clientISN == 0xffff_fff0)
    }

    @Test("A known earlier epoch never triggers an armed SYN hold; a fresh SYN does; disarm cancels")
    func staleEpoch() throws {
        var e = try tagged()
        _ = try send(&e, segment(seq: 1, flags: 2))
        _ = try send(&e, segment(seq: 2, flags: 4))
        #expect(e.connectionCount == 0)
        e.arm(.firstSYN, generation: 1)
        let stale = e.receive(segment(seq: 1, flags: 2), now: 0)
        #expect(stale?.trigger == nil && e.counts.staleSYNs == 1 && e.counts.heldSYNs == 0)
        let value2 = try trigger(&e, segment(seq: 1, flags: 2, port: 50_001))?.clientPort
        #expect(value2 == 50_001)
        var d = try tagged()
        d.arm(.firstSYN, generation: 1)
        d.disarm()
        let answered = try send(&d, segment(seq: 1, flags: 2))
        #expect(answered.out.first?.syn == true && d.counts.heldSYNs == 0)
    }

    @Test("Counts decode the first schema without the added keys, and refuse any other key set, including a partial one")
    func legacyCounts() throws {
        var counts = NetworkSpikeTCPCounts()
        counts.bump(\.handshakes)
        let full = try JSONDecoder().decode([String: UInt32].self, from: JSONEncoder().encode(counts))
        var legacy = full
        legacy["staleSYNs"] = nil
        legacy["epochHistoryLimit"] = nil
        let decoded = try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: JSONEncoder().encode(legacy))
        #expect(decoded == counts)
        var missing = legacy
        missing["handshakes"] = nil
        #expect(throws: NetworkSpikeValidationError.count) { try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: JSONEncoder().encode(missing)) }
        var partial = full
        partial["staleSYNs"] = nil
        #expect(throws: NetworkSpikeValidationError.count) { try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: JSONEncoder().encode(partial)) }
        var extra = full
        extra["unknown"] = 0
        #expect(throws: NetworkSpikeValidationError.count) { try JSONDecoder().decode(NetworkSpikeTCPCounts.self, from: JSONEncoder().encode(extra)) }
    }

    private func armed(_ hold: NetworkSpikeTCPHold = .firstSYN, generation: UInt64 = 1) throws -> NetworkSpikeFaultArming {
        var a = NetworkSpikeFaultArming()
        try a.begin(nonce: nonce, hold: hold, generation: generation, engine: 77)
        let written = a.written(.init(generation: generation, nonce: nonce), currentNonce: nonce)
        try #require(written?.hold == hold)
        return a
    }
    private func anchor(_ generation: UInt64 = 1, engine: UInt64 = 77, hold: NetworkSpikeTCPHold = .firstSYN,
                        port: UInt16 = 1) -> NetworkSpikeTCPAnchor {
        .init(client: client, clientPort: port, server: NetworkSpikeDNSServer.second.ipv4, serverPort: 53, clientISN: 1,
              engine: engine, generation: generation, hold: hold, frame: nil)
    }

    @Test("Arming needs a rising generation; only the pending nonce's truncated answer from the engine's server is tagged")
    func armingTags() throws {
        var a = NetworkSpikeFaultArming()
        let stale = try NetworkSpikeNonce(hex: "fedcba9876543210")
        try a.begin(nonce: nonce, hold: .firstSYN, generation: 2, engine: 77)
        #expect(throws: NetworkSpikeValidationError.schema) { try a.begin(nonce: nonce, hold: .firstSYN, generation: 2, engine: 77) }
        let truncated = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: .second, mode: .truncated)
        #expect(a.tag(for: truncated.observe(udp(query())).result, fixture: truncated) == .init(generation: 2, nonce: nonce))
        let old = truncated.observe(udp(query(domain: stale.label + ".probe.a.test"))).result
        #expect(a.tag(for: old, fixture: truncated) == nil)
        let positive = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: .second, mode: .positive)
        #expect(a.tag(for: positive.observe(udp(query())).result, fixture: positive) == nil)
        let other = NetworkSpikeTunnelDNS(nonce: stale, zone: .a, server: .second, mode: .truncated)
        #expect(a.tag(for: other.observe(udp(query(domain: stale.label + ".probe.a.test"))).result, fixture: other) == nil)
    }

    @Test("A written tag arms once, only for the current generation and nonce; end before the write cancels it")
    func armingWrites() throws {
        var a = NetworkSpikeFaultArming()
        let later = try NetworkSpikeNonce(hex: "fedcba9876543210")
        try a.begin(nonce: nonce, hold: .completeQuestion, generation: 1, engine: 77)
        let old = NetworkSpikeFaultArming.ReplyTag(generation: 1, nonce: nonce)
        try a.begin(nonce: later, hold: .completeQuestion, generation: 2, engine: 77)
        let fromOld = a.written(old, currentNonce: later)
        #expect(fromOld == nil && a.isPending)
        let tag = NetworkSpikeFaultArming.ReplyTag(generation: 2, nonce: later)
        let wrongNonce = a.written(tag, currentNonce: nonce)
        #expect(wrongNonce == nil && a.isPending)
        let first = a.written(tag, currentNonce: later)
        #expect(first?.hold == .completeQuestion && first?.generation == 2 && !a.isPending)
        let duplicate = a.written(tag, currentNonce: later)
        #expect(duplicate == nil)
        var cancelled = NetworkSpikeFaultArming()
        try cancelled.begin(nonce: nonce, hold: .firstSYN, generation: 1, engine: 77)
        cancelled.end()
        let afterEnd = cancelled.written(.init(generation: 1, nonce: nonce), currentNonce: nonce)
        #expect(afterEnd == nil && !cancelled.isPending)
    }

    @Test("A trigger latches only once armed, for the armed generation, engine and hold kind, and is taken once")
    func armingTriggers() throws {
        var early = NetworkSpikeFaultArming()
        try early.begin(nonce: nonce, hold: .firstSYN, generation: 1, engine: 77)
        early.offer(anchor())
        let beforeWrite = early.take(generation: 1)
        #expect(beforeWrite == nil)
        var a = try armed()
        let none = a.take(generation: 1)
        #expect(none == nil)
        a.offer(anchor(0))
        a.offer(anchor(engine: 78))
        a.offer(anchor(hold: .completeQuestion))
        let rejected = a.take(generation: 1)
        #expect(rejected == nil)
        a.offer(anchor(port: 1))
        a.offer(anchor(port: 2))
        let wrongGeneration = a.take(generation: 2)
        #expect(wrongGeneration == nil)
        let taken = a.take(generation: 1)
        #expect(taken?.clientPort == 1)
        a.offer(anchor(port: 3))
        let again = a.take(generation: 1)
        #expect(again == nil)
        // A new rising generation works again.
        try a.begin(nonce: nonce, hold: .firstSYN, generation: 2, engine: 77)
        _ = a.written(.init(generation: 2, nonce: nonce), currentNonce: nonce)
        a.offer(anchor(2))
        let next = a.take(generation: 2)
        #expect(next?.generation == 2)
    }

    @Test("Ending a generation makes a latched trigger and any later offer unusable")
    func armingEnd() throws {
        var latched = try armed()
        latched.offer(anchor())
        latched.end()
        let afterLatch = latched.take(generation: 1)
        #expect(afterLatch == nil)
        var ended = try armed()
        ended.end()
        ended.offer(anchor())
        let afterEnd = ended.take(generation: 1)
        #expect(afterEnd == nil)
    }

    @Test("Responder order: no trigger before the current truncated exchange, a stale epoch after it is labelled, then a fresh SYN triggers")
    func responderOrder() throws {
        var e = try tagged()
        var a = NetworkSpikeFaultArming()
        let fixture = NetworkSpikeTunnelDNS(nonce: nonce, zone: .a, server: .second, mode: .truncated)
        _ = try send(&e, segment(seq: 1, flags: 2, port: 50_010))
        _ = try send(&e, segment(seq: 2, flags: 4, port: 50_010))
        try a.begin(nonce: nonce, hold: .firstSYN, generation: 1, engine: e.tag)
        e.disarm()
        let earlyValue = e.receive(segment(seq: 7, flags: 2, port: 50_011), now: 0)
        let early = try #require(earlyValue)
        #expect(early.trigger == nil && e.counts.heldSYNs == 0)
        let tag = try #require(a.tag(for: fixture.observe(udp(query())).result, fixture: fixture))
        let writtenValue = a.written(tag, currentNonce: nonce)
        let written = try #require(writtenValue)
        e.arm(written.hold, generation: written.generation)
        let duplicate = a.written(tag, currentNonce: nonce)
        #expect(duplicate == nil)
        let staleValue = e.receive(segment(seq: 1, flags: 2, port: 50_010), now: 0)
        let stale = try #require(staleValue)
        #expect(stale.trigger == nil && e.counts.staleSYNs == 1)
        let freshValue = try trigger(&e, segment(seq: 9, flags: 2, port: 50_012))
        let fresh = try #require(freshValue)
        a.offer(fresh)
        let taken = a.take(generation: 1)
        #expect(taken == fresh)
    }

    @Test("A fresh engine given the earlier engine's anchors never answers or holds their delayed SYN")
    func priorAnchorsAcrossEngines() throws {
        var first = try tagged()
        first.arm(.firstSYN, generation: 1)
        let heldValue = try trigger(&first, segment(seq: 0x1234, flags: 2, port: 50_020))
        let held = try #require(heldValue)
        var second = try NetworkSpikeTunnelTCP(nonce: nonce, zone: .a, server: .second, answerMode: .positive, isnSeed: 5, tag: 88)
        try second.registerPrior([held])
        second.arm(.firstSYN, generation: 2)
        let delayed = try send(&second, segment(seq: 0x1234, flags: 2, port: 50_020))
        #expect(delayed.out.isEmpty && second.counts.staleSYNs == 1 && second.counts.heldSYNs == 0)
        let freshValue = try trigger(&second, segment(seq: 0x9999, flags: 2, port: 50_020))
        let fresh = try #require(freshValue)
        #expect(fresh.engine == 88 && fresh.generation == 2 && fresh.clientISN == 0x9999)
        var other = try tagged()
        let alien = NetworkSpikeTCPAnchor(client: client, clientPort: 1, server: NetworkSpikeDNSServer.first.ipv4, serverPort: 53,
                                          clientISN: 1, engine: 1, generation: 1, hold: .firstSYN, frame: nil)
        #expect(throws: NetworkSpikeTCPError.limits) { try other.registerPrior([alien]) }
        let many = (0..<17).map { anchor(port: UInt16(100 + $0)) }
        #expect(throws: NetworkSpikeTCPError.limits) { try other.registerPrior(many) }
        try other.registerPrior(Array(many.prefix(16)))
    }

    @Test("Exhausted recent history fails closed: the oldest epoch replayed, or any SYN, no longer triggers")
    func recentHistoryExhaustion() throws {
        var e = try tagged()
        for port in 0..<UInt16(NetworkSpikeTunnelTCP.recentMemory) {
            _ = try send(&e, segment(seq: 1, flags: 2, port: 40_000 + port))
            _ = try send(&e, segment(seq: 2, flags: 4, port: 40_000 + port))
        }
        #expect(e.counts.epochHistoryLimit == 0 && !e.counts.invalidatesCase)
        _ = try send(&e, segment(seq: 1, flags: 2, port: 49_999))
        _ = try send(&e, segment(seq: 2, flags: 4, port: 49_999))
        #expect(e.counts.epochHistoryLimit == 1 && e.counts.invalidatesCase)
        e.arm(.firstSYN, generation: 1)
        let replayValue = e.receive(segment(seq: 1, flags: 2, port: 40_000), now: 0)
        let replay = try #require(replayValue)
        #expect(replay.trigger == nil && e.counts.heldSYNs == 0)
        let freshValue = e.receive(segment(seq: 1, flags: 2, port: 50_500), now: 0)
        let fresh = try #require(freshValue)
        #expect(fresh.trigger == nil && e.counts.heldSYNs == 0 && e.counts.epochHistoryLimit == 3)
    }

    @Test("Held epochs are never evicted: beyond their bound a SYN hold fails closed and old held SYNs stay held")
    func heldHistoryBound() throws {
        var limits = NetworkSpikeTCPLimits()
        limits.connections = 64
        var e = try NetworkSpikeTunnelTCP(nonce: nonce, zone: .a, server: .second, answerMode: .positive, isnSeed: 1, tag: 77, limits: limits)
        for g in 1...UInt64(NetworkSpikeTunnelTCP.heldMemory) {
            e.arm(.firstSYN, generation: g)
            let heldValue = try trigger(&e, segment(seq: 1, flags: 2, port: 30_000 + UInt16(g)))
            #expect(heldValue != nil)
        }
        e.arm(.firstSYN, generation: 99)
        let refusedValue = e.receive(segment(seq: 1, flags: 2, port: 31_000), now: 0)
        let refused = try #require(refusedValue)
        #expect(refused.trigger == nil && e.counts.epochHistoryLimit == 1 && e.counts.invalidatesCase)
        let oldest = try send(&e, segment(seq: 1, flags: 2, port: 30_001))
        #expect(oldest.out.isEmpty && e.counts.heldSYNRetransmits == 1)
    }
}

// MARK: Held-flow observation (measurement 12c)

extension NetworkSpikeTunnelTCPTests {
    /// A held question after a one-byte acknowledged prefix. Returns the
    /// client's next sequence (the held tail's start) and the server's.
    private func heldQuestion(_ e: inout NetworkSpikeTunnelTCP, at now: UInt64 = 100) throws -> (tail: UInt32, sseq: UInt32, q: [UInt8]) {
        let (cseq, sseq) = try open(&e)
        e.arm(.completeQuestion, generation: 7)
        let q = framed(query())
        _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 16, payload: [q[0]]), now: now)
        let held = try send(&e, segment(seq: cseq &+ 1, ack: sseq, flags: 24, payload: Array(q[1...])), now: now)
        try #require(held.events == [.heldQuestion(0)])
        return (cseq &+ 1, sseq, q)
    }

    @Test("Held question: only post-hold segments count, and the observation names hold and generation")
    func heldObservationStarts() throws {
        var e = try engine()
        let (cseq, sseq) = try open(&e)
        _ = try send(&e, segment(seq: cseq, ack: sseq, flags: 24, payload: framed(query(id: 3))))
        #expect(e.heldObservation == nil)
        var f = try engine()
        _ = try heldQuestion(&f)
        let o = try #require(f.heldObservation)
        #expect(o.hold == .completeQuestion && o.generation == 7 && o.valid)
        #expect(o.checkpointRetransmit.count == 0 && o.otherHeldData.count == 0 && o.finObserved.count == 0)
    }

    @Test("A retransmission of only the held tail after an ACKed prefix counts, timed from the hold")
    func heldTailRetransmission() throws {
        var e = try engine()
        let (tail, sseq, q) = try heldQuestion(&e)
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 24, payload: Array(q[1...])), now: 1_100)
        _ = try send(&e, segment(seq: tail &- 1, ack: sseq, flags: 24, payload: q), now: 3_100)
        let o = try #require(e.heldObservation)
        #expect(o.checkpointRetransmit == .init(count: 2, firstOffsetMilliseconds: 1_000))
        #expect(o.conflictingRetransmit.count == 0 && o.otherHeldData.count == 0 && o.valid)
        // Historical counters keep their meaning.
        #expect(e.counts.heldRetransmits == 2)
    }

    @Test("A mismatched overlapping byte is conflicting and invalidates; data outside the frame is other held data")
    func heldConflictAndOther() throws {
        var e = try engine()
        let (tail, sseq, q) = try heldQuestion(&e)
        var wrong = Array(q[1...])
        wrong[wrong.count - 1] ^= 0xff
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 24, payload: wrong), now: 200)
        _ = try send(&e, segment(seq: tail &- 1 &+ UInt32(q.count), ack: sseq, flags: 24, payload: [1, 2]), now: 300)
        let o = try #require(e.heldObservation)
        #expect(o.conflictingRetransmit == .init(count: 1, firstOffsetMilliseconds: 100))
        #expect(o.otherHeldData == .init(count: 1, firstOffsetMilliseconds: 200))
        #expect(o.checkpointRetransmit.count == 0 && !o.valid)
    }

    @Test("FIN is an observation only; any RST is observed and only an in-sequence one is accepted")
    func heldFINAndRST() throws {
        var e = try engine()
        let (tail, sseq, _) = try heldQuestion(&e)
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 17), now: 400)
        #expect(e.connectionCount == 1)
        _ = try send(&e, segment(seq: tail &+ 5, flags: 4), now: 500)
        var o = try #require(e.heldObservation)
        #expect(o.finObserved == .init(count: 1, firstOffsetMilliseconds: 300))
        #expect(o.rstObserved.count == 1 && o.resetAccepted.count == 0 && e.connectionCount == 1)
        _ = try send(&e, segment(seq: tail, flags: 4), now: 600)
        o = try #require(e.heldObservation)
        #expect(o.rstObserved.count == 2 && o.resetAccepted == .init(count: 1, firstOffsetMilliseconds: 500))
        // With the held connection gone, later data on its tuple is not attributed.
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 24, payload: [9]), now: 700)
        #expect(try #require(e.heldObservation).otherHeldData.count == 0)
    }

    @Test("The engine's expiry of the held connection is observed")
    func heldExpiry() throws {
        var e = try engine()
        _ = try heldQuestion(&e)
        let step = e.tick(now: 100 + 30_000)
        #expect(step.events == [.expired(0)])
        #expect(try #require(e.heldObservation).fixtureExpiry == .init(count: 1, firstOffsetMilliseconds: 30_000))
    }

    @Test("Held SYN: its repeats are SYN retransmissions; a new port with the same ISN is another epoch, counted once, and attributed by a later question")
    func heldSYNEpochs() throws {
        var e = try engine()
        e.arm(.firstSYN, generation: 3)
        _ = try send(&e, segment(seq: 1, flags: 2), now: 100)
        _ = try send(&e, segment(seq: 1, flags: 2), now: 1_100)
        _ = try send(&e, segment(seq: 1, flags: 2, port: 50_002), now: 1_200)
        let synAck = try send(&e, segment(seq: 1, flags: 2, port: 50_002), now: 1_300).out
        var o = try #require(e.heldObservation)
        #expect(o.hold == .firstSYN && o.generation == 3)
        #expect(o.synRetransmit == .init(count: 1, firstOffsetMilliseconds: 1_000))
        #expect(o.otherSYNEpochs == .init(count: 1, firstOffsetMilliseconds: 1_100) && o.attributedEpochs.count == 0)
        let sseq = try #require(synAck.first).seq &+ 1
        _ = try send(&e, segment(seq: 2, ack: sseq, flags: 16, port: 50_002), now: 1_400)
        _ = try send(&e, segment(seq: 2, ack: sseq, flags: 24, port: 50_002, payload: framed(query())), now: 1_500)
        o = try #require(e.heldObservation)
        #expect(o.attributedEpochs == .init(count: 1, firstOffsetMilliseconds: 1_400) && o.valid)
        // Held-flow data classes do not apply to a held SYN.
        #expect(o.otherHeldData.count == 0 && o.finObserved.count == 0)
    }

    @Test("Other-epoch tracking is bounded and fails closed")
    func heldEpochLimit() throws {
        var limits = NetworkSpikeTCPLimits()
        limits.connections = 64
        var e = try engine(limits: limits)
        e.arm(.firstSYN, generation: 1)
        _ = try send(&e, segment(seq: 1, flags: 2), now: 0)
        for port in 0..<UInt16(NetworkSpikeHeldFlowObservation.epochLimit) {
            _ = try send(&e, segment(seq: 9, flags: 2, port: 40_000 + port))
        }
        var o = try #require(e.heldObservation)
        #expect(o.otherSYNEpochs.count == UInt32(NetworkSpikeHeldFlowObservation.epochLimit) && o.valid)
        _ = try send(&e, segment(seq: 9, flags: 2, port: 41_000))
        o = try #require(e.heldObservation)
        #expect(o.limitExceeded && !o.valid)
    }

    @Test("A new arm, a new query or a release freezes the observation; a later generation's events never reach it")
    func heldLifecycle() throws {
        // New arm: a later generation's hold neither replaces nor extends it.
        var e = try engine()
        let (tail, sseq, q) = try heldQuestion(&e)
        e.arm(.firstSYN, generation: 8)
        _ = try send(&e, segment(seq: 77, flags: 2, port: 50_010), now: 900)
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 24, payload: Array(q[1...])), now: 1_000)
        var o = try #require(e.heldObservation)
        #expect(o.generation == 7 && o.hold == .completeQuestion && o.frozen && o.valid)
        #expect(o.otherSYNEpochs.count == 0 && o.checkpointRetransmit.count == 0)
        // New query: a later nonce question on another epoch is not attributed.
        var f = try engine()
        f.arm(.firstSYN, generation: 1)
        _ = try send(&f, segment(seq: 1, flags: 2), now: 0)
        let synAck = try send(&f, segment(seq: 1, flags: 2, port: 50_002), now: 10).out
        let s2 = try #require(synAck.first).seq &+ 1
        _ = try send(&f, segment(seq: 2, ack: s2, flags: 16, port: 50_002), now: 20)
        let later = try NetworkSpikeNonce(hex: "fedcba9876543210")
        f.setQuery(later)
        let question = word(0x1234) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name(later.label + ".probe.a.test") + word(1) + word(1)
        _ = try send(&f, segment(seq: 2, ack: s2, flags: 24, port: 50_002, payload: framed(question)), now: 30)
        _ = try send(&f, segment(seq: 1, flags: 2), now: 40)
        o = try #require(f.heldObservation)
        #expect(f.counts.questions == 1 && o.frozen && o.attributedEpochs.count == 0 && o.synRetransmit.count == 0)
        #expect(o.otherSYNEpochs.count == 1)
        // Release: the held flow's later segments and events are not collected.
        var g = try engine()
        let (gtail, gseq, _) = try heldQuestion(&g)
        g.release()
        _ = try send(&g, segment(seq: gtail, ack: gseq, flags: 4), now: 500)
        o = try #require(g.heldObservation)
        #expect(o.frozen && o.rstObserved.count == 0 && o.resetAccepted.count == 0 && g.connectionCount == 0)
    }

    @Test("Completing at the window boundary freezes collection, so a reset sent while the client is stopped never enters it")
    func heldBoundary() throws {
        var e = try engine()
        let (tail, sseq, q) = try heldQuestion(&e)
        _ = try send(&e, segment(seq: tail, ack: sseq, flags: 24, payload: Array(q[1...])), now: 1_100)
        e.completeObservation()
        _ = try send(&e, segment(seq: tail, flags: 4), now: 1_200)
        e.release()
        let o = try #require(e.heldObservation)
        #expect(o.ending == .windowBoundary && o.checkpointRetransmit.count == 1)
        #expect(o.rstObserved.count == 0 && o.resetAccepted.count == 0 && e.connectionCount == 0)
        // A lifecycle freeze first is recorded as such, and completion does not overwrite it.
        var f = try engine()
        _ = try heldQuestion(&f)
        f.setQuery(try NetworkSpikeNonce(hex: "fedcba9876543210"))
        f.completeObservation()
        #expect(try #require(f.heldObservation).ending == .lifecycle)
    }

    @Test("Other epochs count only the held client's address: another client is ignored")
    func heldOtherClient() throws {
        var e = try engine()
        e.arm(.firstSYN, generation: 1)
        _ = try send(&e, segment(seq: 1, flags: 2), now: 0)
        let other = Array(segment(seq: 5, flags: 2, port: 50_003))
        // Rewrite the source address to another documentation address and fix both checksums.
        var b = Array(other[4...])
        b.replaceSubrange(12..<16, with: [192, 0, 2, 99])
        b.replaceSubrange(10..<12, with: [0, 0])
        b.replaceSubrange(10..<12, with: word(checksum(Array(b[0..<20]))))
        var t = Array(b[20...])
        t.replaceSubrange(16..<18, with: [0, 0])
        t.replaceSubrange(16..<18, with: word(checksum([192, 0, 2, 99] + Array(b[16..<20]) + [0, 6] + word(UInt16(t.count)) + t)))
        let rewritten = Data([0, 0, 0, 2] + Array(b[0..<20]) + t)
        let received = e.receive(rewritten, now: 10)
        let r = try #require(received)
        #expect(!r.packets.isEmpty)
        _ = try send(&e, segment(seq: 1, flags: 2, port: 50_004), now: 20)
        _ = try send(&e, segment(seq: 1, flags: 2, port: 50_004), now: 30)
        let o = try #require(e.heldObservation)
        #expect(o.otherSYNEpochs == .init(count: 1, firstOffsetMilliseconds: 20) && o.synRetransmit.count == 0)
    }

    @Test("A saturated diagnostic counter makes the observation invalid")
    func heldSaturation() throws {
        var e = try engine()
        _ = try heldQuestion(&e)
        var o = try #require(e.heldObservation)
        #expect(o.valid)
        o.finObserved.count = NetworkSpikeCaptureCounts.maximumCount - 1
        #expect(!o.finObserved.saturated && o.valid)
        o.finObserved.note(5)
        #expect(o.finObserved.saturated && !o.valid)
        o.finObserved.note(6)
        #expect(o.finObserved.count == NetworkSpikeCaptureCounts.maximumCount)
    }

    @Test("Frame overlap is computed modulo 2^32")
    func heldOverlapWraps() {
        let frame = NetworkSpikeTCPFrameCheckpoint(start: 0xffff_fffe, bytes: [1, 2, 3, 4])
        #expect(NetworkSpikeHeldFlowObservation.overlap(seq: 0, payload: [3, 4, 5], frame: frame) == .matching)
        #expect(NetworkSpikeHeldFlowObservation.overlap(seq: 0xffff_fffc, payload: [8, 8, 1], frame: frame) == .matching)
        #expect(NetworkSpikeHeldFlowObservation.overlap(seq: 0xffff_ffff, payload: [9], frame: frame) == .conflicting)
        #expect(NetworkSpikeHeldFlowObservation.overlap(seq: 2, payload: [1], frame: frame) == .none)
        #expect(NetworkSpikeHeldFlowObservation.overlap(seq: 0xffff_fffd, payload: [1], frame: frame) == .none)
    }

    @Test("Post-hold nonce UDP is counted, timed from the hold, only while the observation collects")
    func heldNonceUDP() throws {
        var e = try engine()
        e.noteNonceUDP(now: 50)
        #expect(e.heldObservation == nil)
        _ = try heldQuestion(&e)
        e.noteNonceUDP(now: 600)
        e.noteNonceUDP(now: 900)
        e.completeObservation()
        e.noteNonceUDP(now: 1_000)
        let o = try #require(e.heldObservation)
        #expect(o.postHoldNonceUDP == .init(count: 2, firstOffsetMilliseconds: 500) && o.valid)
    }
}

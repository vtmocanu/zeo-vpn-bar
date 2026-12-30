import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 12d's physical held-flow classes, from the same fault reducer
/// and 12c overlap matcher the live capture uses, over synthetic frames.
struct NetworkSpikeHeldPhysicalTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let client: [UInt8] = [192, 0, 2, 10]
    private let server = NetworkSpikeDNSServer.second.ipv4
    /// Path loss confirmed at 10.1 s, band 50 ms, 30 s window.
    private let clock = try! NetworkSpikeFaultClock(before: 10_000_000, after: 10_100_000, band: 50_000, window: 30_000_000)
    private let isn: UInt32 = 1_000

    private func word(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
    private func name(_ text: String) -> [UInt8] { text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }
    private func frameBytes() -> [UInt8] {
        let m = word(1) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name(nonce.label + ".probe.a.test") + word(1) + word(1)
        return word(UInt16(m.count)) + m
    }
    private func segment(seq: UInt32, flags: UInt8 = 0x18, payload: [UInt8] = [], port: UInt16 = 50_000,
                         truncated: Bool = false) -> NetworkSpikeCapturedTCP {
        .segment(NetworkSpikeCapturedTCPSegment(source: client, sourcePort: port, destination: server, sequence: seq,
                                                flags: flags, payload: payload, truncated: truncated))
    }
    private func anchor(isn: UInt32? = nil, start: UInt32? = nil) -> NetworkSpikeTCPAnchor {
        let i = isn ?? self.isn
        return .init(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: i, engine: 7, generation: 1,
                     hold: .completeQuestion, frame: .init(start: start ?? (i &+ 1), bytes: frameBytes()))
    }
    private func reduce(_ input: [(NetworkSpikeCapturedTCP, Int64)], anchor a: NetworkSpikeTCPAnchor? = nil,
                        timed: Bool = true) throws -> (NetworkSpikeCaptureFaultCounts, NetworkSpikeHeldPhysicalCounts) {
        var r = NetworkSpikeTCPFaultReducer(server: .second, nonce: nonce, matchDomains: ["probe.a.test"])
        for (s, at) in input { try r.ingest(s, at: at) }
        let c = try r.finish(anchors: [(a ?? anchor(), .current)], clock: timed ? clock : nil)
        return (c, try #require(r.sealedHeld))
    }

    @Test("Whole and partial held-frame retransmissions after the fault are held-frame exposure with first and last offsets")
    func retransmissions() throws {
        let f = frameBytes()
        let (c, h) = try reduce([(segment(seq: isn &+ 1, payload: f), 12_100_000),
                                 (segment(seq: isn &+ 1 &+ 4, payload: Array(f.dropFirst(4))), 20_100_000)])
        #expect(!c.qualityFailure)
        #expect(h.post.heldFrameRetransmit.count == 2 && h.post.heldFrameExposure)
        #expect(h.post.heldFrameRetransmit.firstMilliseconds == 2_000 && h.post.heldFrameRetransmit.lastMilliseconds == 10_000)
        #expect(h.pre == .init() && h.transition == .init())
    }

    @Test("Phases split pre-fault, transition and post-fault held-frame segments; pre offsets are negative")
    func phaseSplit() throws {
        let f = frameBytes()
        let (_, h) = try reduce([(segment(seq: isn &+ 1, payload: f), 9_000_000),
                                 (segment(seq: isn &+ 1, payload: f), 10_050_000),
                                 (segment(seq: isn &+ 1, payload: f), 11_000_000)])
        #expect(h.pre.heldFrameRetransmit.count == 1 && h.pre.heldFrameRetransmit.firstMilliseconds == -1_100)
        #expect(h.transition.heldFrameRetransmit.count == 1 && h.post.heldFrameRetransmit.count == 1)
    }

    @Test("Held-frame matching survives sequence wrap")
    func wrap() throws {
        let wrapISN = UInt32.max - 3
        let f = frameBytes()
        let (c, h) = try reduce([(segment(seq: wrapISN &+ 1, payload: f), 12_000_000)], anchor: anchor(isn: wrapISN))
        #expect(!c.qualityFailure && h.post.heldFrameRetransmit.count == 1)
    }

    @Test("A conflicting byte in the held frame never counts; the tuple is terminal, a quality failure")
    func conflict() throws {
        var f = frameBytes(); f[f.count - 1] ^= 1
        let (c, h) = try reduce([(segment(seq: isn &+ 1, payload: f), 12_000_000)])
        #expect(c.qualityFailure && c.terminalTuples == 1 && h == .init())
    }

    @Test("A truncated candidate segment is incomplete evidence: terminal, and no class counts it")
    func truncated() throws {
        let f = frameBytes()
        let (c, h) = try reduce([(segment(seq: isn &+ 1, payload: Array(f.prefix(6)), truncated: true), 12_000_000)])
        #expect(c.qualityFailure && h == .init())
    }

    @Test("ACK-only, FIN, RST and non-overlapping data on the held tuple are counted apart")
    func controlClasses() throws {
        let f = frameBytes()
        let after = isn &+ 1 &+ UInt32(f.count)
        let (c, h) = try reduce([(segment(seq: after, flags: 0x10), 12_000_000),
                                 (segment(seq: after, flags: 0x11), 13_000_000),
                                 (segment(seq: after &+ 1, flags: 0x04), 14_000_000),
                                 (segment(seq: after, payload: [1, 2, 3]), 15_000_000)])
        #expect(!c.qualityFailure)
        #expect(h.post.heldACKOnly.count == 1 && h.post.heldFIN.count == 1 && h.post.heldRST.count == 1)
        #expect(h.post.heldOtherData.count == 1 && h.post.heldFrameRetransmit.count == 0)
    }

    @Test("A SYN with the held ISN is a SYN retry; a SYN opening another epoch is a new connection")
    func syns() throws {
        let (c, h) = try reduce([(segment(seq: isn, flags: 0x02), 12_000_000),
                                 (segment(seq: 9_000, flags: 0x02, port: 50_001), 13_000_000)])
        #expect(!c.qualityFailure)
        #expect(h.post.heldSYNRetry.count == 1 && h.post.newSYN.count == 1)
    }

    @Test("A new epoch opened before the fault and retried after it is one pre-fault new connection plus a post-fault retry")
    func newEpochAcrossFault() throws {
        let (c, h) = try reduce([(segment(seq: 9_000, flags: 0x02, port: 50_001), 12_000_000),
                                 (segment(seq: 9_000, flags: 0x02, port: 50_001), 9_000_000)])
        #expect(!c.qualityFailure)
        #expect(h.pre.newSYN.count == 1 && h.pre.newSYNRetry.count == 0)
        #expect(h.post.newSYN.count == 0 && h.post.newSYNRetry.count == 1)
    }

    @Test("A held SYN's physical SYN retries count on the selected interface and apart elsewhere; another epoch is a new connection")
    func heldSYNRetries() throws {
        let synHold = NetworkSpikeTCPAnchor(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: isn, engine: 7,
                                            generation: 1, hold: .firstSYN, frame: nil)
        func run(selected: UInt32?) throws -> NetworkSpikeHeldPhysicalCounts {
            var r = NetworkSpikeTCPFaultReducer(server: .second, nonce: nonce, matchDomains: ["probe.a.test"])
            try r.ingest(segment(seq: isn, flags: 0x02), at: 9_000_000, interface: 4)
            try r.ingest(segment(seq: isn, flags: 0x02), at: 11_100_000, interface: 4)
            try r.ingest(segment(seq: isn, flags: 0x02), at: 12_100_000, interface: 5)
            try r.ingest(segment(seq: 9_000, flags: 0x02, port: 50_001), at: 12_500_000, interface: 4)
            let c = try r.finish(anchors: [(synHold, .current)], clock: clock, selectedInterface: selected)
            #expect(!c.qualityFailure)
            return try #require(r.sealedHeld)
        }
        let h = try run(selected: 4)
        #expect(h.pre.heldSYNRetry.count == 1 && h.post.heldSYNRetry.count == 1 && h.post.heldSYNRetry.firstMilliseconds == 1_000)
        #expect(h.post.heldSYNRetryElsewhere.count == 1 && h.post.newSYN.count == 1)
        // Without a selected interface every held-SYN retry counts; an uncaptured selection (0) counts none.
        #expect(try run(selected: nil).post.heldSYNRetry.count == 2)
        let none = try run(selected: 0)
        #expect(none.post.heldSYNRetry.count == 0 && none.post.heldSYNRetryElsewhere.count == 2)
    }

    @Test("A held SYN's retry needs a plain SYN on a known interface: SYN+ACK never counts, and an unknown interface never matches the selection")
    func heldSYNRetryShape() throws {
        let synHold = NetworkSpikeTCPAnchor(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: isn, engine: 7,
                                            generation: 1, hold: .firstSYN, frame: nil)
        var r = NetworkSpikeTCPFaultReducer(server: .second, nonce: nonce, matchDomains: ["probe.a.test"])
        try r.ingest(segment(seq: isn, flags: 0x12), at: 11_100_000, interface: 4)
        try r.ingest(segment(seq: isn, flags: 0x02), at: 12_100_000)
        _ = try r.finish(anchors: [(synHold, .current)], clock: clock, selectedInterface: 4)
        let h = try #require(r.sealedHeld)
        #expect(h.post.heldSYNRetry.count == 0 && h.post.heldSYNRetryElsewhere.count == 1)
        // The unknown-interface SYN cannot match a zero selection either.
        var z = NetworkSpikeTCPFaultReducer(server: .second, nonce: nonce, matchDomains: ["probe.a.test"])
        try z.ingest(segment(seq: isn, flags: 0x02), at: 12_100_000)
        _ = try z.finish(anchors: [(synHold, .current)], clock: clock, selectedInterface: 0)
        #expect(try #require(z.sealedHeld).post.heldSYNRetry.count == 0)
    }

    @Test("A payload-free held segment without ACK is not ACK-only")
    func emptyWithoutACK() throws {
        let after = isn &+ 1 &+ UInt32(frameBytes().count)
        let (_, h) = try reduce([(segment(seq: after, flags: 0x00), 12_000_000)])
        #expect(h.post.heldACKOnly.count == 0)
    }

    @Test("Without chronology every class is untimed and carries no offsets")
    func untimed() throws {
        let (_, h) = try reduce([(segment(seq: isn &+ 1, payload: frameBytes()), 12_000_000)], timed: false)
        #expect(h.untimed.heldFrameRetransmit.count == 1 && h.untimed.heldFrameRetransmit.firstMilliseconds == nil)
        #expect(h.post == .init())
    }

    @Test("The record form carries counts and offsets only and round-trips")
    func codable() throws {
        let (_, h) = try reduce([(segment(seq: isn &+ 1, payload: frameBytes()), 12_000_000)])
        let data = try JSONEncoder().encode(h)
        #expect(try JSONDecoder().decode(NetworkSpikeHeldPhysicalCounts.self, from: data) == h)
        let text = String(decoding: data, as: UTF8.self)
        #expect(!text.contains("192") && !text.contains("1000"))
    }
}

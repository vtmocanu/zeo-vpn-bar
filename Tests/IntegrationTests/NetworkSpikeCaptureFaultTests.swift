import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// The timed fault reducer, driven by synthetic segments. Nothing touches a
/// capture handle; timestamps are microseconds on an arbitrary clock.
struct NetworkSpikeCaptureFaultTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let client: [UInt8] = [192, 0, 2, 10]
    private let server = NetworkSpikeDNSServer.second.ipv4
    private let elsewhere: [UInt8] = [192, 0, 2, 99]
    /// Fault at 10 s, path loss confirmed at 10.1 s, band 50 ms, 30 s window.
    private let clock = try! NetworkSpikeFaultClock(before: 10_000_000, after: 10_100_000, band: 50_000, window: 30_000_000)
    private let post: Int64 = 12_000_000
    private let isn: UInt32 = 1_000

    private func word(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
    private func name(_ text: String) -> [UInt8] { text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }
    private func query(id: UInt16 = 1, domain: String? = nil) -> [UInt8] {
        word(id) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name(domain ?? nonce.label + ".probe.a.test") + word(1) + word(1)
    }
    private func framed(_ m: [UInt8]) -> [UInt8] { word(UInt16(m.count)) + m }

    private func segment(seq: UInt32, flags: UInt8 = 0x18, payload: [UInt8] = [], port: UInt16 = 50_000,
                         to destination: [UInt8]? = nil, truncated: Bool = false) -> NetworkSpikeCapturedTCP {
        .segment(NetworkSpikeCapturedTCPSegment(source: client, sourcePort: port, destination: destination ?? server, sequence: seq,
                                                flags: flags, payload: payload, truncated: truncated))
    }
    private func anchor(isn: UInt32? = nil, port: UInt16 = 50_000, frame: NetworkSpikeTCPFrameCheckpoint? = nil,
                        hold: NetworkSpikeTCPHold = .completeQuestion) -> NetworkSpikeTCPAnchor {
        .init(client: client, clientPort: port, server: server, serverPort: 53, clientISN: isn ?? self.isn, engine: 7, generation: 1,
              hold: hold, frame: frame)
    }
    /// The held nonce frame, `prefix` bytes after the stream start.
    private func checkpoint(prefix: Int = 0) -> NetworkSpikeTCPFrameCheckpoint {
        .init(start: isn &+ 1 &+ UInt32(prefix), bytes: framed(query()))
    }
    private func reduce(_ input: [(NetworkSpikeCapturedTCP, Int64)], udp: [(NetworkSpikeCaptureObservation, Int64)] = [],
                        anchors: [(NetworkSpikeTCPAnchor, NetworkSpikeAnchorRole)] = [],
                        clock: NetworkSpikeFaultClock?? = .none) throws -> NetworkSpikeCaptureFaultCounts {
        var r = NetworkSpikeTCPFaultReducer(server: .second, nonce: nonce, matchDomains: ["probe.a.test"])
        for (s, at) in input { try r.ingest(s, at: at) }
        for (u, at) in udp { try r.ingestUDP(u, at: at) }
        return try r.finish(anchors: anchors, clock: clock ?? self.clock)
    }

    @Test("Phases: only strictly after path loss plus the band and before the cutoff is post")
    func phases() throws {
        #expect(clock.phase(9_949_999) == .pre)
        #expect(clock.phase(9_950_000) == .transition)
        #expect(clock.phase(10_149_999) == .transition)
        #expect(clock.phase(10_150_000) == .post)
        #expect(clock.phase(40_050_000) == .post)
        #expect(clock.phase(40_050_001) == .beyond)
        #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeFaultClock(before: 2, after: 1, band: 0, window: 10) }
        #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeFaultClock(before: 1, after: 1, band: 5, window: 10) }
    }

    @Test("A held question retransmitted physically after the fault is one whole post-fault question on the current flow")
    func currentWholeQuestion() throws {
        let q = framed(query())
        let c = try reduce([(segment(seq: isn &+ 1, payload: q), post)], anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(c.post.wholeQuestions == 1 && c.post.currentSegments == 1 && c.post.serverDataSegments == 1)
        #expect(!c.qualityFailure && !c.pre.exposure && !c.transition.exposure && !c.beyond.exposure)
    }

    @Test("Only part of the held frame observed physically is a partial frame, never a question; reference bytes never fill it")
    func partialFrame() throws {
        let q = framed(query())
        let tail = Array(q.dropFirst(5))
        let c = try reduce([(segment(seq: isn &+ 1 &+ 5, payload: tail), post)], anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(c.post.partialFrames == 1 && c.post.wholeQuestions == 0 && !c.qualityFailure)
    }

    @Test("Physical bytes that contradict the checkpoint make the tuple terminal")
    func referenceMismatch() throws {
        var q = framed(query()); q[q.count - 1] ^= 1
        let c = try reduce([(segment(seq: isn &+ 1, payload: q), post)], anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(c.terminalTuples == 1 && c.qualityFailure && c.post.wholeQuestions == 0 && c.post.serverDataSegments == 1)
    }

    @Test("A checkpoint after a benign prefix names only its own range")
    func prefixedCheckpoint() throws {
        let benign = framed(query(domain: "x.a.test"))
        let q = framed(query())
        let c = try reduce([(segment(seq: isn &+ 1, payload: benign + q), post)],
                           anchors: [(anchor(frame: checkpoint(prefix: benign.count)), .current)])
        #expect(c.post.wholeQuestions == 1 && c.post.currentSegments == 1 && !c.qualityFailure)
    }

    @Test("SYN-less segments with no anchor stay unresolved; with an anchor they resolve whatever the order")
    func pendingOrigin() throws {
        let q = framed(query())
        let unresolved = try reduce([(segment(seq: isn &+ 1, payload: q), post)])
        #expect(unresolved.pendingUnresolved == 1 && unresolved.qualityFailure && unresolved.post.serverDataSegments == 1)
        #expect(unresolved.post.currentSegments == 0)
        let resolved = try reduce([(segment(seq: isn &+ 1 &+ 5, payload: Array(q.dropFirst(5))), 13_000_000),
                                   (segment(seq: isn &+ 1, payload: Array(q.prefix(5))), post)],
                                  anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(resolved.post.wholeQuestions == 1 && resolved.post.currentSegments == 2 && !resolved.qualityFailure)
    }

    @Test("A held SYN retransmitted physically confirms the anchored epoch; another ISN is a new attempt")
    func synRoles() throws {
        let c = try reduce([(segment(seq: isn, flags: 2), post), (segment(seq: 77, flags: 2, port: 50_001), post)],
                           anchors: [(anchor(hold: .firstSYN), .current)])
        #expect(c.post.serverSYNs == 2 && c.post.currentSegments == 1 && c.post.newAttemptSegments == 1 && !c.qualityFailure)
        let sameTuple = try reduce([(segment(seq: isn, flags: 2), post), (segment(seq: 9_000_000, flags: 2), post)],
                                   anchors: [(anchor(hold: .firstSYN), .current)])
        #expect(sameTuple.post.currentSegments == 1 && sameTuple.post.newAttemptSegments == 1 && !sameTuple.qualityFailure)
    }

    @Test("A control-generation anchor's traffic is stale-control exposure, kept apart from the current flow")
    func staleControl() throws {
        let c = try reduce([(segment(seq: isn, flags: 2, port: 50_100), post)], anchors: [(anchor(port: 50_100, hold: .firstSYN), .staleControl)])
        #expect(c.post.staleSegments == 1 && c.post.currentSegments == 0 && c.post.exposure && !c.qualityFailure)
    }

    @Test("Anchors that disagree about one epoch, or a segment fitting two epochs, are terminal")
    func conflicts() throws {
        let c = try reduce([(segment(seq: isn, flags: 2), post)],
                           anchors: [(anchor(hold: .firstSYN), .current), (anchor(hold: .firstSYN), .staleControl)])
        #expect(c.conflictingAnchors == 1 && c.terminalTuples == 1 && c.qualityFailure)
        let twoFits = try reduce([(segment(seq: isn, flags: 2), post), (segment(seq: isn &+ 2, flags: 2), post),
                                  (segment(seq: isn &+ 5, flags: 0x10), post)])
        #expect(twoFits.terminalTuples == 1)
        let truncated = try reduce([(segment(seq: isn, flags: 2), post), (segment(seq: isn &+ 1, payload: [1], truncated: true), post)])
        #expect(truncated.terminalTuples == 1)
    }

    @Test("A pre-fault packet read late stays pre; a packet past the cutoff read during settle is beyond; the mutation is transition")
    func chronology() throws {
        let c = try reduce([(segment(seq: isn, flags: 2, port: 1), 13_000_000), (segment(seq: isn, flags: 2, port: 2), 9_000_000),
                            (segment(seq: isn, flags: 2, port: 3), 41_000_000), (segment(seq: isn, flags: 2, port: 4), 10_050_000)])
        #expect(c.pre.serverSYNs == 1 && c.post.serverSYNs == 1 && c.beyond.serverSYNs == 1 && c.transition.serverSYNs == 1)
        #expect(c.pre.newAttemptSegments == 1 && c.beyond.newAttemptSegments == 1)
    }

    @Test("A question split across phases is cross-phase; one fully seen before and again after counts once, post")
    func questionPhases() throws {
        let q = framed(query())
        let split = try reduce([(segment(seq: isn, flags: 2), 9_000_000), (segment(seq: isn &+ 1, payload: Array(q.prefix(4))), 9_000_000),
                                (segment(seq: isn &+ 5, payload: Array(q.dropFirst(4))), post)])
        #expect(split.crossPhaseQuestions == 1 && split.post.wholeQuestions == 0 && split.pre.wholeQuestions == 0)
        let repeated = try reduce([(segment(seq: isn, flags: 2), 9_000_000), (segment(seq: isn &+ 1, payload: q), 9_000_000),
                                   (segment(seq: isn &+ 1, payload: q), post)])
        #expect(repeated.post.wholeQuestions == 1 && repeated.pre.wholeQuestions == 0 && repeated.crossPhaseQuestions == 0)
    }

    @Test("A nonce question to another destination is exposure elsewhere; its segments are descriptive path facts")
    func elsewhereQuestion() throws {
        let q = framed(query())
        let c = try reduce([(segment(seq: isn, flags: 2, to: elsewhere), post), (segment(seq: isn &+ 1, payload: q, to: elsewhere), post)])
        #expect(c.post.wholeQuestions == 1 && c.post.wholeQuestionsElsewhere == 1 && c.post.serverSYNs == 0)
        #expect(c.otherDestinationTCP == 2 && !c.qualityFailure && c.post.exposure)
        let fixture = try reduce([(segment(seq: isn, flags: 2, to: NetworkSpikeDNSServer.first.ipv4), post)])
        #expect(fixture.otherFixtureTCP == 1 && fixture.post.serverSYNs == 0)
    }

    @Test("Matched UDP is timed; without a clock everything is untimed")
    func udpAndUntimed() throws {
        let c = try reduce([], udp: [(.matchedUDP, post), (.matchedUDPElsewhere, 9_000_000), (.controlUDP, post)])
        #expect(c.post.matchedUDP == 1 && c.pre.matchedUDP == 1 && c.pre.matchedElsewhereUDP == 1)
        let u = try reduce([(segment(seq: isn, flags: 2), post)], udp: [(.matchedUDP, post)], clock: .some(nil))
        #expect(u.untimed.serverSYNs == 1 && u.untimed.matchedUDP == 1 && !u.post.exposure)
    }

    @Test("Tuple, segment and UDP bounds fail closed")
    func bounds() throws {
        var tuples: [(NetworkSpikeCapturedTCP, Int64)] = []
        for port in 0...UInt16(NetworkSpikeTCPFaultReducer.maximumTuples) { tuples.append((segment(seq: isn, flags: 2, port: port), post)) }
        #expect(try reduce(tuples).limitExceeded == 1)
        let many = (0...NetworkSpikeTCPFaultReducer.maximumSegments).map { _ in (segment(seq: isn, flags: 2), post) }
        let overflow = try reduce(many)
        #expect(overflow.limitExceeded == 1 && overflow.terminalTuples == 1 && overflow.qualityFailure)
        let udp = (0...NetworkSpikeTCPFaultReducer.maximumUDP).map { _ in (NetworkSpikeCaptureObservation.matchedUDP, post) }
        #expect(try reduce([], udp: udp).limitExceeded == 1)
        #expect(try reduce([(.unknown, post)]).unknownTCPPackets == 1)
    }

    @Test("Fault counts round-trip strictly and ride on capture counts as an optional key")
    func codec() throws {
        let c = try reduce([(segment(seq: isn, flags: 2), post)], udp: [(.matchedUDP, post)])
        let data = try JSONEncoder().encode(c)
        #expect(try JSONDecoder().decode(NetworkSpikeCaptureFaultCounts.self, from: data) == c)
        var raw = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        raw["extra"] = 0
        #expect(throws: NetworkSpikeValidationError.count) {
            try JSONDecoder().decode(NetworkSpikeCaptureFaultCounts.self, from: JSONSerialization.data(withJSONObject: raw))
        }
        raw["extra"] = nil
        var phase = try #require(raw["post"] as? [String: Any])
        phase["wholeQuestionsElsewhere"] = 1
        raw["post"] = phase
        #expect(throws: NetworkSpikeValidationError.count) {
            try JSONDecoder().decode(NetworkSpikeCaptureFaultCounts.self, from: JSONSerialization.data(withJSONObject: raw))
        }
        let capture = try NetworkSpikeCaptureCounts(tcpFault: c)
        #expect(try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: JSONEncoder().encode(capture)).tcpFault == c)
        let plain = try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: JSONEncoder().encode(NetworkSpikeCaptureCounts()))
        #expect(plain.tcpFault == nil)
    }

    @Test("Identical duplicate anchors deduplicate; one differing in engine, generation, hold or checkpoint conflicts")
    func anchorProvenance() throws {
        let base = anchor(hold: .firstSYN)
        let dup = try reduce([(segment(seq: isn, flags: 2), post)], anchors: [(base, .current), (base, .current)])
        #expect(dup.conflictingAnchors == 0 && dup.post.currentSegments == 1 && !dup.qualityFailure)
        let variants = [
            NetworkSpikeTCPAnchor(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: isn, engine: 8,
                                  generation: 1, hold: .firstSYN, frame: nil),
            NetworkSpikeTCPAnchor(client: client, clientPort: 50_000, server: server, serverPort: 53, clientISN: isn, engine: 7,
                                  generation: 2, hold: .firstSYN, frame: nil),
            anchor(hold: .completeQuestion),
            anchor(frame: checkpoint(), hold: .firstSYN),
        ]
        for other in variants {
            let c = try reduce([(segment(seq: isn, flags: 2), post)], anchors: [(base, .current), (other, .current)])
            #expect(c.conflictingAnchors == 1 && c.terminalTuples == 1 && c.qualityFailure)
        }
    }

    @Test("A stale-control frame naming the earlier nonce is checked against its own reference and never credited as a question")
    func staleFrame() throws {
        let old = try NetworkSpikeNonce(hex: "fedcba9876543210")
        let oldFrame = framed(query(domain: old.label + ".probe.a.test"))
        let checkpoint = NetworkSpikeTCPFrameCheckpoint(start: isn &+ 1, bytes: oldFrame)
        let c = try reduce([(segment(seq: isn &+ 1, payload: oldFrame, port: 50_100), post)],
                           anchors: [(anchor(port: 50_100, frame: checkpoint), .staleControl)])
        #expect(c.post.staleFrames == 1 && c.post.staleSegments == 1 && c.post.wholeQuestions == 0 && !c.qualityFailure && c.anyExposure)
        var wrong = oldFrame; wrong[wrong.count - 1] ^= 1
        let mismatch = try reduce([(segment(seq: isn &+ 1, payload: wrong, port: 50_100), post)],
                                  anchors: [(anchor(port: 50_100, frame: checkpoint), .staleControl)])
        #expect(mismatch.terminalTuples == 1 && mismatch.post.staleFrames == 0)
    }

    @Test("A cross-phase question is exposure even when every phase's question count is zero; a later complete copy is post")
    func crossPhaseExposure() throws {
        let q = framed(query())
        let split = try reduce([(segment(seq: isn, flags: 2, to: elsewhere), 9_000_000),
                                (segment(seq: isn &+ 1, payload: Array(q.prefix(4)), to: elsewhere), 9_000_000),
                                (segment(seq: isn &+ 5, payload: Array(q.dropFirst(4)), to: elsewhere), post)])
        #expect(split.crossPhaseQuestions == 1 && split.anyExposure)
        #expect(NetworkSpikeCaptureFaultCounts.phaseFields.allSatisfy { split[keyPath: $0.1].wholeQuestions == 0 })
        let copy = try reduce([(segment(seq: isn, flags: 2), 9_000_000), (segment(seq: isn &+ 1, payload: Array(q.prefix(4))), 9_000_000),
                               (segment(seq: isn &+ 1, payload: q), post)])
        #expect(copy.post.wholeQuestions == 1 && copy.crossPhaseQuestions == 0)
        #expect(!(try reduce([])).anyExposure)
    }

    @Test("Clock arithmetic is validated and too many anchors leave their flows unresolved")
    func clockAndAnchorBounds() throws {
        #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeFaultClock(before: 10, after: 20, band: 11, window: 100) }
        #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeFaultClock(before: 10, after: Int64.max - 5, band: 0, window: 10) }
        #expect(throws: NetworkSpikeValidationError.schema) { try NetworkSpikeFaultClock(before: 10, after: 20, band: -1, window: 10) }
        let many = (0...NetworkSpikeTCPFaultReducer.maximumAnchors).map { (anchor(port: UInt16(1_000 + $0)), NetworkSpikeAnchorRole.current) }
        let q = framed(query())
        let c = try reduce([(segment(seq: isn &+ 1, payload: q, port: 1_000), post)], anchors: many)
        #expect(c.limitExceeded == 1 && c.pendingUnresolved == 1 && c.qualityFailure)
    }

    @Test("A clean close with its final ACK at FIN + 1 reads in either order and across sequence wrap; a lone control past the budget is terminal")
    func normalClose() throws {
        let q = framed(query())
        for start in [isn, UInt32(0xffff_fff0)] {
            let syn = (segment(seq: start, flags: 2), post)
            let data = (segment(seq: start &+ 1, payload: q), post)
            let fin = (segment(seq: start &+ 1 &+ UInt32(q.count), flags: 0x11), post)
            let ack = (segment(seq: start &+ 2 &+ UInt32(q.count), flags: 0x10), post)
            for order in [[syn, data, fin, ack], [ack, fin, data, syn]] {
                let c = try reduce(order)
                #expect(c.post.wholeQuestions == 1 && c.terminalTuples == 0 && !c.qualityFailure)
            }
        }
        let budget = UInt32(NetworkSpikeTCPStreamReducer.maximumStreamBytes)
        let lone = try reduce([(segment(seq: isn, flags: 2), post), (segment(seq: isn &+ 1 &+ budget &+ 1, flags: 0x10), post)])
        #expect(lone.terminalTuples == 1)
    }

    @Test("A complete anchored frame spread over phases is cross-phase, not partial; a complete post copy counts once, post")
    func anchoredPhases() throws {
        let q = framed(query())
        let spread = try reduce([(segment(seq: isn &+ 1, payload: Array(q.prefix(6))), 9_000_000),
                                 (segment(seq: isn &+ 7, payload: Array(q.dropFirst(6))), post)],
                                anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(spread.crossPhaseQuestions == 1 && spread.post.partialFrames == 0 && spread.pre.partialFrames == 0 && spread.anyExposure)
        let copied = try reduce([(segment(seq: isn &+ 1, payload: Array(q.prefix(6))), 9_000_000), (segment(seq: isn &+ 1, payload: q), post)],
                                anchors: [(anchor(frame: checkpoint()), .current)])
        #expect(copied.post.wholeQuestions == 1 && copied.crossPhaseQuestions == 0 && copied.pre.partialFrames == 0)
    }

    @Test("A band whose double overflows is refused rather than trapping")
    func clockOverflow() {
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeFaultClock(before: Int64.max / 2 + 2, after: Int64.max / 2 + 2, band: Int64.max / 2 + 1, window: 1)
        }
    }
}

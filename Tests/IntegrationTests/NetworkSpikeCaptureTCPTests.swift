import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// The physical TCP view and the bounded stream reducer, driven by
/// synthetic captured frames. Nothing touches a capture handle.
struct NetworkSpikeCaptureTCPTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let client: [UInt8] = [192, 0, 2, 10]
    private let server = NetworkSpikeDNSServer.second.ipv4
    private let elsewhere: [UInt8] = [192, 0, 2, 99]

    private func word(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xff)] }
    private func long(_ v: UInt32) -> [UInt8] { [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: v >> $0) } }
    private func name(_ text: String) -> [UInt8] { text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }
    private func query(id: UInt16 = 1, domain: String? = nil) -> [UInt8] {
        word(id) + [1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name(domain ?? nonce.label + ".probe.a.test") + word(1) + word(1)
    }
    private func framed(_ m: [UInt8]) -> [UInt8] { word(UInt16(m.count)) + m }

    /// A raw-link IPv4 TCP frame. `declaredExtra` claims bytes that were not captured.
    private func frame(seq: UInt32, flags: UInt8 = 0x18, payload: [UInt8] = [], port: UInt16 = 50_000, to destination: [UInt8]? = nil,
                       dport: UInt16 = 53, declaredExtra: Int = 0, fragment: Bool = false, dataOffset: UInt8 = 5) -> Data {
        let tcp = word(port) + word(dport) + long(seq) + long(0) + [dataOffset << 4, flags] + word(65_535) + [0, 0, 0, 0]
            + Array(repeating: 0, count: max(0, Int(dataOffset) * 4 - 20)) + payload
        let ip: [UInt8] = [0x45, 0] + word(UInt16(20 + tcp.count + declaredExtra)) + [0, 0] + (fragment ? [0x20, 0] : [0x40, 0])
            + [64, 6, 0, 0] + client + (destination ?? server)
        return Data(ip + tcp)
    }

    private func reduce(_ frames: [Data]) throws -> NetworkSpikeCaptureTCPCounts {
        var r = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: ["probe.a.test"])
        for f in frames { try r.ingest(NetworkSpikeCapturedPacket.tcp(f, link: .raw)) }
        return try r.finish()
    }

    @Test("The TCP view reads endpoints, sequence, flags and payload, and marks truncation")
    func view() throws {
        let p = framed(query())
        guard case .segment(let s) = NetworkSpikeCapturedPacket.tcp(frame(seq: 77, payload: p), link: .raw) else { Issue.record(); return }
        #expect(s.source == client && s.destination == server && s.sourcePort == 50_000 && s.sequence == 77 && s.flags == 0x18)
        #expect(s.payload == p && !s.truncated)
        guard case .segment(let t) = NetworkSpikeCapturedPacket.tcp(frame(seq: 1, payload: [1, 2], declaredExtra: 5), link: .raw) else {
            Issue.record(); return
        }
        #expect(t.truncated && t.payload == [1, 2])
    }

    @Test("Fragments, short or malformed headers and IPv6 TCP to port 53 are unknown; other traffic is not TCP/53")
    func unknownInput() {
        #expect(NetworkSpikeCapturedPacket.tcp(frame(seq: 1, fragment: true), link: .raw) == .unknown)
        var offsetPastEnd = Array(frame(seq: 1)); offsetPastEnd[32] = 0xf0
        #expect(NetworkSpikeCapturedPacket.tcp(Data(offsetPastEnd), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(frame(seq: 1).prefix(30), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(frame(seq: 1, dport: 443), link: .raw) == .notTCP53)
        var udp = Array(frame(seq: 1)); udp[9] = 17
        #expect(NetworkSpikeCapturedPacket.tcp(Data(udp), link: .raw) == .notTCP53)
        let v6 = Data([0x60, 0, 0, 0, 0, 20, 6, 64] + Array(repeating: 0, count: 32) + word(50_000) + word(53) + Array(repeating: 0, count: 16))
        #expect(NetworkSpikeCapturedPacket.tcp(v6, link: .raw) == .unknown)
    }

    @Test("A tracked nonce's reassembled question counts per label, at the fixture or elsewhere")
    func trackedPerLabel() throws {
        let tracked = try NetworkSpikeNonce(hex: "00000000000000c1")
        var r = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: ["probe.a.test"])
        r.track(tracked)
        for f in [frame(seq: 100, flags: 2), frame(seq: 101, payload: framed(query(domain: tracked.label + ".probe.a.test"))),
                  frame(seq: 500, flags: 2, port: 50_001, to: elsewhere),
                  frame(seq: 501, payload: framed(query(domain: tracked.label + ".probe.a.test")), port: 50_001, to: elsewhere)] {
            try r.ingest(NetworkSpikeCapturedPacket.tcp(f, link: .raw))
        }
        _ = try r.finish()
        #expect(r.matchedByLabel[tracked.label]?.fixture == 1 && r.matchedByLabel[tracked.label]?.other == 1)
        #expect(r.matchedByLabel[nonce.label] == nil)
    }

    @Test("Measurement 18: a label's questions to its fixture server are counted apart, within elsewhere")
    func readinessServerPerLabel() throws {
        let tracked = try NetworkSpikeNonce(hex: "00000000000000c2")
        let readiness = NetworkSpikeCapturedPacket.readinessServer
        var r = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: ["probe.a.test"])
        r.track(tracked)
        let question = framed(query(domain: tracked.label + ".probe.a.test"))
        for f in [frame(seq: 100, flags: 2, to: readiness), frame(seq: 101, payload: question, to: readiness),
                  frame(seq: 500, flags: 2, port: 50_001, to: elsewhere), frame(seq: 501, payload: question, port: 50_001, to: elsewhere),
                  frame(seq: 900, flags: 2, port: 50_002), frame(seq: 901, payload: question, port: 50_002)] {
            try r.ingest(NetworkSpikeCapturedPacket.tcp(f, link: .raw))
        }
        _ = try r.finish()
        #expect(r.matchedByLabel[tracked.label]?.fixture == 1 && r.matchedByLabel[tracked.label]?.other == 2)
        #expect(r.readinessServerByLabel[tracked.label] == 1 && r.readinessServerByLabel.count == 1)
    }

    @Test("A SYN and one framed nonce question count as server path evidence and one matched message")
    func singleQuestion() throws {
        let c = try reduce([frame(seq: 100, flags: 2), frame(seq: 101, payload: framed(query()))])
        #expect(c.serverTCPSYNs == 1 && c.serverTCPDataSegments == 1 && c.matchedPhysicalTCPQueries == 1)
        #expect(c.matchedElsewherePhysicalTCPQueries == 0 && !c.invalidatesCase)
    }

    @Test("Every split point of the frame reassembles to exactly one matched message")
    func everySplit() throws {
        let p = framed(query())
        for cut in 1..<p.count {
            let c = try reduce([frame(seq: 100, flags: 2), frame(seq: 101, payload: Array(p[..<cut])),
                                frame(seq: 101 + UInt32(cut), payload: Array(p[cut...]))])
            #expect(c.matchedPhysicalTCPQueries == 1 && c.serverTCPDataSegments == 2 && !c.invalidatesCase, "cut \(cut)")
        }
    }

    @Test("Two coalesced messages in one segment count as two messages and one data segment")
    func coalesced() throws {
        let c = try reduce([frame(seq: 5, flags: 2), frame(seq: 6, payload: framed(query(id: 1)) + framed(query(id: 2)))])
        #expect(c.matchedPhysicalTCPQueries == 2 && c.serverTCPDataSegments == 1)
    }

    @Test("Out-of-order arrival fills the hole; identical retransmission and overlap never recount")
    func orderAndDuplicates() throws {
        let p = framed(query())
        let ooo = try reduce([frame(seq: 9, flags: 2), frame(seq: 20, payload: Array(p[10...])), frame(seq: 10, payload: Array(p[..<10]))])
        #expect(ooo.matchedPhysicalTCPQueries == 1 && !ooo.invalidatesCase)
        let dup = try reduce([frame(seq: 9, flags: 2), frame(seq: 10, payload: p), frame(seq: 10, payload: p),
                              frame(seq: 14, payload: Array(p[4...]))])
        #expect(dup.matchedPhysicalTCPQueries == 1 && dup.serverTCPDataSegments == 3 && !dup.invalidatesCase)
    }

    @Test("Contradictory bytes at the same offset make the epoch unattributable, before or after it would parse")
    func conflicts() throws {
        let p = framed(query())
        var changed = p; changed[p.count - 1] ^= 1
        for frames in [[frame(seq: 9, flags: 2), frame(seq: 10, payload: p), frame(seq: 10, payload: changed)],
                       [frame(seq: 9, flags: 2), frame(seq: 10, payload: changed), frame(seq: 10, payload: p)]] {
            let c = try reduce(frames)
            #expect(c.unattributedTCPFlows == 1 && c.matchedPhysicalTCPQueries == 0 && c.invalidatesCase)
        }
    }

    @Test("Sequence numbers wrap, and SYN data starts the stream")
    func wrapAndSYNData() throws {
        let p = framed(query())
        let wrap = try reduce([frame(seq: 0xffff_fffe, flags: 2), frame(seq: 0xffff_ffff, payload: Array(p[..<3])), frame(seq: 2, payload: Array(p[3...]))])
        #expect(wrap.matchedPhysicalTCPQueries == 1 && !wrap.invalidatesCase)
        let syn = try reduce([frame(seq: 40, flags: 2, payload: p)])
        #expect(syn.matchedPhysicalTCPQueries == 1 && syn.serverTCPSYNs == 1 && syn.serverTCPDataSegments == 1)
    }

    @Test("Data without an observed SYN is unattributable, later data cannot clear it, and only a new SYN starts a new epoch")
    func noSYN() throws {
        let p = framed(query())
        let c = try reduce([frame(seq: 10, payload: p), frame(seq: 10, payload: p), frame(seq: 10 + UInt32(p.count), flags: 0x11)])
        #expect(c.unattributedTCPFlows == 1 && c.matchedPhysicalTCPQueries == 0 && c.invalidatesCase)
        let next = try reduce([frame(seq: 10, payload: p), frame(seq: 9, flags: 2), frame(seq: 10, payload: p)])
        #expect(next.unattributedTCPFlows == 1 && next.matchedPhysicalTCPQueries == 1 && next.invalidatesCase)
    }

    @Test("A reused tuple with a new ISN is a new epoch; a same-ISN SYN retransmission keeps the epoch")
    func epochs() throws {
        let p = framed(query())
        let two = try reduce([frame(seq: 10, flags: 2), frame(seq: 11, payload: p), frame(seq: 5_000, flags: 2), frame(seq: 5_001, payload: p)])
        #expect(two.matchedPhysicalTCPQueries == 2 && two.serverTCPSYNs == 2 && !two.invalidatesCase)
        let same = try reduce([frame(seq: 10, flags: 2), frame(seq: 11, payload: p), frame(seq: 10, flags: 2)])
        #expect(same.matchedPhysicalTCPQueries == 1 && same.serverTCPSYNs == 2)
    }

    @Test("Unfinished tails and interior gaps are unattributable at finish")
    func incomplete() throws {
        let p = framed(query())
        for payload in [[p[0]], Array(p[..<5]), p + [0]] {
            let c = try reduce([frame(seq: 10, flags: 2), frame(seq: 11, payload: payload)])
            #expect(c.unattributedTCPFlows == 1 && c.matchedPhysicalTCPQueries == 0)
        }
        let gap = try reduce([frame(seq: 10, flags: 2), frame(seq: 11, payload: Array(p[..<4])), frame(seq: 20, payload: Array(p[9...]))])
        #expect(gap.unattributedTCPFlows == 1)
        let closedOverHole = try reduce([frame(seq: 10, flags: 2), frame(seq: 15, flags: 0x11, payload: Array(p[4...]))])
        #expect(closedOverHole.unattributedTCPFlows == 1)
    }

    @Test("Bounds: a 17th flow and bytes beyond the stream budget fail closed; truncation is unattributable")
    func bounds() throws {
        var frames: [Data] = []
        for port in 1...UInt16(NetworkSpikeTCPStreamReducer.maximumFlows + 1) { frames.append(frame(seq: 1, flags: 2, port: port)) }
        let flows = try reduce(frames)
        #expect(flows.tcpLimitExceeded == 1 && flows.invalidatesCase)
        let far = try reduce([frame(seq: 1, flags: 2), frame(seq: 2 + UInt32(NetworkSpikeTCPStreamReducer.maximumStreamBytes), payload: [0])])
        #expect(far.unattributedTCPFlows == 1)
        let truncated = try reduce([frame(seq: 1, flags: 2), frame(seq: 2, payload: Array(framed(query()).prefix(10)), declaredExtra: 40)])
        #expect(truncated.unattributedTCPFlows == 1 && truncated.serverTCPDataSegments == 1)
    }

    @Test("Other destinations stay visible: matched elsewhere, control and other names, control segments")
    func destinationsAndNames() throws {
        let c = try reduce([frame(seq: 1, flags: 2, to: elsewhere), frame(seq: 2, payload: framed(query()), to: elsewhere),
                            frame(seq: 7, flags: 2, port: 2), frame(seq: 8, payload: framed(query(domain: nonce.label + ".unmatched.a.test")), port: 2),
                            frame(seq: 7, flags: 2, port: 3), frame(seq: 8, payload: framed(query(domain: "example.test")), port: 3),
                            frame(seq: 9, flags: 0x10, port: 3)])
        #expect(c.otherTCPSYNs == 1 && c.otherTCPDataSegments == 1 && c.matchedPhysicalTCPQueries == 1 && c.matchedElsewherePhysicalTCPQueries == 1)
        #expect(c.controlPhysicalTCPQueries == 1 && c.otherPhysicalTCPQueries == 1 && c.controlTCPSegments == 1 && c.serverTCPSYNs == 2)
    }

    @Test("Finish seals once: repeated finish is stable and later input is refused; unknown packets invalidate")
    func sealing() throws {
        var r = NetworkSpikeTCPStreamReducer(nonce: nonce, matchDomains: ["a.test"])
        try r.ingest(.unknown)
        try r.ingest(NetworkSpikeCapturedPacket.tcp(frame(seq: 1, payload: [1]), link: .raw))
        let first = try r.finish()
        #expect(try r.finish() == first && first.unknownTCPPackets == 1 && first.unattributedTCPFlows == 1 && first.invalidatesCase)
        #expect(throws: NetworkSpikeValidationError.count) { try r.ingest(.unknown) }
    }

    @Test("Capture TCP counts decode strictly, and capture records keep TCP unmeasured when absent")
    func codec() throws {
        var c = NetworkSpikeCaptureTCPCounts()
        try c.increment(\.matchedPhysicalTCPQueries); try c.increment(\.serverTCPSYNs)
        let data = try JSONEncoder().encode(c)
        #expect(try JSONDecoder().decode(NetworkSpikeCaptureTCPCounts.self, from: data) == c)
        var raw = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        for change: (inout [String: Any]) -> Void in [{ $0["serverTCPSYNs"] = nil }, { $0["extra"] = 0 },
                                                     { $0["matchedElsewherePhysicalTCPQueries"] = 2 },
                                                     { $0["otherTCPSYNs"] = NetworkSpikeCaptureCounts.maximumCount + 1 }] {
            var copy = raw
            change(&copy)
            let bad = try JSONSerialization.data(withJSONObject: copy)
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeCaptureTCPCounts.self, from: bad) }
        }
        raw["serverTCPSYNs"] = 0
        _ = try JSONDecoder().decode(NetworkSpikeCaptureTCPCounts.self, from: JSONSerialization.data(withJSONObject: raw))

        let legacy = try JSONEncoder().encode(try NetworkSpikeCaptureCounts())
        #expect(!String(decoding: legacy, as: UTF8.self).contains("\"tcp\""))
        #expect(try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: legacy).tcp == nil)
        let measured = try NetworkSpikeCaptureCounts(tcp: c)
        #expect(try JSONDecoder().decode(NetworkSpikeCaptureCounts.self, from: JSONEncoder().encode(measured)) == measured && !measured.invalidatesCase)
        var bad = NetworkSpikeCaptureTCPCounts()
        try bad.increment(\.unattributedTCPFlows)
        #expect(try NetworkSpikeCaptureCounts(tcp: bad).invalidatesCase)
    }

    @Test("Counter increments fail closed at the record bound")
    func incrementBound() {
        var c = NetworkSpikeCaptureTCPCounts()
        c.matchedPhysicalTCPQueries = NetworkSpikeCaptureCounts.maximumCount
        #expect(throws: NetworkSpikeValidationError.count) { try c.increment(\.matchedPhysicalTCPQueries) }
    }

    @Test("The counter table names every counter exactly once")
    func fields() {
        let labels = Mirror(reflecting: NetworkSpikeCaptureTCPCounts()).children.compactMap(\.label)
        #expect(Set(labels) == Set(NetworkSpikeCaptureTCPCounts.fields.map(\.0)) && labels.count == NetworkSpikeCaptureTCPCounts.fields.count)
    }

    private func v6(next: UInt8, extensions: [[UInt8]] = [], transport: [UInt8]) -> Data {
        let body = extensions.flatMap { $0 } + transport
        return Data([0x60, 0, 0, 0] + word(UInt16(body.count)) + [next, 64] + Array(repeating: 0, count: 32) + body)
    }

    @Test("Only validated headers rule out TCP/53: IPv6 extension chains, short headers, fragments and short declared extents are unknown")
    func conservativeView() {
        let tcp53 = word(50_000) + word(53) + Array(repeating: 0, count: 16)
        let hopByHop: [UInt8] = [6, 0] + Array(repeating: 0, count: 6)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 0, extensions: [hopByHop], transport: tcp53), link: .raw) == .unknown)
        let fragment: [UInt8] = [6, 0, 0, 8, 0, 0, 0, 1]
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 44, extensions: [fragment], transport: tcp53), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 6, transport: [0xc3, 0x50]), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 17, transport: word(50_000) + word(53) + [0, 8, 0, 0]), link: .raw) == .notTCP53)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 6, transport: word(50_000) + word(443) + Array(repeating: 0, count: 16)), link: .raw) == .notTCP53)
        var nonFirst = Array(frame(seq: 1, dport: 443)); nonFirst[6] = 0x00; nonFirst[7] = 0x10
        #expect(NetworkSpikeCapturedPacket.tcp(Data(nonFirst), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(frame(seq: 1, dport: 443, declaredExtra: -19), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(Data([0, 0, 0, 9] + Array(frame(seq: 1))), link: .null) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(Data(Array(repeating: 0, count: 12) + [0x08, 0x06] + Array(repeating: 0, count: 28)), link: .ethernet) == .notTCP53)
    }

    @Test("Control and closing sequences beyond the captured bytes leave the epoch unattributed; normal closes stay clean")
    func controlExtent() throws {
        let p = framed(query())
        let len = UInt32(p.count)
        #expect(try reduce([frame(seq: 100, flags: 2), frame(seq: 201, flags: 0x11)]).unattributedTCPFlows == 1)
        #expect(try reduce([frame(seq: 100, flags: 2), frame(seq: 101, payload: p), frame(seq: 106 + len, flags: 0x11)]).unattributedTCPFlows == 1)
        #expect(try reduce([frame(seq: 100, flags: 2), frame(seq: 101, payload: p), frame(seq: 150 + len, flags: 0x14)]).unattributedTCPFlows == 1)
        #expect(try reduce([frame(seq: 100, flags: 2), frame(seq: 140, flags: 0x10)]).unattributedTCPFlows == 1)
        let normal = try reduce([frame(seq: 100, flags: 2), frame(seq: 101, flags: 0x10), frame(seq: 101, payload: p),
                                 frame(seq: 101 + len, flags: 0x11), frame(seq: 102 + len, flags: 0x10)])
        #expect(normal.matchedPhysicalTCPQueries == 1 && !normal.invalidatesCase)
        let isn: UInt32 = 0xffff_fff0
        let wrapped = try reduce([frame(seq: isn, flags: 2), frame(seq: isn &+ 1, payload: p),
                                  frame(seq: isn &+ 1 &+ len, flags: 0x11), frame(seq: isn &+ 2 &+ len, flags: 0x10)])
        #expect(wrapped.matchedPhysicalTCPQueries == 1 && !wrapped.invalidatesCase)
        let synOnly = try reduce([frame(seq: 7, flags: 2), frame(seq: 7, flags: 2)])
        #expect(synOnly.serverTCPSYNs == 2 && !synOnly.invalidatesCase)
        let finMoved = try reduce([frame(seq: 100, flags: 2), frame(seq: 101, payload: p), frame(seq: 101 + len, flags: 0x11),
                                   frame(seq: 105 + len, flags: 0x11)])
        #expect(finMoved.unattributedTCPFlows == 1)
    }

    @Test("Rejected DNS headers cannot establish non-matching attribution, even after a matched frame")
    func rejectedHeaders() throws {
        let qd0 = Array(repeating: UInt8(0), count: 12)
        var qd2 = query(); qd2[5] = 2
        var response = query(); response[2] |= 0x80
        var opcode = query(); opcode[2] |= 0x10
        for bad in [qd0, qd2, response, opcode] {
            let c = try reduce([frame(seq: 1, flags: 2), frame(seq: 2, payload: framed(query()) + framed(bad))])
            #expect(c.unattributedTCPFlows == 1 && c.matchedPhysicalTCPQueries == 0 && c.otherPhysicalTCPQueries == 0 && c.invalidatesCase)
        }
        let other = try reduce([frame(seq: 1, flags: 2), frame(seq: 2, payload: framed(query(domain: "example.test")))])
        #expect(other.otherPhysicalTCPQueries == 1 && !other.invalidatesCase)
    }

    @Test("FIN boundaries are order-independent: data beyond the FIN is ambiguous either way, and normal closes are clean either way")
    func finOrder() throws {
        let p = framed(query())
        let len = UInt32(p.count)
        for isn: UInt32 in [100, 0xffff_fff0] {
            let data = frame(seq: isn &+ 1, payload: p), syn = frame(seq: isn, flags: 2)
            let shortFIN = frame(seq: isn &+ len, flags: 0x11)
            #expect(try reduce([syn, data, shortFIN]).unattributedTCPFlows == 1)
            #expect(try reduce([syn, shortFIN, data]).unattributedTCPFlows == 1)
            let fin = frame(seq: isn &+ 1 &+ len, flags: 0x11), last = frame(seq: isn &+ 2 &+ len, flags: 0x10)
            for order in [[syn, data, fin, last], [syn, data, last, fin], [syn, last, fin, data], [syn, fin, data, last]] {
                let c = try reduce(order)
                #expect(c.matchedPhysicalTCPQueries == 1 && !c.invalidatesCase)
            }
            #expect(try reduce([syn, data, fin, frame(seq: isn &+ 3 &+ len, flags: 0x10)]).unattributedTCPFlows == 1)
        }
    }

    @Test("IPv6: AH or any unrecognised next header before TCP/53 stays unknown; recognised non-TCP terminals are not TCP/53")
    func ipv6Unhandled() {
        let tcp53 = word(50_000) + word(53) + Array(repeating: 0, count: 16)
        let ah: [UInt8] = [6, 1] + Array(repeating: 0, count: 10)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 51, extensions: [ah], transport: tcp53), link: .raw) == .unknown)
        let hopToAH: [UInt8] = [51, 0] + Array(repeating: 0, count: 6)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 0, extensions: [hopToAH, ah], transport: tcp53), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 200, transport: tcp53), link: .raw) == .unknown)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 58, transport: [128, 0, 0, 0]), link: .raw) == .notTCP53)
        #expect(NetworkSpikeCapturedPacket.tcp(v6(next: 59, transport: []), link: .raw) == .notTCP53)
    }
}

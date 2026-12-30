import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// The TCP physical control's epoch matcher and validity rule.
struct NetworkSpikeTCPControlTests {
    private let source: [UInt8] = [192, 0, 2, 10]
    private let control: [UInt8] = [203, 0, 113, 56]

    private func seg(seq: UInt32, flags: UInt8 = 0x02, port: UInt16 = 50_000, to: [UInt8]? = nil) -> NetworkSpikeCapturedTCP {
        .segment(.init(source: source, sourcePort: port, destination: to ?? control, sequence: seq, flags: flags, payload: [], truncated: false))
    }
    private func matcher() -> NetworkSpikeTCPControlMatcher { .init(source: source, sourcePort: 50_000, destination: control, selectedIndex: 4) }

    @Test("The first SYN on the selected interface fixes the epoch; a separated SYN with that sequence is a retry")
    func epochAndRetry() {
        var m = matcher()
        m.ingest(seg(seq: 7_000), index: 4, at: 0)
        m.ingest(seg(seq: 7_000), index: 4, at: 1_000_000)
        #expect(m.epochISN == 7_000 && m.counts.epochEstablished && m.counts.retries == 1 && m.counts.closeCopies == 0)
    }

    @Test("Two copies of one SYN, on another interface or too close together, never make a retry")
    func copiesAreNotRetries() {
        var m = matcher()
        m.ingest(seg(seq: 7_000), index: 4, at: 0)
        m.ingest(seg(seq: 7_000), index: 5, at: 1_000_000)
        m.ingest(seg(seq: 7_000), index: 4, at: 100_000)
        #expect(m.counts.retries == 0 && m.counts.otherInterfaceSYNs == 1 && m.counts.closeCopies == 1)
        var other = matcher()
        other.ingest(seg(seq: 7_000), index: 5, at: 0)
        other.ingest(seg(seq: 7_000), index: 5, at: 1_000_000)
        #expect(!other.counts.epochEstablished && other.counts.otherInterfaceSYNs == 2)
    }

    @Test("Another sequence or any non-SYN on the tuple is contradictory; other tuples are ignored; unreadable is counted")
    func contradictions() {
        var m = matcher()
        m.ingest(seg(seq: 7_000), index: 4, at: 0)
        m.ingest(seg(seq: 8_000), index: 4, at: 1_000_000)
        m.ingest(seg(seq: 7_000, flags: 0x12), index: 4, at: 1_100_000)
        m.ingest(seg(seq: 7_000, port: 50_001), index: 4, at: 1_200_000)
        m.ingest(seg(seq: 7_000, to: [203, 0, 113, 57]), index: 4, at: 1_300_000)
        m.ingest(.notTCP53, index: 4, at: 1_400_000)
        m.ingest(.unknown, index: 4, at: 1_500_000)
        #expect(m.counts.otherOnTuple == 2 && m.counts.retries == 0 && m.counts.unknown == 1)
    }

    @Test("Valid only with route, intact drain, epoch, a separated retry, nothing contradictory or unreadable, and no PCB disagreement")
    func validity() {
        var good = NetworkSpikeTCPControlCounts(); good.epochEstablished = true; good.retries = 1
        #expect(NetworkSpikeTCPControl(routeLookupErrno: nil, routeMatchedCapture: true, counts: good, pcbAgrees: nil, intact: true).valid)
        #expect(NetworkSpikeTCPControl(routeLookupErrno: nil, routeMatchedCapture: true, counts: good, pcbAgrees: true, intact: true).valid)
        var noEpoch = good; noEpoch.epochEstablished = false
        var noRetry = good; noRetry.retries = 0
        var other = good; other.otherOnTuple = 1
        var unknown = good; unknown.unknown = 1
        let failing: [(Int32?, Bool, NetworkSpikeTCPControlCounts, Bool?, Bool)] = [
            (65, true, good, nil, true), (nil, false, good, nil, true), (nil, true, good, false, true), (nil, true, good, nil, false),
            (nil, true, noEpoch, nil, true), (nil, true, noRetry, nil, true), (nil, true, other, nil, true), (nil, true, unknown, nil, true),
        ]
        for (lookup, matched, counts, pcb, intact) in failing {
            #expect(!NetworkSpikeTCPControl(routeLookupErrno: lookup, routeMatchedCapture: matched, counts: counts, pcbAgrees: pcb,
                                            intact: intact).valid)
        }
    }

    @Test("The PCB lookups, socket error and capture counts are descriptive, round-trip through a worker frame and are recorded")
    func diagnostics() throws {
        var good = NetworkSpikeTCPControlCounts(); good.epochEstablished = true; good.retries = 1
        let capture = try NetworkSpikeCaptureCounts(matchedPhysicalUDPQueries: 0, controlPhysicalUDPQueries: 0, otherPhysicalUDPQueries: 2,
                                                    physicalTCPSYNs: 3, droppedPackets: 0)
        let errors: [NetworkSpikeTCPControlSocketError] = [.notAttempted, .readFailed(errno: EBADF), .value(0), .value(EHOSTUNREACH)]
        for (early, final) in [(NetworkSpikeTCPControlPCBLookup.found(state: 2), NetworkSpikeTCPControlPCBLookup.absent),
                               (.readFailed, .ambiguous), (.notAttempted, .found(state: 4))] {
            for error in errors {
                let control = NetworkSpikeTCPControl(routeLookupErrno: nil, routeMatchedCapture: true, counts: good, pcbAgrees: nil,
                    intact: true, earlyPCB: early, finalPCB: final, socketError: error, capture: capture)
                #expect(control.valid)
                _ = try NetworkSpikeWorkerMessage.tcpControlContext(control).frame()
                let decoded = try JSONDecoder().decode(NetworkSpikeTCPControl.self, from: JSONEncoder().encode(control))
                #expect(decoded == control)
            }
        }
        let control = NetworkSpikeTCPControl(routeLookupErrno: nil, routeMatchedCapture: true, counts: .init(), pcbAgrees: nil, intact: true,
            earlyPCB: .found(state: 2), finalPCB: .absent, socketError: .value(0), capture: capture)
        let text = String(decoding: try JSONEncoder().encode(NetworkSpikeTCPControlRecord(caseID: .guardTCPStreamRetry, method: .getaddrinfo,
                                                                                          control: control)), as: UTF8.self)
        #expect(text.contains("\"earlyPCB\"") && text.contains("\"finalPCB\"") && text.contains("\"socketError\"")
                && text.contains("\"physicalTCPSYNs\":3") && text.contains("\"valid\":false"))
    }

    private func probe(_ r: NetworkSpikeSourceProbe.Requested, _ source: NetworkSpikeSourceProbe.Source, tunnel: Int64?, physical: Int64?,
                       intact: Bool = true) -> NetworkSpikeSourceProbe {
        var t = NetworkSpikeTCPControlCounts(), p = NetworkSpikeTCPControlCounts()
        t.epochEstablished = tunnel != nil; p.epochEstablished = physical != nil
        return .init(requested: r, source: source, connect: tunnel != nil ? .established : .pending, errno: nil, tunnel: t, physical: p,
                     tunnelFirstMilliseconds: tunnel, physicalFirstMilliseconds: physical, tunnelHandshakes: tunnel != nil ? 1 : 0,
                     intact: intact)
    }

    @Test("Source probe: the path is where a tuple SYN was seen; the initial path is the earlier first SYN")
    func sourceProbePath() {
        #expect(probe(.tunnelSource, .fixtureTunnel, tunnel: 1, physical: nil).path == .tunnel)
        #expect(probe(.physicalSource, .selectedPhysical, tunnel: nil, physical: 2).path == .physical)
        let both = probe(.physicalSource, .selectedPhysical, tunnel: 5, physical: 2)
        #expect(both.path == .both && both.initialPath == .physical)
        #expect(probe(.physicalSource, .selectedPhysical, tunnel: 2, physical: 2).initialPath == nil)
        #expect(probe(.unspecifiedSource, .fixtureTunnel, tunnel: nil, physical: nil).path == .unobserved)
    }

    @Test("Source probe: readable needs the requested source class (a known one when unspecified), an attempted connect and intact captures")
    func sourceProbeReadable() {
        #expect(probe(.tunnelSource, .fixtureTunnel, tunnel: 1, physical: nil).readable)
        #expect(!probe(.tunnelSource, .otherInterface, tunnel: 1, physical: nil).readable)
        #expect(!probe(.physicalSource, .fixtureTunnel, tunnel: 1, physical: nil).readable)
        #expect(!probe(.tunnelSource, .fixtureTunnel, tunnel: 1, physical: nil, intact: false).readable)
        #expect(probe(.unspecifiedSource, .fixtureTunnel, tunnel: 1, physical: nil).readable)
        #expect(!probe(.unspecifiedSource, .unknown, tunnel: 1, physical: nil).readable)
        #expect(!NetworkSpikeSourceProbe(requested: .tunnelSource, source: .unavailable, connect: .notAttempted, errno: nil, tunnel: .init(),
                                         physical: .init(), tunnelFirstMilliseconds: nil, physicalFirstMilliseconds: nil, tunnelHandshakes: 0,
                                         intact: true).readable)
    }

    @Test("Source probe context: complete needs all three readable, observed probes and the tunnel route; P leaving the tunnel is read only then")
    func sourceProbeContext() throws {
        let scoped = [probe(.tunnelSource, .fixtureTunnel, tunnel: 1, physical: nil),
                      probe(.physicalSource, .selectedPhysical, tunnel: nil, physical: 1),
                      probe(.unspecifiedSource, .fixtureTunnel, tunnel: 1, physical: nil)]
        let c = try NetworkSpikeSourceProbeContext(probes: scoped, scopedRoute: 1, checkInterface: 0, routeSelectsTunnel: true)
        #expect(c.complete && c.physicalSourceLeavesTunnel == true)
        var through = scoped; through[1] = probe(.physicalSource, .selectedPhysical, tunnel: 1, physical: nil)
        #expect(try NetworkSpikeSourceProbeContext(probes: through, scopedRoute: nil, checkInterface: nil, routeSelectsTunnel: true)
            .physicalSourceLeavesTunnel == false)
        var missing = scoped; missing[2] = probe(.unspecifiedSource, .fixtureTunnel, tunnel: nil, physical: nil)
        let incomplete = try NetworkSpikeSourceProbeContext(probes: missing, scopedRoute: 1, checkInterface: 0, routeSelectsTunnel: true)
        #expect(!incomplete.complete && incomplete.physicalSourceLeavesTunnel == nil)
        #expect(!(try NetworkSpikeSourceProbeContext(probes: scoped, scopedRoute: 1, checkInterface: 0, routeSelectsTunnel: false).complete))
        #expect(!(try NetworkSpikeSourceProbeContext(probes: Array(scoped.prefix(2)), scopedRoute: 1, checkInterface: 0,
                                                     routeSelectsTunnel: true).complete))
        // The worker frame and the supervisor's stdout record.
        _ = try NetworkSpikeWorkerMessage.sourceProbeContext(c).frame()
        let record = try String(data: JSONEncoder().encode(NetworkSpikeSourceProbeRecord(caseID: .tcpSourceProbe, method: .getaddrinfo, context: c)),
                                encoding: .utf8) ?? ""
        #expect(record.contains("\"physicalSource\":\"physical\"") && record.contains("\"complete\":true"))
        #expect(NetworkSpikeBatch.tcpSourceProbe.cases == [.tcpSourceProbe] && NetworkSpikeCase.tcpSourceProbe.measurement == .guardTCP)
        #expect(NetworkSpikePlan.methods(for: .tcpSourceProbe) == [.getaddrinfo])
    }

    @Test("A context with a duplicate probe kind is rejected when built and when decoded, so the supervisor never reports it")
    func sourceProbeDuplicates() throws {
        let duplicate = [probe(.tunnelSource, .fixtureTunnel, tunnel: 1, physical: nil), probe(.tunnelSource, .fixtureTunnel, tunnel: 2, physical: nil)]
        #expect(throws: NetworkSpikeValidationError.schema) {
            try NetworkSpikeSourceProbeContext(probes: duplicate, scopedRoute: nil, checkInterface: nil, routeSelectsTunnel: true)
        }
        let one = try NetworkSpikeSourceProbeContext(probes: [duplicate[0]], scopedRoute: nil, checkInterface: nil, routeSelectsTunnel: true)
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(one)) as? [String: Any])
        let probes = try #require(object["probes"] as? [Any])
        object["probes"] = probes + probes
        let malformed = try JSONSerialization.data(withJSONObject: object)
        #expect(throws: NetworkSpikeValidationError.schema) { try JSONDecoder().decode(NetworkSpikeSourceProbeContext.self, from: malformed) }
        // The same bytes inside a worker message fail decoding, never reaching the supervisor's report.
        let wrapped = try JSONEncoder().encode(NetworkSpikeWorkerMessage.sourceProbeContext(one))
        var message = try #require(JSONSerialization.jsonObject(with: wrapped) as? [String: Any])
        let key = try #require(message.keys.first)
        var payload = try #require(message[key] as? [String: Any])
        var inner = try #require(payload["_0"] as? [String: Any])
        inner["probes"] = probes + probes; payload["_0"] = inner; message[key] = payload
        #expect(key == "sourceProbeContext")
        #expect(throws: NetworkSpikeValidationError.schema) {
            try JSONDecoder().decode(NetworkSpikeWorkerMessage.self, from: JSONSerialization.data(withJSONObject: message))
        }
    }
}

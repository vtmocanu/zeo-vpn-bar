import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 14 fixture responder: receipts bound to nonce, destination
/// server and kind; unarmed nonces counted and never answered; bounds.
struct NetworkSpikeReplacementResponderTests {
    private func word(_ value: UInt16) -> [UInt8] { [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)] }
    private func checksum(_ bytes: [UInt8]) -> UInt16 {
        let padded = bytes + (bytes.count.isMultiple(of: 2) ? [] : [0])
        var total = stride(from: 0, to: padded.count, by: 2).reduce(UInt32(0)) { $0 + UInt32(padded[$1]) * 256 + UInt32(padded[$1 + 1]) }
        while total > 0xffff { total = (total & 0xffff) + (total >> 16) }
        return UInt16(0xffff - total)
    }
    private func nonce(_ n: Int) throws -> NetworkSpikeNonce { try .init(hex: String(format: "%016x", n)) }
    private let owner = try! NetworkSpikeNonce(hex: "00000000000000ff")

    /// An IPv4 UDP question for `nonce` to `server`, utun-framed.
    private func query(_ nonce: NetworkSpikeNonce, to server: NetworkSpikeDNSServer) -> Data {
        let source: [UInt8] = [192, 0, 2, 10], destination = server.ipv4
        let body = Array(NetworkSpikeReplacementResponder.question(nonce, owner: owner, id: 0x1234))
        var transport = word(40_000) + word(53) + word(UInt16(8 + body.count)) + [0, 0] + body
        let sum = checksum(source + destination + [0, 17] + word(UInt16(transport.count)) + transport)
        transport.replaceSubrange(6..<8, with: word(sum == 0 ? 0xffff : sum))
        var header: [UInt8] = [0x45, 0] + word(UInt16(20 + transport.count)) + [0, 0, 0x40, 0, 64, 17, 0, 0] + source + destination
        header.replaceSubrange(10..<12, with: word(checksum(header)))
        return Data([0, 0, 0, 2] + header + transport)
    }

    @Test("an armed probe nonce is answered by the server it was sent to, with a receipt naming nonce, server and kind")
    func receipts() throws {
        var responder = NetworkSpikeReplacementResponder()
        let (a, b) = (try nonce(1), try nonce(2))
        responder.arm(a, kind: .probe); responder.arm(b, kind: .probe)
        #expect(responder.respond(query(a, to: .first)) != nil)
        #expect(responder.respond(query(b, to: .second)) != nil)
        #expect(responder.servers(for: a, kind: .probe) == [.first] && responder.servers(for: b, kind: .probe) == [.second])
        #expect(responder.receipts == [.init(nonce: a, server: .first, kind: .probe, atMicroseconds: 0),
                                       .init(nonce: b, server: .second, kind: .probe, atMicroseconds: 0)])
    }

    @Test("the readiness question is the fixture's own question shape")
    func questionShape() throws {
        let q = try NetworkSpikeDNS.question(NetworkSpikeReplacementResponder.question(try nonce(5), owner: owner, id: 7))
        #expect(q.questionBytes.count > 0)
        #expect(Array(NetworkSpikeReplacementResponder.question(try nonce(5), owner: owner, id: 7).prefix(2)) == [0, 7])
    }

    @Test("a readiness receipt is its own kind and never counts as probe evidence")
    func readinessKind() throws {
        var responder = NetworkSpikeReplacementResponder()
        let ready = try nonce(3)
        responder.arm(ready, kind: .readiness)
        #expect(responder.respond(query(ready, to: .second)) != nil)
        #expect(responder.servers(for: ready, kind: .readiness) == [.second] && responder.servers(for: ready, kind: .probe).isEmpty)
        // Re-arming the same nonce as another kind does not change it.
        responder.arm(ready, kind: .probe)
        #expect(responder.armed.count == 1 && responder.armed[0].1 == .readiness)
    }

    @Test("an unarmed nonce to a fixture server is counted and never answered; other destinations are ignored")
    func unarmed() throws {
        var responder = NetworkSpikeReplacementResponder()
        responder.arm(try nonce(1), kind: .probe)
        #expect(responder.respond(query(try nonce(9), to: .second)) == nil && responder.unarmed == 1 && responder.receipts.isEmpty)
        #expect(responder.respond(Data([0, 0, 0, 2])) == nil && responder.unarmed == 1)
    }

    @Test("IPv6 fixture packets are ignored before parsing; a matching reply needs the ID, response bit and question")
    func ipv4OnlyAndReplyMatch() throws {
        var responder = NetworkSpikeReplacementResponder()
        let n = try nonce(4)
        responder.arm(n, kind: .readiness)
        var v6 = Array(query(n, to: .second)); v6[3] = 30
        #expect(responder.respond(Data(v6)) == nil && responder.receipts.isEmpty && responder.unarmed == 0)
        let question = NetworkSpikeReplacementResponder.question(n, owner: owner, id: 0x0102)
        let answered = responder.respond(query(n, to: .second))
        let reply = try #require(answered)
        // The utun reply carries IP and UDP headers; its DNS payload starts after them.
        let dns = Data(Array(reply)[(4 + 20 + 8)...])
        #expect(!NetworkSpikeReplacementResponder.replyMatches(dns, question: question)) // other ID (the query used 0x1234)
        let same = NetworkSpikeReplacementResponder.question(n, owner: owner, id: 0x1234)
        #expect(NetworkSpikeReplacementResponder.replyMatches(dns, question: same))
        #expect(!NetworkSpikeReplacementResponder.replyMatches(same, question: same)) // a question is not a response
        let other = NetworkSpikeReplacementResponder.question(try nonce(5), owner: owner, id: 0x1234)
        #expect(!NetworkSpikeReplacementResponder.replyMatches(dns, question: other))
    }

    @Test("a held nonce's reply is queued with its receipt time, duplicates are suppressed, and release returns it once")
    func heldReplies() throws {
        var responder = NetworkSpikeReplacementResponder()
        let n = try nonce(7)
        responder.arm(n, kind: .held)
        #expect(responder.respond(query(n, to: .first), at: 100) == nil)
        #expect(responder.respond(query(n, to: .first), at: 900) == nil)
        #expect(responder.firstReceipt(for: n) == 100 && responder.receipts.count == 2)
        let release = responder.release(n, at: 1_000)
        #expect(release.reply != nil && release.onTime && responder.release(n, at: 1_000).reply == nil)
        // After release, a retry is answered normally.
        #expect(responder.respond(query(n, to: .first), at: 1_000) != nil)
    }

    @Test("a hold ends at its limit independently of release; the expired hold is recorded and a later release finds nothing")
    func holdLimit() throws {
        var responder = NetworkSpikeReplacementResponder()
        let n = try nonce(8)
        responder.arm(n, kind: .held)
        #expect(responder.respond(query(n, to: .first), at: 1_000) == nil)
        #expect(responder.expireHolds(now: 1_000 + NetworkSpikeReplacementResponder.holdLimit - 1).isEmpty)
        #expect(responder.expireHolds(now: 1_000 + NetworkSpikeReplacementResponder.holdLimit).count == 1)
        #expect(responder.expiredHolds.contains(n.label) && responder.release(n, at: 9_000_000).reply == nil)
    }

    @Test("a release exactly at the limit, before any expiry pass, ends the hold but cannot qualify")
    func lateRelease() throws {
        var responder = NetworkSpikeReplacementResponder()
        let n = try nonce(9)
        responder.arm(n, kind: .held)
        #expect(responder.respond(query(n, to: .first), at: 1_000) == nil)
        let late = responder.release(n, at: 1_000 + NetworkSpikeReplacementResponder.holdLimit)
        #expect(late.reply != nil && !late.onTime && responder.expiredHolds.contains(n.label))
        var early = NetworkSpikeReplacementResponder()
        early.arm(n, kind: .held)
        _ = early.respond(query(n, to: .first), at: 1_000)
        #expect(early.release(n, at: 1_000 + NetworkSpikeReplacementResponder.holdLimit - 1).onTime)
    }

    @Test("arming beyond the bound marks the responder overflowed")
    func bounds() throws {
        var responder = NetworkSpikeReplacementResponder()
        for n in 0..<NetworkSpikeReplacementResponder.maximumArmed { responder.arm(try nonce(n + 1), kind: .probe) }
        #expect(!responder.overflowed)
        responder.arm(try nonce(10_000), kind: .probe)
        #expect(responder.overflowed && responder.armed.count == NetworkSpikeReplacementResponder.maximumArmed)
    }

    @Test("measurement 15 opts into the larger armed bound; the default stays 64 and requests are clamped")
    func markerBound() throws {
        #expect(NetworkSpikeReplacementResponder().armedLimit == 64)
        #expect(NetworkSpikeReplacementResponder(armedLimit: 10_000).armedLimit == NetworkSpikeMarkerLimits.armed)
        #expect(NetworkSpikeReplacementResponder(armedLimit: 0).armedLimit == 1)
        var responder = NetworkSpikeReplacementResponder(armedLimit: NetworkSpikeMarkerLimits.armed)
        for n in 0..<NetworkSpikeMarkerLimits.armed { responder.arm(try nonce(n + 1), kind: .probe) }
        #expect(!responder.overflowed)
        responder.arm(try nonce(10_000), kind: .probe)
        #expect(responder.overflowed && responder.armed.count == NetworkSpikeMarkerLimits.armed)
    }

    @Test("readiness route: only a selection elsewhere or ESRCH is a refusal; other lookup errors and a zero tunnel index are failures")
    func readinessRoute() {
        #expect(NetworkSpikeReadinessRoute.classify(status: 0, error: 0, index: 7, tunnelIndex: 7) == .selectsTunnel)
        #expect(NetworkSpikeReadinessRoute.classify(status: 0, error: 0, index: 4, tunnelIndex: 7) == .refused)
        #expect(NetworkSpikeReadinessRoute.classify(status: -1, error: ESRCH, index: 0, tunnelIndex: 7) == .refused)
        #expect(NetworkSpikeReadinessRoute.classify(status: -1, error: EPERM, index: 0, tunnelIndex: 7) == .lookupFailed(EPERM))
        #expect(NetworkSpikeReadinessRoute.classify(status: -1, error: EIO, index: 7, tunnelIndex: 7) == .lookupFailed(EIO))
        #expect(NetworkSpikeReadinessRoute.classify(status: 0, error: 0, index: 0, tunnelIndex: 7) == .lookupFailed(0))
        #expect(NetworkSpikeReadinessRoute.classify(status: 0, error: 0, index: 7, tunnelIndex: 0) == .invalidSetup)
    }

    @Test("the readiness question lies under the case's own domain, so the case capture matches it")
    func readinessUnderOwner() throws {
        let q = try NetworkSpikeDNS.question(NetworkSpikeReplacementResponder.question(try nonce(6), owner: owner, id: 1))
        #expect(q.labels == [try nonce(6).label, "probe", owner.label, "a", "test"])
    }
}

/// Measurement 14 plumbing: facts cross one worker frame, the supervisor
/// protocol admits them while ready, and the stdout records carry them.
struct NetworkSpikeReplacementPlumbingTests {
    private func probes(_ count: Int) -> [NetworkSpikeReplacementProbe] {
        (0..<count).map { .init(startMicroseconds: Int64($0) * 250_000 + 999_999_999, endMicroseconds: Int64($0) * 250_000 + 1_004_999_999,
                                succeeded: true, answeredBy: .second, exposed: true) }
    }
    private var facts: NetworkSpikeReplacementFacts {
        .init(captureValid: true, controlsValid: true, aReady: true, bPathReady: true,
              addB: .init(beganMicroseconds: 999_999_999, returnedMicroseconds: 1_000_999_999), bothRendered: true,
              removeA: .init(beganMicroseconds: 2_000_999_999, returnedMicroseconds: 2_001_999_999),
              aAbsentVerifiedMicroseconds: 2_002_999_999, guardsAndKeysIntact: true, otherExposure: true, cleanupClean: true,
              probes: probes(NetworkSpikeReplacementScheduler().maximumProbes))
    }
    private var failure: NetworkSpikeReadinessFailureFacts {
        .init(captureValid: true, controlsValid: true, withdrawalVerified: true, readinessFailed: true, bNeverAdded: true,
              aAndGuardsIntact: true, cleanupClean: true, otherExposure: false, probes: probes(NetworkSpikeReplacementScheduler().maximumProbes))
    }

    @Test("maximal facts fit one worker frame for both variants")
    func frameBound() throws {
        for message in [NetworkSpikeWorkerMessage.replacementContext(facts), .readinessFailureContext(failure)] {
            let body = try JSONEncoder().encode(message)
            #expect(body.count <= LaneMessageKind.setup.maximumBytes)
            _ = try message.frame()
        }
    }

    @Test("the supervisor protocol admits both contexts while ready, without ledger changes")
    func protocolReceipt() throws {
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let manifest = try NetworkSpikeManifest(nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"),
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        var p = NetworkSpikeSupervisorProtocol(manifest: manifest)
        _ = try p.receive(.hello(manifest.nonce), save: { _ in })
        for message in [NetworkSpikeWorkerMessage.replacementContext(facts), .readinessFailureContext(failure)] {
            #expect(try p.receive(message, save: { _ in Issue.record("no save") }) == nil && p.phase == .ready)
        }
    }

    @Test("the stdout records name their scope and carry the facts")
    func records() throws {
        let replacement = String(decoding: try JSONEncoder().encode(
            NetworkSpikeReplacementContextRecord(caseID: .guardNeighbour, method: .getaddrinfo, facts: facts)), as: UTF8.self)
        #expect(replacement.contains("\"scope\":\"replacementContext\"") && replacement.contains("\"probes\""))
        let readiness = String(decoding: try JSONEncoder().encode(
            NetworkSpikeReadinessFailureContextRecord(caseID: .guardNeighbour, method: .getaddrinfo, facts: failure)), as: UTF8.self)
        #expect(readiness.contains("\"scope\":\"readinessFailureContext\"") && readiness.contains("\"withdrawalVerified\""))
    }
}

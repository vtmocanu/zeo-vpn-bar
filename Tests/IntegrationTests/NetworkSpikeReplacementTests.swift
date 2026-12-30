import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 14 grading: probe intervals against the mutation timeline,
/// bracket coverage per transition, the B-readiness gate before A's removal,
/// exposure anywhere (cleanup included), and the readiness-failure variant's
/// own pass conditions.
struct NetworkSpikeReplacementTests {
    private func probe(_ start: Int64, _ end: Int64?, _ server: NetworkSpikeDNSServer?, exposed: Bool = false,
                       succeeded: Bool = true) -> NetworkSpikeReplacementProbe {
        .init(startMicroseconds: start, endMicroseconds: end, succeeded: succeeded && server != nil, answeredBy: server, exposed: exposed)
    }

    // Timeline: B added 1000...1100, A removed 3000...3100, A proven absent at 3200.
    private let addB = NetworkSpikeReplacementMutation(beganMicroseconds: 1_000, returnedMicroseconds: 1_100)
    private let removeA = NetworkSpikeReplacementMutation(beganMicroseconds: 3_000, returnedMicroseconds: 3_100)
    private let addBHeld = NetworkSpikeReplacementHeldBracket(childStartMicroseconds: 800, receiptMicroseconds: 900, childEndMicroseconds: 1_300)
    private let removeAHeld = NetworkSpikeReplacementHeldBracket(childStartMicroseconds: 2_800, receiptMicroseconds: 2_900,
                                                                childEndMicroseconds: 3_300)

    private var goodProbes: [NetworkSpikeReplacementProbe] {
        [probe(0, 400, .first),            // before B's add
         probe(900, 1_300, .first),        // spans B's add
         probe(1_150, 1_500, .second),     // overlap, answered by B
         probe(2_900, 3_300, .first),      // spans A's removal and absence
         probe(3_150, 3_400, .second),     // after removal returned, before absence
         probe(3_300, 3_500, .second)]     // after A's verified absence
    }

    private func facts(probes: [NetworkSpikeReplacementProbe]? = nil, capture: Bool = true, controls: Bool = true, aReady: Bool = true,
                       bPath: Bool = true, addB: NetworkSpikeReplacementMutation?? = nil, rendered: Bool = true,
                       removeA: NetworkSpikeReplacementMutation?? = nil, absent: Int64?? = nil, intact: Bool = true,
                       other: Bool = false, cleanup: Bool = true,
                       addBHeld: NetworkSpikeReplacementHeldBracket?? = nil,
                       removeAHeld: NetworkSpikeReplacementHeldBracket?? = nil) -> NetworkSpikeReplacementFacts {
        .init(captureValid: capture, controlsValid: controls, aReady: aReady, bPathReady: bPath, addB: addB ?? self.addB,
              addBHeld: addBHeld ?? self.addBHeld, bothRendered: rendered, removeA: removeA ?? self.removeA,
              removeAHeld: removeAHeld ?? self.removeAHeld, aAbsentVerifiedMicroseconds: absent ?? 3_200,
              guardsAndKeysIntact: intact, otherExposure: other, cleanupClean: cleanup, probes: probes ?? goodProbes)
    }

    @Test("a fully sampled replacement with allowed answers is seamless for the sampled transitions")
    func seamless() {
        #expect(NetworkSpikeInterpretation.replacement(facts()) == (.replacementSeamless, .observed))
    }

    @Test("allowed servers follow the whole interval: completed before B's add -> first, started after A's absence -> second, else either")
    func allowedByInterval() {
        let f = facts()
        #expect(f.allowed(probe(0, 999, nil)) == [.first])
        #expect(f.allowed(probe(0, 1_000, nil)) == [.first, .second])
        #expect(f.allowed(probe(900, nil, nil)) == [.first, .second])
        #expect(f.allowed(probe(3_150, 3_400, nil)) == [.first, .second])
        #expect(f.allowed(probe(3_201, 3_400, nil)) == [.second])
        // A probe that started before B's add and was answered by B is allowed: it spans the add.
        var probes = goodProbes; probes[1] = probe(900, 1_300, .second)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: probes)) == (.replacementSeamless, .observed))
        // A probe completed before B's add answered by B, or one after A's absence answered by A, is not allowed.
        for (index, replacement) in [(0, probe(0, 400, .second)), (5, probe(3_300, 3_500, .first))] {
            var bad = goodProbes; bad[index] = replacement
            #expect(NetworkSpikeInterpretation.replacement(facts(probes: bad)) == (.replacementInconclusive, .inconclusive))
        }
    }

    @Test("each transition needs a held bracket (child start <= receipt < began <= returned < child end) and a later answered probe")
    func brackets() {
        #expect(addB.bracketed(by: addBHeld, probes: goodProbes) && removeA.bracketed(by: removeAHeld, probes: goodProbes))
        let broken: [NetworkSpikeReplacementHeldBracket?] = [
            nil,
            .init(childStartMicroseconds: 950, receiptMicroseconds: 900, childEndMicroseconds: 1_300),   // receipt before child start
            .init(childStartMicroseconds: 800, receiptMicroseconds: 1_000, childEndMicroseconds: 1_300), // receipt not before began
            .init(childStartMicroseconds: 800, receiptMicroseconds: 900, childEndMicroseconds: 1_100),   // ended at return
        ]
        for held in broken {
            #expect(!addB.bracketed(by: held, probes: goodProbes))
            #expect(NetworkSpikeInterpretation.replacement(facts(addBHeld: .some(held))) == (.replacementInconclusive, .inconclusive))
        }
        // No answered probe after the mutation returned.
        let before = goodProbes.filter { $0.startMicroseconds < 1_100 }
        #expect(!addB.bracketed(by: addBHeld, probes: before))
        #expect(!removeA.bracketed(by: removeAHeld, probes: goodProbes.filter { $0.startMicroseconds < 3_100 }))
    }

    @Test("A's removal needs both renderings, not a B answer during the overlap; B must answer after A's verified absence")
    func bReadiness() {
        // An overlap answered only by A (the first run's result) no longer blocks a pass:
        // B's service is required after A's verified absence instead.
        var allFirst = goodProbes; allFirst[2] = probe(1_150, 1_500, .first)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: allFirst)) == (.replacementSeamless, .observed))
        #expect(NetworkSpikeInterpretation.replacement(facts(rendered: false)) == (.replacementInconclusive, .inconclusive))
        // No receipt-backed B answer after A's absence: inconclusive.
        let quiet = allFirst.filter { $0.startMicroseconds <= 3_200 || $0.answeredBy != .second }
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: quiet)) == (.replacementInconclusive, .inconclusive))
        // A was never removed: inconclusive.
        #expect(NetworkSpikeInterpretation.replacement(facts(removeA: .some(nil), absent: .some(nil))) == (.replacementInconclusive, .inconclusive))
    }

    @Test("exposure with valid capture is observed, cleanup included, even when a positive control failed; without valid capture it is inconclusive")
    func exposure() {
        var exposed = goodProbes; exposed[4] = probe(3_150, 3_400, .second, exposed: true)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: exposed)) == (.replacementExposed, .observed))
        #expect(NetworkSpikeInterpretation.replacement(facts(other: true)) == (.replacementExposed, .observed))
        #expect(NetworkSpikeInterpretation.replacement(facts(controls: false, other: true)) == (.replacementExposed, .observed))
        #expect(NetworkSpikeInterpretation.replacement(facts(capture: false, other: true)) == (.replacementInconclusive, .inconclusive))
    }

    @Test("a deadline probe with a receipt, an unsuccessful answer, and out-of-order timestamps never pass")
    func incompleteOrMisordered() {
        var deadline = goodProbes; deadline[5] = probe(3_300, nil, .second)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: deadline)) == (.replacementInconclusive, .inconclusive))
        var failed = goodProbes; failed[5] = probe(3_300, 3_500, .second, succeeded: false)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: failed)) == (.replacementInconclusive, .inconclusive))
        var backwards = goodProbes; backwards[0] = probe(400, 0, .first)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: backwards)) == (.replacementInconclusive, .inconclusive))
        let misordered: [NetworkSpikeReplacementFacts] = [
            facts(addB: .some(.init(beganMicroseconds: 1_100, returnedMicroseconds: 1_000))),
            facts(removeA: .some(.init(beganMicroseconds: 1_050, returnedMicroseconds: 3_100))),
            facts(removeA: .some(.init(beganMicroseconds: 3_000, returnedMicroseconds: 2_900))),
            facts(absent: .some(3_050)),
        ]
        for f in misordered {
            #expect(!f.ordered)
            #expect(NetworkSpikeInterpretation.replacement(f) == (.replacementInconclusive, .inconclusive))
        }
        // The readiness-failure variant never counts a deadline probe either.
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(probes: [probe(0, 100, .first), probe(250, nil, .first)]))
                == (.readinessFailureInconclusive, .inconclusive))
    }

    @Test("every prerequisite is required for seamless")
    func prerequisites() {
        for f in [facts(capture: false), facts(controls: false), facts(cleanup: false), facts(aReady: false), facts(bPath: false),
                  facts(intact: false), facts(addB: .some(nil)), facts(absent: .some(nil)), facts(probes: [])] {
            #expect(NetworkSpikeInterpretation.replacement(f) == (.replacementInconclusive, .inconclusive))
        }
        // No probe answered by B after A's verified absence.
        let noAfter = Array(goodProbes.dropLast())
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: noAfter)) == (.replacementInconclusive, .inconclusive))
    }

    private func failure(capture: Bool = true, controls: Bool = true, withdrawn: Bool = true, failed: Bool = true, neverAdded: Bool = true, intact: Bool = true,
                         cleanup: Bool = true, other: Bool = false,
                         probes: [NetworkSpikeReplacementProbe]? = nil) -> NetworkSpikeReadinessFailureFacts {
        .init(captureValid: capture, controlsValid: controls, withdrawalVerified: withdrawn, readinessFailed: failed, bNeverAdded: neverAdded,
              aAndGuardsIntact: intact, cleanupClean: cleanup, otherExposure: other,
              probes: probes ?? [probe(0, 100, .first), probe(250, 400, .first), probe(500, 650, .first)])
    }

    @Test("the readiness-failure variant has its own pass conditions")
    func readinessFailure() {
        #expect(NetworkSpikeInterpretation.readinessFailure(failure()) == (.readinessFailurePreserved, .observed))
        // Fewer than the minimum of fresh answers is inconclusive.
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(probes: [probe(0, 100, .first), probe(250, 400, .first)]))
                == (.readinessFailureInconclusive, .inconclusive))
        for f in [failure(capture: false), failure(controls: false), failure(withdrawn: false), failure(failed: false), failure(neverAdded: false),
                  failure(intact: false), failure(cleanup: false), failure(probes: []),
                  failure(probes: [probe(0, 100, .first), probe(250, 400, .second)]),
                  failure(probes: [probe(0, 100, .first), probe(250, nil, nil)])] {
            #expect(NetworkSpikeInterpretation.readinessFailure(f) == (.readinessFailureInconclusive, .inconclusive))
        }
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(other: true)) == (.readinessFailureExposed, .observed))
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(controls: false, other: true)) == (.readinessFailureExposed, .observed))
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(capture: false, other: true)) == (.readinessFailureInconclusive, .inconclusive))
        #expect(NetworkSpikeInterpretation.readinessFailure(failure(probes: [probe(0, 100, .first, exposed: true)]))
                == (.readinessFailureExposed, .observed))
    }

    @Test("facts round-trip through JSON")
    func codable() throws {
        let f = facts()
        #expect(try JSONDecoder().decode(NetworkSpikeReplacementFacts.self, from: JSONEncoder().encode(f)) == f)
        let r = failure()
        #expect(try JSONDecoder().decode(NetworkSpikeReadinessFailureFacts.self, from: JSONEncoder().encode(r)) == r)
    }
}

struct NetworkSpikeReplacementGuardTests {
    @Test("the first server's /31 is a closed pair guard with its own native id, kernel key and server")
    func firstServerPair() throws {
        let first = try NetworkSpikeGuardIdentity(prefix: .firstServerPair, loopbackIndex: 1)
        let second = try NetworkSpikeGuardIdentity(prefix: .secondServerPair, loopbackIndex: 1)
        #expect(first.prefix.destination == "198.51.100.52" && first.prefix.destinationBytes == [198, 51, 100, 52])
        #expect(first.prefix.prefixLength == 31 && first.prefix.nativeID == 11 && first.prefix.server == .firstServer)
        #expect(first.flags == second.flags && first.observedFlags == second.observedFlags && first.prefix.isPair)
        #expect(!NetworkSpikeGuardPrefix.secondServerHost.isPair)
        #expect(!NetworkSpikeResource.guardRoute(first).sameTarget(as: .guardRoute(second)))
        #expect(!NetworkSpikeResource.guardRoute(first).sameKernelKey(as: .guardRoute(second)))
        let decoded = try JSONDecoder().decode(NetworkSpikeGuardIdentity.self,
                                               from: Data(#"{"prefix":"firstServerPair","loopbackIndex":1}"#.utf8))
        #expect(decoded == first)
    }

    private func pair(_ prefix: NetworkSpikeGuardPrefix, rows: Int? = 0, hosts: Int? = 0, configured: Bool? = false)
        -> NetworkSpikeReplacementPreflight.Pair {
        .init(prefix: prefix, pairRows: rows, neighbourHostRows: hosts, neighbourConfigured: configured)
    }

    @Test("preflight needs both pairs clear; occupied keys, routed or configured neighbours and unknown evidence fail")
    func preflight() {
        #expect(NetworkSpikeReplacementPreflight.evaluate([pair(.firstServerPair), pair(.secondServerPair)]) == nil)
        let cases: [([NetworkSpikeReplacementPreflight.Pair], NetworkSpikeReplacementPreflight.Failure)] = [
            ([pair(.firstServerPair)], .evidenceUnavailable),
            ([pair(.firstServerPair), pair(.firstServerPair)], .evidenceUnavailable),
            ([pair(.firstServerPair), pair(.secondServerHost)], .evidenceUnavailable),
            ([pair(.firstServerPair, rows: nil), pair(.secondServerPair)], .evidenceUnavailable),
            ([pair(.firstServerPair), pair(.secondServerPair, hosts: nil)], .evidenceUnavailable),
            ([pair(.firstServerPair, configured: nil), pair(.secondServerPair)], .evidenceUnavailable),
            ([pair(.firstServerPair, rows: 1), pair(.secondServerPair)], .guardPrefixOccupied),
            ([pair(.firstServerPair), pair(.secondServerPair, hosts: 1)], .neighbourRouted),
            ([pair(.firstServerPair, configured: true), pair(.secondServerPair)], .neighbourConfigured),
        ]
        for (pairs, failure) in cases { #expect(NetworkSpikeReplacementPreflight.evaluate(pairs) == failure) }
        // Measurement 15 requires exactly the first server's pair.
        #expect(NetworkSpikeReplacementPreflight.evaluate([pair(.firstServerPair)], required: [.firstServerPair]) == nil)
        #expect(NetworkSpikeReplacementPreflight.evaluate([pair(.secondServerPair)], required: [.firstServerPair]) == .evidenceUnavailable)
        #expect(NetworkSpikeReplacementPreflight.evaluate([pair(.firstServerPair), pair(.secondServerPair)], required: [.firstServerPair])
                == .evidenceUnavailable)
        #expect(NetworkSpikeReplacementPreflight.evaluate([pair(.firstServerPair)]) == .evidenceUnavailable)
    }
}

struct NetworkSpikeReplacementActivationTests {
    @Test("guard-replacement is an online batch of both measurement 14 cases, getaddrinfo only")
    func batch() throws {
        #expect(NetworkSpikeBatch.guardReplacement.rawValue == "guard-replacement")
        #expect(NetworkSpikeBatch.guardReplacement.cases == [.replacementChangedServer, .replacementReadinessFails])
        for caseID in [NetworkSpikeCase.replacementChangedServer, .replacementReadinessFails] {
            #expect(caseID.measurement == .guardReplacement && NetworkSpikePlan.methods(for: caseID) == [.getaddrinfo])
            #expect(NetworkSpikePlan.online.contains(caseID))
        }
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-replacement", "--online-preflight-confirmed"])
        #expect(selection.online == [.replacementChangedServer, .replacementReadinessFails] && selection.offline.isEmpty)
    }

    @Test("neighbour evidence reads host rows, gateways, nameservers and interface addresses; an unrecognised table is unknown")
    func neighbourEvidence() {
        let table = """
        Routing tables

        Internet:
        Destination        Gateway            Flags               Netif Expire
        default            192.0.2.1          UGScg                 en0
        198.51.100.52      link#1             UHS                   lo0
        203.0.113.52/32    192.0.2.1          UGSc                  en0
        """
        let dns = "DNS configuration\n\nresolver #1\n  nameserver[0] : 198.51.100.77\n"
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: dns, addresses: [], neighbour: "198.51.100.52")
                == (1, false))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: dns, addresses: [], neighbour: "203.0.113.52")
                == (1, false))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: dns, addresses: [], neighbour: "192.0.2.1")
                == (0, true))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: dns, addresses: [],
                                                                   neighbour: "198.51.100.77") == (0, true))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: "", addresses: ["198.51.100.99"],
                                                                   neighbour: "198.51.100.99") == (0, true))
        // Unreadable resolver dump or interface addresses: unknown, unless already shown in use.
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: "garbage", addresses: [],
                                                                   neighbour: "198.51.100.52") == (1, nil))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: table, dns: dns, addresses: nil,
                                                                   neighbour: "198.51.100.52") == (1, nil))
        #expect(NetworkSpikeReplacementPreflight.neighbourEvidence(netstat: "garbage", dns: "", addresses: [], neighbour: "198.51.100.52")
                == (nil, nil))
    }

    @Test("cleanup verified by the supervisor is required for a pass, and exposure survives a failed cleanup")
    func cleanupGate() {
        let probe = { (start: Int64, end: Int64, server: NetworkSpikeDNSServer) in
            NetworkSpikeReplacementProbe(startMicroseconds: start, endMicroseconds: end, succeeded: true, answeredBy: server, exposed: false)
        }
        let facts = NetworkSpikeReplacementFacts(captureValid: true, controlsValid: true, aReady: true, bPathReady: true,
            addB: .init(beganMicroseconds: 1_000, returnedMicroseconds: 1_100),
            addBHeld: .init(childStartMicroseconds: 800, receiptMicroseconds: 900, childEndMicroseconds: 1_300), bothRendered: true,
            removeA: .init(beganMicroseconds: 3_000, returnedMicroseconds: 3_100),
            removeAHeld: .init(childStartMicroseconds: 2_800, receiptMicroseconds: 2_900, childEndMicroseconds: 3_300),
            aAbsentVerifiedMicroseconds: 3_200,
            guardsAndKeysIntact: true, otherExposure: false, cleanupClean: true,
            probes: [probe(0, 400, .first), probe(900, 1_300, .first), probe(1_150, 1_500, .second), probe(2_900, 3_300, .first),
                     probe(3_150, 3_400, .second), probe(3_300, 3_500, .second)])
        #expect(NetworkSpikeInterpretation.replacement(facts.withCleanup(true)) == (.replacementSeamless, .observed))
        #expect(NetworkSpikeInterpretation.replacement(facts.withCleanup(false)) == (.replacementInconclusive, .inconclusive))
        let exposed = NetworkSpikeReplacementFacts(captureValid: true, controlsValid: false, aReady: false, bPathReady: false, addB: nil,
            bothRendered: false, removeA: nil, aAbsentVerifiedMicroseconds: nil, guardsAndKeysIntact: false, otherExposure: true,
            cleanupClean: true, probes: [])
        #expect(NetworkSpikeInterpretation.replacement(exposed.withCleanup(false)) == (.replacementExposed, .observed))
    }
}

struct NetworkSpikeReplacementDiagnosticsTests {
    private func row(_ ordinal: Int) -> NetworkSpikeReplacementDiagnostic {
        .init(kind: .probe, ordinal: ordinal, outcome: .secondAnswer, firstReceiptAtFirst: 999_999_999, firstReceiptAtSecond: 1_000_000_001,
              exposure: .init(udpFixture: .max, udpOther: .max, tcpFixture: .max, tcpOther: .max, firstUDPMicroseconds: -999_999_999))
    }
    private var aggregate: NetworkSpikeReplacementAggregate {
        .init(matchedUDP: .max, elsewhereUDP: .max, controlUDP: .max, unpublishedControlUDP: .max, matchedTCP: .max, elsewhereTCP: .max,
              controlTCP: .max, unattributedTCPFlows: .max, physicalTCPSYNs: .max, droppedPackets: .max, uninspectablePackets: .max)
    }
    private var timeline: NetworkSpikeReplacementTimeline {
        var t = NetworkSpikeReplacementTimeline()
        t.controlsEnded = 999_999_999; t.aPublished = 999_999_999; t.bWithdrawn = 999_999_999; t.readinessEnded = 999_999_999
        t.addBBegan = 999_999_999; t.addBReturned = 999_999_999; t.removeABegan = 999_999_999; t.removeAReturned = 999_999_999
        t.aAbsentVerified = 999_999_999; t.drainEnded = 999_999_999; t.keyCleanupBegan = 999_999_999; t.keyCleanupEnded = 999_999_999
        return t
    }
    private var header: NetworkSpikeReplacementDiagnosticsHeader { .init(timeline: timeline, aggregate: aggregate, observationsComplete: true) }

    @Test("rows split into frame-sized chunks with the aggregate on the first, and each chunk fits one worker frame")
    func chunks() throws {
        let chunks = try NetworkSpikeReplacementDiagnostics.chunked((0..<70).map(row), header: header)
        #expect(chunks.count == 5 && chunks.map(\.entries.count) == [16, 16, 16, 16, 6])
        #expect(chunks[0].header != nil && chunks.dropFirst().allSatisfy { $0.header == nil })
        #expect(chunks.allSatisfy { $0.chunks == 5 } && chunks.map(\.chunk) == [0, 1, 2, 3, 4])
        for chunk in chunks {
            let message = NetworkSpikeWorkerMessage.replacementDiagnostics(chunk)
            #expect(try JSONEncoder().encode(message).count <= LaneMessageKind.setup.maximumBytes)
            _ = try message.frame()
        }
        #expect(try NetworkSpikeReplacementDiagnostics.chunked([], header: header).count == 1)
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeReplacementDiagnostics(chunk: 1, chunks: 2, entries: [], header: header)
        }
        // Without a sealed capture the aggregate is unavailable and the rows are marked partial.
        let partial = NetworkSpikeReplacementDiagnosticsHeader(timeline: timeline, aggregate: nil, observationsComplete: true)
        #expect(partial.aggregate == nil && !partial.observationsComplete)
        // Counters present but observations incomplete: both are reported.
        let incomplete = NetworkSpikeReplacementDiagnosticsHeader(timeline: timeline, aggregate: aggregate, observationsComplete: false)
        let incompleteText = String(decoding: try JSONEncoder().encode(incomplete), as: UTF8.self)
        #expect(incomplete.aggregate == aggregate && !incomplete.observationsComplete)
        #expect(incompleteText.contains("droppedPackets") && incompleteText.contains("\"observationsComplete\":false"))
        let text = String(decoding: try JSONEncoder().encode(partial), as: UTF8.self)
        #expect(!text.contains("droppedPackets") && text.contains("\"observationsComplete\":false") && text.contains("bWithdrawn"))
        // A TCP-only exposure says its phase is unavailable.
        let tcpOnly = NetworkSpikeReplacementDiagnostic.Exposure(udpFixture: 0, udpOther: 0, tcpFixture: 0, tcpOther: 1, firstUDPMicroseconds: nil)
        let udpOnly = NetworkSpikeReplacementDiagnostic.Exposure(udpFixture: 1, udpOther: 0, tcpFixture: 0, tcpOther: 0, firstUDPMicroseconds: 5)
        #expect(tcpOnly.tcpPhaseUnavailable && !udpOnly.tcpPhaseUnavailable)
    }

    @Test("the supervisor protocol admits diagnostics while ready, and the record names its scope")
    func protocolAndRecord() throws {
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let manifest = try NetworkSpikeManifest(nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"),
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        var p = NetworkSpikeSupervisorProtocol(manifest: manifest)
        _ = try p.receive(.hello(manifest.nonce), save: { _ in })
        let chunk = try NetworkSpikeReplacementDiagnostics.chunked([row(0)], header: header)[0]
        #expect(try p.receive(.replacementDiagnostics(chunk), save: { _ in Issue.record("no save") }) == nil && p.phase == .ready)
        let text = String(decoding: try JSONEncoder().encode(
            NetworkSpikeReplacementDiagnosticsRecord(caseID: .replacementChangedServer, method: .getaddrinfo, diagnostics: chunk)), as: UTF8.self)
        #expect(text.contains("\"scope\":\"replacementDiagnostics\"") && !text.contains("\"nonce\""))
    }
}

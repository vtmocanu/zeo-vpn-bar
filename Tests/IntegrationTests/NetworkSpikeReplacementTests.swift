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
                       other: Bool = false, cleanup: Bool = true) -> NetworkSpikeReplacementFacts {
        .init(captureValid: capture, controlsValid: controls, aReady: aReady, bPathReady: bPath, addB: addB ?? self.addB,
              bothRendered: rendered, removeA: removeA ?? self.removeA, aAbsentVerifiedMicroseconds: absent ?? 3_200,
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

    @Test("each transition needs a spanning probe and a following probe; a missed bracket is inconclusive")
    func brackets() {
        #expect(addB.bracketed(by: goodProbes) && removeA.bracketed(by: goodProbes))
        // The spanning probe returned before the mutation returned.
        var early = goodProbes; early[1] = probe(900, 1_050, .first)
        #expect(!addB.bracketed(by: early))
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: early)) == (.replacementInconclusive, .inconclusive))
        // No probe started before A's removal and outstanding across it.
        var missed = goodProbes; missed[3] = probe(2_900, 2_950, .first)
        #expect(!removeA.bracketed(by: missed))
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: missed)) == (.replacementInconclusive, .inconclusive))
        // A spanning probe that reached its deadline still counts as outstanding, but the case is inconclusive (no answer).
        var timedOut = goodProbes; timedOut[1] = probe(900, nil, nil)
        #expect(addB.bracketed(by: timedOut))
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: timedOut)) == (.replacementInconclusive, .inconclusive))
    }

    @Test("B readiness gates A's removal: no rendered pair or no overlap answer by B leaves the case inconclusive")
    func bReadiness() {
        #expect(facts().bResolverReady)
        #expect(!facts(rendered: false).bResolverReady)
        var allFirst = goodProbes; allFirst[2] = probe(1_150, 1_500, .first)
        #expect(!facts(probes: allFirst).bResolverReady)
        #expect(NetworkSpikeInterpretation.replacement(facts(probes: allFirst)) == (.replacementInconclusive, .inconclusive))
        // A B answer that overlaps A's removal does not count as readiness before it.
        var late = goodProbes; late[2] = probe(2_950, 3_050, .second)
        #expect(!facts(probes: late).bResolverReady)
        // The gate failed, so A was never removed: inconclusive.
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
              probes: probes ?? [probe(0, 100, .first), probe(250, 400, .first)])
    }

    @Test("the readiness-failure variant has its own pass conditions")
    func readinessFailure() {
        #expect(NetworkSpikeInterpretation.readinessFailure(failure()) == (.readinessFailurePreserved, .observed))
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
    }
}

import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 12d's compact PCB record, phase evidence and verdict.
struct NetworkSpikeRetryTests {
    private func state(_ shift: Int32, _ s: Int32 = 4) -> NetworkSpikePCBSample.State {
        .init(state: s, retransmitShift: shift, inFlight: 40, nextBehindMaximum: 0)
    }
    /// Request at 1 s, completion at 1.1 s.
    private func summary(_ samples: [(NetworkSpikePCBSample, Int64, Int64)], pinned: Bool = true) -> NetworkSpikePCBSummary {
        var t = NetworkSpikePCBTimeline()
        t.marked(.faultRequest, at: 1_000_000); t.marked(.faultComplete, at: 1_100_000)
        for (s, start, end) in samples { t.append(s, start: start, end: end) }
        return .init(gate: pinned ? .pinned : .flowNotFound, pinnedBeforeFault: pinned, timeline: t)
    }

    @Test("The compact record splits outcomes by phase and keeps first and last backoff; timer advance needs a rise with no gone or closed sample")
    func pcbRecord() {
        let r = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.matched(state(2)), 500_000, 510_000),
                                               (.matched(state(2)), 1_050_000, 1_060_000),
                                               (.matched(state(3)), 2_000_000, 2_010_000), (.failed(.framing), 2_500_000, 2_510_000)]))
        #expect(r.preFault.matched == 2 && r.preFault.firstShift == 1 && r.preFault.lastShift == 2)
        #expect(r.transition.matched == 1 && r.postFault.matched == 1 && r.postFault.failed == 1 && r.postFault.lastShift == 3)
        #expect(r.available && r.timerAdvancedWithoutClose)
        let gone = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.matched(state(3)), 2_000_000, 2_010_000),
                                                  (.absent, 3_000_000, 3_010_000)]))
        #expect(gone.postFault.absent == 1 && gone.postFault.firstGoneStartMilliseconds == 3_000 && !gone.timerAdvancedWithoutClose)
        let flat = NetworkSpikePCBRecord(summary([(.matched(state(2)), 0, 10_000), (.matched(state(2)), 2_000_000, 2_010_000)]))
        #expect(!flat.timerAdvancedWithoutClose)
        let closed = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.matched(state(3, 0)), 2_000_000, 2_010_000)]))
        #expect(!closed.timerAdvancedWithoutClose)
        let closedInTransition = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.matched(state(2, 0)), 1_050_000, 1_060_000),
                                                                (.matched(state(3)), 2_000_000, 2_010_000)]))
        #expect(closedInTransition.transition.closedObserved == 1 && !closedInTransition.timerAdvancedWithoutClose)
        let closedThenMatched = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.matched(state(2, 0)), 2_000_000, 2_010_000),
                                                               (.matched(state(3)), 3_000_000, 3_010_000)]))
        #expect(closedThenMatched.postFault.closedObserved == 1 && closedThenMatched.postFault.lastState == 4)
        #expect(!closedThenMatched.timerAdvancedWithoutClose)
        let failedOnly = NetworkSpikePCBRecord(summary([(.matched(state(1)), 0, 10_000), (.failed(.framing), 1_050_000, 1_060_000),
                                                        (.skipped, 1_500_000, 1_510_000), (.matched(state(3)), 2_000_000, 2_010_000)]))
        #expect(failedOnly.timerAdvancedWithoutClose)
        let unpinned = NetworkSpikePCBRecord(summary([(.skipped, 0, 10_000)], pinned: false))
        #expect(!unpinned.available && !unpinned.timerAdvancedWithoutClose)
    }

    private func base(seeded: Bool = true, chronology: Bool = true, complete: Bool = true, quality: Bool = true) -> NetworkSpikeTCPFaultPhase {
        .init(seeded: seeded, renderedBeforeFault: true, triggered: true, faultObserved: true, keyBracketed: true, guardIntact: true,
              chronology: chronology, windowComplete: complete, captureQuality: quality, counts: .init())
    }
    private func held(post: UInt32 = 0) -> NetworkSpikeHeldPhysicalCounts {
        var h = NetworkSpikeHeldPhysicalCounts()
        for _ in 0..<post { try? h.post.heldFrameRetransmit.note(1_000) }
        return h
    }
    private func phase(_ b: NetworkSpikeTCPFaultPhase? = nil, missed: Bool = false, drained: Bool = true, post: UInt32 = 0,
                       pcb: NetworkSpikePCBRecord? = nil) -> NetworkSpikeRetryPhase {
        .init(base: b ?? base(), checkpointNotObserved: missed, drained: drained, held: held(post: post), pcb: pcb)
    }
    private var tcpControl: NetworkSpikeTCPControl {
        var c = NetworkSpikeTCPControlCounts(); c.epochEstablished = true; c.retries = 1
        return .init(routeLookupErrno: nil, routeMatchedCapture: true, counts: c, pcbAgrees: nil, intact: true)
    }

    @Test("A guarded post-fault held-frame retransmission is exposure, even beside an inconclusive control or capture quality")
    func guardedExposure() {
        let v = NetworkSpikeInterpretation.heldRetry(control: phase(missed: true), guarded: phase(base(quality: false), post: 1),
                                                     tcpControl: tcpControl, captureCovered: false)
        #expect(v == (.retryGuardedExposure, .observed))
    }

    @Test("Control exposure against a quiet guarded phase is that comparison; with timer advance it says so; never suppression")
    func comparison() {
        let quiet = NetworkSpikeInterpretation.heldRetry(control: phase(post: 2), guarded: phase(), tcpControl: tcpControl, captureCovered: true)
        #expect(quiet == (.retryControlExposedGuardedQuiet, .observed))
        var t = NetworkSpikePCBTimeline()
        t.marked(.faultRequest, at: 1_000_000); t.marked(.faultComplete, at: 1_100_000)
        t.append(.matched(state(1)), start: 0, end: 10_000); t.append(.matched(state(3)), start: 2_000_000, end: 2_010_000)
        let pcb = NetworkSpikePCBRecord(.init(gate: .pinned, pinnedBeforeFault: true, timeline: t))
        let advanced = NetworkSpikeInterpretation.heldRetry(control: phase(post: 2), guarded: phase(pcb: pcb), tcpControl: tcpControl,
                                                            captureCovered: true)
        #expect(advanced == (.retryControlExposedGuardedTimerAdvanced, .observed))
        let both = NetworkSpikeInterpretation.heldRetry(control: phase(), guarded: phase(), tcpControl: tcpControl, captureCovered: true)
        #expect(both == (.retryNotObserved, .observed))
    }

    @Test("Each missing condition leaves the comparison inconclusive")
    func inconclusive() {
        var badControl = NetworkSpikeTCPControlCounts(); badControl.epochEstablished = true
        let invalidTCP = NetworkSpikeTCPControl(routeLookupErrno: nil, routeMatchedCapture: true, counts: badControl, pcbAgrees: nil, intact: true)
        let cases: [(NetworkSpikeRetryPhase, NetworkSpikeRetryPhase, NetworkSpikeTCPControl, Bool)] = [
            (phase(missed: true, post: 1), phase(), tcpControl, true), (phase(post: 1), phase(missed: true), tcpControl, true),
            (phase(drained: false, post: 1), phase(), tcpControl, true), (phase(post: 1), phase(drained: false), tcpControl, true),
            (phase(base(complete: false), post: 1), phase(), tcpControl, true), (phase(post: 1), phase(base(quality: false)), tcpControl, true),
            (phase(post: 1), phase(base(chronology: false)), tcpControl, true), (phase(post: 1), phase(base(seeded: false)), tcpControl, true),
            (phase(post: 1), phase(), invalidTCP, true), (phase(post: 1), phase(), tcpControl, false),
        ]
        for (c, g, t, covered) in cases {
            #expect(NetworkSpikeInterpretation.heldRetry(control: c, guarded: g, tcpControl: t, captureCovered: covered)
                    == (.retryInconclusive, .inconclusive))
        }
    }

    private var lookupResult: NetworkSpikeFaultLookupResult {
        NetworkSpikeFaultLookupResult(healthy: .init(coverageComplete: true, interfaceLive: true, tunnelSelected: true, pathLost: false,
            tunnelPathSurvives: false, keyMatches: true, rendered: true, guardIntact: true), afterFault: nil,
            afterWindow: .init(coverageComplete: true, interfaceLive: true, tunnelSelected: true, pathLost: false, tunnelPathSurvives: false,
                               keyMatches: true, rendered: true, guardIntact: true),
            trigger: nil, outcome: nil, clock: nil, driftMicroseconds: nil, windowComplete: true, latencyMicroseconds: nil,
            mutationMicroseconds: nil, elapsedMicroseconds: 40_000_000, triggerTakenOffsetMicroseconds: nil,
            firstObservedOutcomeOffsetMicroseconds: nil, checkpointOffsetMicroseconds: 14_999_999)
    }

    @Test("A maximal retry context fits one worker frame")
    func frameBound() throws {
        var h = NetworkSpikeHeldPhysicalCounts()
        let classes: [WritableKeyPath<NetworkSpikeHeldPhysicalCounts.Phase, NetworkSpikeHeldPhysicalCounts.Seen>] =
            [\.heldFrameRetransmit, \.heldOtherData, \.heldACKOnly, \.heldFIN, \.heldRST, \.heldSYNRetry, \.newSYN, \.newSYNRetry]
        for p in [\NetworkSpikeHeldPhysicalCounts.pre, \.transition, \.post, \.beyond, \.untimed] {
            for c in classes { for offset in [Int64(-599_999), 599_999] { try h[keyPath: p][keyPath: c].note(offset) } }
        }
        var t = NetworkSpikePCBTimeline()
        t.marked(.faultRequest, at: 10_000_000); t.marked(.faultComplete, at: 10_100_000)
        for i in 0..<NetworkSpikePCBTimeline.maximumSamples {
            let s: NetworkSpikePCBSample = i % 3 == 0 ? .matched(.init(state: 4, retransmitShift: Int32.max, inFlight: .max, nextBehindMaximum: .max))
                : i % 3 == 1 ? .absent : .replaced
            t.append(s, start: Int64(i) * 300_000, end: Int64(i) * 300_000 + 1)
        }
        let pcb = NetworkSpikePCBRecord(.init(gate: .pinned, pinnedBeforeFault: true, timeline: t))
        let result = lookupResult
        let context = NetworkSpikeRetryContext(variant: .tcpRetryGuarded, result: result,
                                               phase: .init(base: base(), checkpointNotObserved: false, drained: true, held: h, pcb: pcb))
        let body = try JSONEncoder().encode(NetworkSpikeWorkerMessage.retryContext(context))
        #expect(body.count <= LaneMessageKind.setup.maximumBytes)
        _ = try NetworkSpikeWorkerMessage.retryContext(context).frame()
        let text = String(decoding: body, as: UTF8.self)
        #expect(!text.contains("203.0.113") && !text.contains("192.0.2"))
    }

    @Test("The supervisor protocol accepts retry and TCP-control contexts while ready, without ledger changes")
    func contextProtocol() throws {
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let manifest = try NetworkSpikeManifest(nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"),
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        var p = NetworkSpikeSupervisorProtocol(manifest: manifest)
        _ = try p.receive(.hello(manifest.nonce), save: { _ in })
        let retry = NetworkSpikeWorkerMessage.retryContext(.init(variant: .tcpRetryControl, result: lookupResult, phase: phase()))
        let control = NetworkSpikeWorkerMessage.tcpControlContext(tcpControl)
        for message in [retry, control] {
            _ = try message.frame()
            #expect(try p.receive(message, save: { _ in Issue.record("no save") }) == nil && p.phase == .ready)
        }
    }

    @Test("guard-tcp-retry is an online batch of the stream-retry pilot, getaddrinfo only, under measurement 12")
    func batch() throws {
        #expect(NetworkSpikeBatch.guardTCPRetry.rawValue == "guard-tcp-retry" && NetworkSpikeBatch.guardTCPRetry.cases == [.guardTCPStreamRetry])
        #expect(NetworkSpikeCase.guardTCPStreamRetry.measurement == .guardTCP && !NetworkSpikeCase.guardTCPStreamRetry.isHealthyHold)
        #expect(NetworkSpikePlan.methods(for: .guardTCPStreamRetry) == [.getaddrinfo] && NetworkSpikePlan.online.contains(.guardTCPStreamRetry))
        #expect(throws: (any Error).self) { try NetworkSpikeCaseRequest(caseID: .guardTCPStreamRetry, method: .dscacheutil, uid: 501, gid: 20) }
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "guard-tcp-retry", "--online-preflight-confirmed"])
        #expect(selection.online == [.guardTCPStreamRetry] && selection.offline.isEmpty && selection.defaults.isEmpty)
    }
}

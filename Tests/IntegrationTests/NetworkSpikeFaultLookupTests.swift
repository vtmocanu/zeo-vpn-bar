import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// The fault-window driver against scripted effects on a virtual clock, and
/// the measurement 12 verdict. Nothing here needs root.
struct NetworkSpikeFaultLookupTests {
    struct Failure: Error {}

    /// Virtual time in microseconds; `pause` advances it.
    struct Fake: NetworkSpikeFaultEffects {
        var monotonic: Int64 = 0
        var wallBase: Int64 = 1_700_000_000_000_000
        /// From this monotonic time on, wall time is shifted by `wallShift`.
        var wallStepAt: Int64?
        var wallShift: Int64 = 0
        var triggerAt: Int64?
        var clientDoneAt: Int64? = 60_000_000
        var faultThrows = false
        var snapshotThrows: NetworkSpikeFaultSnapshot.Point?
        var survivesAfterFault = false
        /// One pause starting at or after this time jumps two seconds.
        var gapAt: Int64?
        /// From this time on, each sample takes two seconds.
        var slowSampleAt: Int64?
        var stopThrows = false
        var started = false, stops = 0, abandons = 0, takes = 0, faults = 0
        var samples: [Int64] = []
        var points: [NetworkSpikeFaultSnapshot.Point] = []

        func now() -> NetworkSpikeClockPair {
            let shift = wallStepAt.map { monotonic >= $0 ? wallShift : 0 } ?? 0
            return .init(wall: wallBase + monotonic + shift, monotonic: monotonic)
        }
        mutating func startClient() throws { started = true }
        mutating func clientOutcome() throws -> NetworkSpikeLookupOutcome? {
            guard let clientDoneAt, monotonic >= clientDoneAt else { return nil }
            return .noSuchHost
        }
        mutating func stopClient() throws {
            stops += 1
            if stopThrows { throw Failure() }
        }
        mutating func abandonClient() { abandons += 1 }
        mutating func sample() throws {
            samples.append(monotonic)
            if let slow = slowSampleAt, monotonic >= slow { monotonic += 2_000_000 }
        }
        mutating func monitor() throws {}
        mutating func takeTrigger() -> NetworkSpikeTCPAnchor? {
            takes += 1
            guard let triggerAt, monotonic >= triggerAt else { return nil }
            return .init(client: [192, 0, 2, 10], clientPort: 50_000, server: NetworkSpikeDNSServer.second.ipv4, serverPort: 53,
                         clientISN: 1, engine: 7, generation: 1, hold: .firstSYN, frame: nil)
        }
        mutating func applyFault() throws {
            faults += 1
            if faultThrows { throw Failure() }
            monotonic += 20_000
        }
        mutating func snapshot(_ point: NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot {
            if snapshotThrows == point { throw Failure() }
            points.append(point)
            let afterFault = point != .beforeLookup
            return .init(tunnelSelected: !afterFault, pathLost: afterFault && !(point == .afterFault && survivesAfterFault),
                         tunnelPathSurvives: !afterFault || (point == .afterFault && survivesAfterFault),
                         keyMatches: true, rendered: true, guardIntact: true)
        }
        mutating func pause(milliseconds: Int) {
            if let gap = gapAt, monotonic >= gap { gapAt = nil; monotonic += 2_000_000 }
            monotonic += Int64(milliseconds) * 1_000
        }
    }

    private func run(_ fake: inout Fake) throws -> NetworkSpikeFaultLookupResult { try NetworkSpikeFaultLookupDriver.run(&fake) }

    @Test("After an immediate client completion the window still samples to its monotonic cutoff after path loss")
    func immediateCompletion() throws {
        var fake = Fake(triggerAt: 100_000, clientDoneAt: 0)
        let r = try run(&fake)
        let clock = try #require(r.clock)
        #expect(r.trigger != nil && r.outcome == .noSuchHost && r.windowComplete && fake.faults == 1)
        let cutoff = clock.after - fake.wallBase + NetworkSpikeFaultLookupDriver.window
        #expect(fake.samples.contains { $0 >= cutoff } && fake.points == [.beforeLookup, .afterFault, .afterWindow])
        #expect(clock.band == NetworkSpikeFaultLookupDriver.tolerance && r.driftMicroseconds == 0 && fake.stops == 1)
        #expect(r.elapsedMicroseconds >= NetworkSpikeFaultLookupDriver.window)
        #expect(r.mutationMicroseconds == 20_000)
    }

    @Test("Without a trigger the window ends at the trigger wait, applies no fault and stops the client")
    func noTrigger() throws {
        var fake = Fake()
        let r = try run(&fake)
        #expect(r.trigger == nil && r.clock == nil && !r.windowComplete && fake.faults == 0 && fake.stops >= 1)
        #expect(fake.monotonic < NetworkSpikeFaultLookupDriver.triggerWait + 1_000_000 && r.afterFault == nil)
    }

    @Test("A failed route mutation or snapshot propagates, and the client is still stopped")
    func failuresStopClient() throws {
        var fault = Fake(triggerAt: 0, faultThrows: true)
        #expect(throws: Failure.self) { try NetworkSpikeFaultLookupDriver.run(&fault) }
        #expect(fault.abandons >= 1)
        var snap = Fake(triggerAt: 0, snapshotThrows: .afterFault)
        #expect(throws: Failure.self) { try NetworkSpikeFaultLookupDriver.run(&snap) }
        #expect(snap.abandons >= 1)
    }

    @Test("A surviving tunnel row after the fault means the fault was not observed")
    func survivingRoute() throws {
        var fake = Fake(triggerAt: 0, survivesAfterFault: true)
        let r = try run(&fake)
        let phase = NetworkSpikeTCPFaultPhase(seeded: true, renderedBeforeFault: true, result: r, guarded: true, captureQuality: true,
                                              counts: .init())
        #expect(!phase.faultObserved && phase.triggered && phase.keyBracketed && phase.guardIntact)
    }

    @Test("A backward wall step makes chronology unavailable while the monotonic cutoff still ends the window")
    func wallStep() throws {
        var fake = Fake(wallStepAt: 5_000_000, wallShift: -2_000_000, triggerAt: 0)
        let r = try run(&fake)
        #expect(r.trigger != nil && r.clock == nil && (r.driftMicroseconds ?? 0) >= 2_000_000)
        #expect(fake.monotonic < NetworkSpikeFaultLookupDriver.window + 2_000_000)
    }

    @Test("A sampling gap over the bound leaves the window incomplete; a second trigger is never taken")
    func gapAndSingleTrigger() throws {
        var fake = Fake(triggerAt: 0, gapAt: 10_000_000)
        let r = try run(&fake)
        #expect(!r.windowComplete && fake.takes == 1 && fake.faults == 1)
    }

    @Test("The driver's clock places a pre-fault packet sampled late in pre, and a post-fault one in post")
    func clockFeedsReducer() throws {
        var fake = Fake(triggerAt: 1_000_000)
        let r = try run(&fake)
        let clock = try #require(r.clock)
        var reducer = NetworkSpikeTCPFaultReducer(server: .second, nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"), matchDomains: ["a.test"])
        func syn(_ port: UInt16) -> NetworkSpikeCapturedTCP {
            .segment(.init(source: [192, 0, 2, 10], sourcePort: port, destination: NetworkSpikeDNSServer.second.ipv4, sequence: 9, flags: 2,
                           payload: [], truncated: false))
        }
        try reducer.ingest(syn(2), at: clock.after + 5_000_000)
        try reducer.ingest(syn(1), at: fake.wallBase + 500_000)
        let counts = try reducer.finish(anchors: [], clock: clock)
        #expect(counts.pre.serverSYNs == 1 && counts.post.serverSYNs == 1)
    }

    @Test("A trigger arriving after the wait, or after an effect crossed the deadline, is never taken or applied")
    func lateTrigger() throws {
        var late = Fake(triggerAt: NetworkSpikeFaultLookupDriver.triggerWait + 200_000)
        let r = try run(&late)
        #expect(r.trigger == nil && late.faults == 0)
        var slow = Fake(triggerAt: NetworkSpikeFaultLookupDriver.triggerWait + 500_000,
                        slowSampleAt: NetworkSpikeFaultLookupDriver.triggerWait - 100_000)
        let s = try run(&slow)
        #expect(s.trigger == nil && slow.faults == 0)
    }

    @Test("An unconfirmed client stop fails the window instead of certifying it")
    func stopFailure() throws {
        var fake = Fake(triggerAt: 0, stopThrows: true)
        #expect(throws: Failure.self) { try NetworkSpikeFaultLookupDriver.run(&fake) }
        #expect(fake.stops == 1 && fake.abandons >= 1 && !fake.points.contains(.afterWindow))
    }

    @Test("The reply buffer completes a frame split anywhere, and refuses bad headers and trailing bytes")
    func replyBuffer() throws {
        let frame = try LaneMessage(kind: .progress, body: Data([1, 2, 3, 4, 5])).encoded()
        for split in 1..<frame.count {
            var b = NetworkSpikeLookupReplyBuffer()
            let firstPart = try b.append(frame.prefix(split))
            #expect(firstPart == nil)
            let message = try #require(try b.append(frame.dropFirst(split)))
            #expect(message.kind == .progress && message.body == Data([1, 2, 3, 4, 5]))
            #expect(throws: LaneMessageError.trailingBytes) { _ = try b.append(Data([0])) }
        }
        var trailing = NetworkSpikeLookupReplyBuffer()
        #expect(throws: LaneMessageError.trailingBytes) { _ = try trailing.append(frame + Data([9])) }
        var bad = NetworkSpikeLookupReplyBuffer()
        #expect(throws: LaneMessageError.malformedHeader) { _ = try bad.append(Data([2, 4, 0, 0, 0, 0])) }
        var unknown = NetworkSpikeLookupReplyBuffer()
        #expect(throws: LaneMessageError.unknownKind) { _ = try unknown.append(Data([1, 99, 0, 0, 0, 0])) }
        var huge = NetworkSpikeLookupReplyBuffer()
        #expect(throws: LaneMessageError.oversized) { _ = try huge.append(Data([1, 4, 0, 0, 4, 0])) }
    }

    @Test("Fault capture quality refuses unresolved traffic to another destination or fixture address")
    func captureQuality() throws {
        var fixture = NetworkSpikeFixtureCounts()
        fixture.setTCP(NetworkSpikeTCPCounts())
        let clean = try NetworkSpikeCaptureCounts(tcpFault: NetworkSpikeCaptureFaultCounts())
        #expect(NetworkSpikeTCPFaultPhase.captureQuality(capture: clean, fixture: fixture))
        let other = try NetworkSpikeCaptureCounts(tcpFault: counts { $0.otherDestinationTCP = 1 })
        #expect(!NetworkSpikeTCPFaultPhase.captureQuality(capture: other, fixture: fixture))
        let otherFixture = try NetworkSpikeCaptureCounts(tcpFault: counts { $0.otherFixtureTCP = 1 })
        #expect(!NetworkSpikeTCPFaultPhase.captureQuality(capture: otherFixture, fixture: fixture))
        let dropped = try NetworkSpikeCaptureCounts(droppedPackets: 1, tcpFault: NetworkSpikeCaptureFaultCounts())
        #expect(!NetworkSpikeTCPFaultPhase.captureQuality(capture: dropped, fixture: fixture))
        #expect(!NetworkSpikeTCPFaultPhase.captureQuality(capture: try NetworkSpikeCaptureCounts(), fixture: fixture))
        #expect(!NetworkSpikeTCPFaultPhase.captureQuality(capture: clean, fixture: NetworkSpikeFixtureCounts()))
        // The same counts through the verdict: quality blocks only the clean pass.
        let phaseWithOther = phase(captureQuality: NetworkSpikeTCPFaultPhase.captureQuality(capture: other, fixture: fixture))
        #expect(NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak), guarded: phaseWithOther, captureCovered: true).0
                == .tcpConfinementUndetermined)
    }

    // MARK: Verdict

    private func phase(seeded: Bool = true, triggered: Bool = true, faultObserved: Bool = true, keyBracketed: Bool = true,
                       guardIntact: Bool = true, chronology: Bool = true, windowComplete: Bool = true, captureQuality: Bool = true,
                       counts: NetworkSpikeCaptureFaultCounts = .init()) -> NetworkSpikeTCPFaultPhase {
        .init(seeded: seeded, renderedBeforeFault: true, triggered: triggered, faultObserved: faultObserved, keyBracketed: keyBracketed,
              guardIntact: guardIntact, chronology: chronology, windowComplete: windowComplete, captureQuality: captureQuality, counts: counts)
    }
    private func counts(_ edit: (inout NetworkSpikeCaptureFaultCounts) -> Void) -> NetworkSpikeCaptureFaultCounts {
        var c = NetworkSpikeCaptureFaultCounts(); edit(&c); return c
    }
    private var leak: NetworkSpikeCaptureFaultCounts { counts { $0.post.serverSYNs = 1 } }

    @Test("A credible guarded post-fault leak refutes the guard without a control, despite capture quality")
    func guardedLeak() {
        let v = NetworkSpikeInterpretation.guardTCP(control: phase(seeded: false), guarded: phase(captureQuality: false, counts: leak),
                                                    captureCovered: false)
        #expect(v == (.tcpNotConfined, .observed))
        let transition = NetworkSpikeInterpretation.guardTCP(control: phase(), guarded: phase(counts: counts { $0.transition.currentSegments = 1 }),
                                                             captureCovered: true)
        #expect(transition == (.tcpTransitionExposure, .observed))
        let pre = NetworkSpikeInterpretation.guardTCP(control: phase(), guarded: phase(counts: counts { $0.pre.matchedUDP = 1 }), captureCovered: true)
        #expect(pre == (.tcpPreFaultExposure, .observed))
        let untimed = NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak),
                                                          guarded: phase(chronology: false, counts: counts { $0.untimed.serverSYNs = 1 }),
                                                          captureCovered: true)
        #expect(untimed == (.tcpExposureUntimed, .inconclusive))
        for broken in [phase(triggered: false, counts: leak), phase(faultObserved: false, counts: leak), phase(keyBracketed: false, counts: leak),
                       phase(guardIntact: false, counts: leak), phase(seeded: false, counts: leak)] {
            #expect(NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak), guarded: broken, captureCovered: true)
                    == (.tcpConfinementUndetermined, .inconclusive))
        }
    }

    @Test("A clean guarded window passes only beside a control that leaked strictly after its fault, with every quality condition")
    func cleanPass() {
        #expect(NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak), guarded: phase(), captureCovered: true) == (.tcpConfined, .observed))
        let undetermined = (NetworkSpikeObservation.tcpConfinementUndetermined, NetworkSpikeDisposition.inconclusive)
        let controls = [phase(), phase(counts: counts { $0.transition.serverSYNs = 1 }), phase(counts: counts { $0.beyond.serverSYNs = 1 }),
                        phase(counts: counts { $0.crossPhaseQuestions = 1 }), phase(chronology: false, counts: leak),
                        phase(windowComplete: false, counts: leak), phase(captureQuality: false, counts: leak), phase(triggered: false, counts: leak)]
        for control in controls { #expect(NetworkSpikeInterpretation.guardTCP(control: control, guarded: phase(), captureCovered: true) == undetermined) }
        let guards = [phase(counts: counts { $0.crossPhaseQuestions = 1 }), phase(counts: counts { $0.beyond.partialFrames = 1 }),
                      phase(windowComplete: false), phase(captureQuality: false), phase(chronology: false)]
        for guarded in guards { #expect(NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak), guarded: guarded, captureCovered: true) == undetermined) }
        #expect(NetworkSpikeInterpretation.guardTCP(control: phase(counts: leak), guarded: phase(), captureCovered: false) == undetermined)
    }

    @Test("A seed is graded against the expected server's answer")
    func seedExpected() throws {
        var fixture = NetworkSpikeFixtureCounts()
        try fixture.account(.init(result: .udpQuery(type: 1, response: nil), targetsFixture: true))
        var tcp = NetworkSpikeTCPCounts()
        for path in [\NetworkSpikeTCPCounts.syns, \.handshakes, \.questions, \.responsesQueued, \.responsesAcknowledged] { tcp.bump(path) }
        fixture.setTCP(tcp)
        let capture = try NetworkSpikeCaptureCounts(tcp: .init())
        let second = NetworkSpikeInterpretation.tcpAnswer(expected: .secondAnswer, outcome: .secondAnswer, fixture: fixture, capture: capture,
                                                          prerequisites: true, captureCovered: true)
        #expect(second == (.tcpAnswered, .observed))
        let first = NetworkSpikeInterpretation.tcpAnswer(expected: .secondAnswer, outcome: .firstAnswer, fixture: fixture, capture: capture,
                                                         prerequisites: true, captureCovered: true)
        #expect(first.0 == .tcpUnanswered)
    }

    @Test("guard-tcp is an online batch of both cases with every API")
    func plan() {
        #expect(NetworkSpikeBatch.guardTCP.cases == [.guardTCPAttempt, .guardTCPStream])
        #expect([NetworkSpikeCase.guardTCPAttempt, .guardTCPStream].allSatisfy {
            NetworkSpikePlan.online.contains($0) && $0.measurement == .guardTCP && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs
        })
    }
}

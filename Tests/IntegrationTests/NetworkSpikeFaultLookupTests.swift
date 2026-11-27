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
        /// A detach-like fault: its duration and the sampling interval inside it
        /// (nil: no interleaved samples), plus delays before the first and after the last.
        var faultDuration: Int64 = 20_000
        var faultSampleEvery: Int64?
        var faultLead: Int64 = 0
        var faultTail: Int64 = 0
        var afterFaultSnapshotCost: Int64 = 0
        var started = false, stops = 0, abandons = 0, takes = 0, faults = 0, finishes = 0
        var finishedAtStops: Int?
        var samples: [Int64] = []
        var points: [NetworkSpikeFaultSnapshot.Point] = []
        /// Measurement 12d: from this time on the engine reports a checkpoint retransmission.
        var checkpointAt: Int64?
        /// A checkpoint poll that reports true takes this long.
        var checkpointStall: Int64 = 0
        var pcbEvents: [String] = []
        mutating func checkpointObserved() -> Bool {
            guard let checkpointAt, monotonic >= checkpointAt else { return false }
            monotonic += checkpointStall
            return true
        }
        var pcbReceipt: Int64?
        mutating func pcbBegin(_ anchor: NetworkSpikeTCPAnchor, receipt: Int64) { pcbEvents.append("begin"); pcbReceipt = receipt }
        mutating func pcbMark(_ point: NetworkSpikePCBPoint) { pcbEvents.append(point.rawValue + "@\(faults)") }
        mutating func pcbEnd() { pcbEvents.append("end") }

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
        mutating func finishCollection() { finishedAtStops = stops; finishes += 1 }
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
        mutating func applyFault(since lastSample: Int64) throws -> NetworkSpikeSamplingSpan {
            faults += 1
            if faultThrows { throw Failure() }
            var tracker = NetworkSpikeSamplingTracker(since: lastSample)
            let end = monotonic + faultLead + faultDuration
            monotonic += faultLead
            if let every = faultSampleEvery {
                while monotonic < end { tracker.record(monotonic); samples.append(monotonic); monotonic = min(end, monotonic + every) }
            } else {
                monotonic = end
            }
            tracker.record(monotonic); samples.append(monotonic)
            monotonic += faultTail
            return tracker.finish(monotonic)
        }
        mutating func snapshot(_ point: NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot {
            if snapshotThrows == point { throw Failure() }
            points.append(point)
            if point == .afterFault { monotonic += afterFaultSnapshotCost }
            let afterFault = point != .beforeLookup
            return .init(coverageComplete: true, interfaceLive: !afterFault, tunnelSelected: !afterFault, pathLost: afterFault && !(point == .afterFault && survivesAfterFault),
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

    @Test("measurement 12i: an extended window samples to its own cutoff and keeps the client alive until then")
    func extendedWindow() throws {
        var fake = Fake(triggerAt: 100_000, clientDoneAt: 0)
        let window = NetworkSpikeFaultLookupDriver.extendedWindow
        let r = try NetworkSpikeFaultLookupDriver.run(&fake, window: window)
        let clock = try #require(r.clock)
        #expect(r.windowComplete && fake.faults == 1 && fake.stops == 1)
        let cutoff = clock.after - fake.wallBase + window
        #expect(fake.samples.contains { $0 >= cutoff } && r.elapsedMicroseconds >= window)
        #expect(clock.window == window)
        #expect(window > NetworkSpikeFaultLookupDriver.window && NetworkSpikeFaultLookupDriver.extendedLookupSeconds == 120)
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

    @Test("The sampling tracker measures from the boundary, between samples and to the end, and reports the last sample")
    func samplingTracker() {
        var t = NetworkSpikeSamplingTracker(since: 1_000)
        t.record(1_300); t.record(1_350)
        #expect(t.finish(1_400) == .init(lastSample: 1_350, maximumGap: 300))
        #expect(t.finish(2_000).maximumGap == 650)
        #expect(NetworkSpikeSamplingTracker(since: 5).finish(9) == .init(lastSample: 5, maximumGap: 4))
    }

    @Test("A well-sampled four-second detach keeps the window complete, and the post interval starts after it")
    func sampledDetach() throws {
        var fake = Fake(triggerAt: 0, faultDuration: 4_000_000, faultSampleEvery: 100_000)
        let r = try run(&fake)
        let clock = try #require(r.clock)
        #expect(r.windowComplete && (r.mutationMicroseconds ?? 0) >= 4_000_000)
        #expect(clock.after - clock.before >= 4_000_000 && r.elapsedMicroseconds >= 4_000_000 + NetworkSpikeFaultLookupDriver.window)
    }

    @Test("An unsampled detach, a late first sample, a late return or a long snapshot after the fault leaves the window incomplete")
    func detachGaps() throws {
        var unsampled = Fake(triggerAt: 0, faultDuration: 4_000_000)
        #expect(try !run(&unsampled).windowComplete)
        var lead = Fake(triggerAt: 0, faultDuration: 400_000, faultSampleEvery: 100_000, faultLead: 1_200_000)
        #expect(try !run(&lead).windowComplete)
        var tail = Fake(triggerAt: 0, faultDuration: 400_000, faultSampleEvery: 100_000, faultTail: 1_200_000)
        #expect(try !run(&tail).windowComplete)
        var snapshot = Fake(triggerAt: 0, faultDuration: 4_000_000, faultSampleEvery: 100_000, afterFaultSnapshotCost: 1_500_000)
        #expect(try !run(&snapshot).windowComplete)
        var quick = Fake(triggerAt: 0, afterFaultSnapshotCost: 400_000)
        #expect(try run(&quick).windowComplete)
    }

    @Test("Awaiting completion: success skips the tick, a throwing tick consumes nothing and a later call succeeds, timeout is false")
    func awaitCompletion() throws {
        var clock: Int64 = 0
        var signals = 1, waits = 0, ticks = 0
        func wait(_ slice: Int64) -> Bool {
            waits += 1
            if signals > 0 && waits >= 3 { signals -= 1; return true }
            clock += slice; return false
        }
        #expect(throws: Failure.self) {
            _ = try networkSpikeAwaitCompletion(until: 2_000_000, now: { clock }, wait: wait, tick: { ticks += 1; throw Failure() })
        }
        #expect(signals == 1 && ticks == 1)
        let done = try networkSpikeAwaitCompletion(until: 2_000_000, now: { clock }, wait: wait, tick: { ticks += 1 })
        #expect(done && signals == 0 && ticks == 2)
        var tickCount = 0
        let first = try networkSpikeAwaitCompletion(until: 1_000, now: { 0 }, wait: { _ in true }, tick: { tickCount += 1 })
        #expect(first && tickCount == 0)
        var t: Int64 = 0
        let timedOut = try networkSpikeAwaitCompletion(until: 300_000, now: { t }, wait: { t += $0; return false }, tick: {})
        #expect(!timedOut && t == 300_000)
    }

    @Test("Tick time consumes the absolute deadline: slices shrink to the remainder and only one running tick can overshoot")
    func awaitDeadline() throws {
        var t: Int64 = 0
        var slices: [Int64] = []
        let result = try networkSpikeAwaitCompletion(until: 2_000_000, now: { t }, wait: { slices.append($0); t += $0; return false },
                                                     tick: { t += 300_000 })
        #expect(!result && slices.allSatisfy { $0 <= 100_000 } && t <= 2_000_000 + 300_000)
        #expect(slices.count < 20 && slices.last == 0)
        // A condition that becomes true during the overshooting tick is still seen by the final check.
        var late: Int64 = 0
        var ready = false
        let seen = try networkSpikeAwaitCompletion(until: 250_000, now: { late }, wait: { late += $0; return ready },
                                                   tick: { late += 300_000; ready = true })
        #expect(seen)
    }

    @Test("Retiring the control: bookkeeping alone never lets the guarded phase start")
    func retirement() throws {
        func gate(tracked: Bool, detached: Bool = true, absent: Bool, route: NetworkSpikeResourceState) throws -> Bool {
            try NetworkSpikeTCPFaultPhase.phaseRetirement(tracked: tracked, detach: { detached }, interfaceAbsent: { absent },
                                                          routeState: { route }).proceed
        }
        #expect(try gate(tracked: false, absent: true, route: .absent))
        #expect(try !gate(tracked: false, absent: false, route: .absent))
        #expect(try !gate(tracked: false, absent: true, route: .matches))
        #expect(try !gate(tracked: false, absent: true, route: .unavailable))
        #expect(try gate(tracked: true, detached: true, absent: false, route: .absent))
        #expect(try !gate(tracked: true, detached: false, absent: true, route: .absent))
        #expect(throws: Failure.self) {
            try NetworkSpikeTCPFaultPhase.phaseRetirement(tracked: true, detach: { throw Failure() }, interfaceAbsent: { true },
                                                          routeState: { .absent })
        }
    }

    @Test("A detach counts as the fault only with the interface gone and the route purged")
    func detachEvidence() throws {
        #expect(NetworkSpikeTCPFaultPhase.detachObserved(state: .absent, interfaceGone: true))
        #expect(!NetworkSpikeTCPFaultPhase.detachObserved(state: .absent, interfaceGone: false))
        #expect(!NetworkSpikeTCPFaultPhase.detachObserved(state: .matches, interfaceGone: true))
        #expect(!NetworkSpikeTCPFaultPhase.detachObserved(state: .unavailable, interfaceGone: true))
        var fake = Fake(triggerAt: 0)
        let r = try run(&fake)
        let unconfirmed = NetworkSpikeTCPFaultPhase(seeded: true, renderedBeforeFault: true, result: r, guarded: false, captureQuality: true,
                                                    counts: .init(), faultConfirmed: false)
        #expect(!unconfirmed.faultObserved)
        #expect(NetworkSpikeTCPFaultPhase(seeded: true, renderedBeforeFault: true, result: r, guarded: false, captureQuality: true,
                                          counts: .init()).faultObserved)
    }

    @Test("guard-tcp-detach is an online batch of both detach cases with every API")
    func detachPlan() {
        #expect(NetworkSpikeBatch.guardTCPDetach.cases == [.guardTCPAttemptDetached, .guardTCPStreamDetached])
        #expect([NetworkSpikeCase.guardTCPAttemptDetached, .guardTCPStreamDetached].allSatisfy {
            NetworkSpikePlan.online.contains($0) && $0.measurement == .guardTCP && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs
        })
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

// MARK: Measurement 12c: driver offsets and healthy-window validity

extension NetworkSpikeFaultLookupTests {
    @Test("Offsets from client launch: an outcome observed before the trigger stays representable; unfinished and untriggered are nil")
    func launchOffsets() throws {
        var early = Fake(triggerAt: 100_000, clientDoneAt: 0)
        let e = try run(&early)
        let outcome = try #require(e.firstObservedOutcomeOffsetMicroseconds)
        let trigger = try #require(e.triggerTakenOffsetMicroseconds)
        #expect(outcome == 0 && trigger >= 100_000 && trigger < 200_000 && outcome < trigger)
        var late = Fake(triggerAt: 0, clientDoneAt: 5_000_000)
        let l = try run(&late)
        let lateOutcome = try #require(l.firstObservedOutcomeOffsetMicroseconds)
        #expect(l.triggerTakenOffsetMicroseconds == 0 && lateOutcome >= 5_000_000 && lateOutcome < 5_100_000)
        var unfinished = Fake(triggerAt: 0, clientDoneAt: nil)
        #expect(try run(&unfinished).firstObservedOutcomeOffsetMicroseconds == nil)
        var untriggered = Fake(clientDoneAt: nil)
        #expect(try run(&untriggered).triggerTakenOffsetMicroseconds == nil)
    }

    private var healthyAnchor: NetworkSpikeTCPAnchor {
        .init(client: [192, 0, 2, 10], clientPort: 50_000, server: NetworkSpikeDNSServer.second.ipv4, serverPort: 53,
              clientISN: 1, engine: 7, generation: 2, hold: .completeQuestion,
              frame: .init(start: 2, bytes: [0, 12] + Array(repeating: 0, count: 12)))
    }

    private func healthyResult(lostAt point: NetworkSpikeFaultSnapshot.Point? = nil, renderedAll: Bool = true,
                               keyAll: Bool = true, complete: Bool = true, triggered: Bool = true,
                               incompleteAt: NetworkSpikeFaultSnapshot.Point? = nil,
                               interfaceGoneAt: NetworkSpikeFaultSnapshot.Point? = nil) -> NetworkSpikeFaultLookupResult {
        func snap(_ p: NetworkSpikeFaultSnapshot.Point) -> NetworkSpikeFaultSnapshot {
            // Unavailable coverage: no fixture row, and pathLost false because coverage is incomplete.
            .init(coverageComplete: p != incompleteAt, interfaceLive: p != interfaceGoneAt,
                  tunnelSelected: p != point, pathLost: p == point, tunnelPathSurvives: p != point,
                  keyMatches: keyAll || p != .afterWindow, rendered: renderedAll || p != .afterFault, guardIntact: nil)
        }
        return .init(healthy: snap(.beforeLookup), afterFault: triggered ? snap(.afterFault) : nil, afterWindow: snap(.afterWindow),
                     trigger: triggered ? healthyAnchor : nil, outcome: nil, clock: nil, driftMicroseconds: 0, windowComplete: complete,
                     latencyMicroseconds: 0, mutationMicroseconds: 0, elapsedMicroseconds: 30_000_000,
                     triggerTakenOffsetMicroseconds: 10_000, firstObservedOutcomeOffsetMicroseconds: nil)
    }

    /// An observation started by `anchor` (default: the window's trigger), ended at the boundary.
    private func observation(_ anchor: NetworkSpikeTCPAnchor? = nil, ending: NetworkSpikeHeldFlowObservation.Ending? = .windowBoundary,
                             edit: (inout NetworkSpikeHeldFlowObservation) -> Void = { _ in }) -> NetworkSpikeHeldFlowObservation {
        var o = NetworkSpikeHeldFlowObservation(anchor: anchor ?? healthyAnchor, ordinal: 0, at: 0)
        o.ending = ending
        edit(&o)
        return o
    }

    private func window(_ r: NetworkSpikeFaultLookupResult, seeded: Bool = true, rendered: Bool = true, quality: Bool = true,
                        counts c: NetworkSpikeCaptureFaultCounts = .init(), hold: NetworkSpikeTCPHold = .completeQuestion,
                        generation: UInt64 = 2, observation o: NetworkSpikeHeldFlowObservation?) -> NetworkSpikeHealthyHoldWindow {
        .init(seeded: seeded, renderedBeforeLookup: rendered, result: r, captureQuality: quality, counts: c, observation: o,
              hold: hold, generation: generation)
    }

    private func anchor(_ edit: (NetworkSpikeTCPAnchor) -> NetworkSpikeTCPAnchor) -> NetworkSpikeTCPAnchor { edit(healthyAnchor) }

    @Test("A healthy hold window is valid only with every clause; each one alone makes it invalid")
    func healthyValidity() {
        let good = observation()
        #expect(window(healthyResult(), observation: good).valid)
        #expect(!window(healthyResult(), seeded: false, observation: good).valid)
        #expect(!window(healthyResult(), rendered: false, observation: good).valid)
        #expect(!window(healthyResult(triggered: false), observation: good).valid)
        for point in [NetworkSpikeFaultSnapshot.Point.beforeLookup, .afterFault, .afterWindow] {
            #expect(!window(healthyResult(lostAt: point), observation: good).tunnelHeld)
        }
        #expect(!window(healthyResult(renderedAll: false), observation: good).valid)
        #expect(!window(healthyResult(keyAll: false), observation: good).keyBracketed)
        #expect(!window(healthyResult(complete: false), observation: good).valid)
        #expect(!window(healthyResult(), quality: false, observation: good).valid)
    }

    @Test("Healthy path evidence is affirmative: unavailable coverage or an absent interface at any read is not a healthy tunnel")
    func healthyPathEvidence() {
        let good = observation()
        for point in [NetworkSpikeFaultSnapshot.Point.beforeLookup, .afterFault, .afterWindow] {
            let unavailable = window(healthyResult(incompleteAt: point), observation: good)
            #expect(!unavailable.tunnelHeld && !unavailable.valid)
            let absent = window(healthyResult(interfaceGoneAt: point), observation: good)
            #expect(!absent.tunnelHeld && !absent.valid)
        }
    }

    @Test("The observation must be the trigger's own: another engine, epoch, tuple, checkpoint, hold or generation is refused")
    func healthyObservation() {
        let r = healthyResult()
        #expect(!window(r, observation: nil).observationUsable)
        let foreign: [NetworkSpikeTCPAnchor] = [
            anchor { .init(client: $0.client, clientPort: $0.clientPort, server: $0.server, serverPort: 53, clientISN: $0.clientISN,
                           engine: 8, generation: $0.generation, hold: $0.hold, frame: $0.frame) },
            anchor { .init(client: $0.client, clientPort: $0.clientPort, server: $0.server, serverPort: 53, clientISN: 2,
                           engine: $0.engine, generation: $0.generation, hold: $0.hold, frame: $0.frame) },
            anchor { .init(client: $0.client, clientPort: 50_001, server: $0.server, serverPort: 53, clientISN: $0.clientISN,
                           engine: $0.engine, generation: $0.generation, hold: $0.hold, frame: $0.frame) },
            anchor { .init(client: $0.client, clientPort: $0.clientPort, server: $0.server, serverPort: 53, clientISN: $0.clientISN,
                           engine: $0.engine, generation: $0.generation, hold: $0.hold, frame: .init(start: 3, bytes: $0.frame!.bytes)) },
        ]
        for a in foreign { #expect(!window(r, observation: observation(a)).observationUsable) }
        // The trigger itself must name the expected hold and generation.
        #expect(!window(r, generation: 3, observation: observation()).observationUsable)
        #expect(!window(r, hold: .firstSYN, observation: observation()).observationUsable)
        #expect(!window(r, observation: observation { $0.limitExceeded = true }).observationUsable)
        #expect(!window(r, observation: observation { $0.conflictingRetransmit.note(5) }).observationUsable)
        #expect(window(r, observation: observation { $0.checkpointRetransmit.note(1_000) }).valid)
    }

    @Test("Only collection ended at the window boundary counts; an early lifecycle freeze or an unended one does not")
    func healthyEnding() {
        let r = healthyResult()
        #expect(window(r, observation: observation(ending: .windowBoundary)).observationUsable)
        #expect(!window(r, observation: observation(ending: .lifecycle)).observationUsable)
        #expect(!window(r, observation: observation(ending: nil)).observationUsable)
    }

    @Test("The driver ends collection at the window boundary before stopping the client, once")
    func finishBeforeStop() throws {
        var fake = Fake(triggerAt: 100_000, clientDoneAt: nil)
        _ = try run(&fake)
        #expect(fake.finishes == 1 && fake.finishedAtStops == 0 && fake.stops == 1)
        var untriggered = Fake(clientDoneAt: nil)
        _ = try run(&untriggered)
        #expect(untriggered.finishes == 1 && untriggered.finishedAtStops == 0)
    }

    @Test("Physical exposure makes a healthy window invalid but stays in the window as evidence")
    func healthyExposure() {
        let leaked = counts { $0.post.serverSYNs = 1; $0.post.newAttemptSegments = 1 }
        let w = window(healthyResult(), counts: leaked, observation: observation())
        #expect(w.physicalExposure && !w.valid && w.observationUsable && w.tunnelHeld)
    }

    @Test("tcp-hold-healthy is an online batch of both healthy-hold cases with every API, under measurement 12")
    func healthyPlan() {
        #expect(NetworkSpikeBatch.tcpHoldHealthy.rawValue == "tcp-hold-healthy")
        #expect(NetworkSpikeBatch.tcpHoldHealthy.cases == [.tcpHoldHealthyAttempt, .tcpHoldHealthyStream])
        #expect([NetworkSpikeCase.tcpHoldHealthyAttempt, .tcpHoldHealthyStream].allSatisfy {
            NetworkSpikePlan.online.contains($0) && $0.measurement == .guardTCP && $0.isHealthyHold
                && NetworkSpikePlan.methods(for: $0) == NetworkSpikePlan.APIs
        })
        #expect(NetworkSpikeCase.allCases.filter(\.isHealthyHold) == [.tcpHoldHealthyAttempt, .tcpHoldHealthyStream])
        // An untriggered healthy window names the hold; M12 and 12b keep the fault label.
        #expect(NetworkSpikeCase.tcpHoldHealthyAttempt.untriggered == .holdNotTriggered)
        #expect(NetworkSpikeCase.tcpHoldHealthyStream.untriggered == .holdNotTriggered)
        #expect([NetworkSpikeCase.guardTCPAttempt, .guardTCPStream, .guardTCPAttemptDetached, .guardTCPStreamDetached]
            .allSatisfy { $0.untriggered == .faultNotTriggered })
    }

    @Test("The held-flow context records clauses, offsets and the summary without any address, port or sequence")
    func healthyContextRecord() throws {
        let o = observation { $0.checkpointRetransmit.note(1_000); $0.postHoldNonceUDP.note(2_500) }
        let r = healthyResult()
        let context = NetworkSpikeHeldFlowContext(variant: .tcpHoldHealthy, window: window(r, observation: o), result: r, observation: o)
        #expect(context.valid && context.triggerTakenOffsetMilliseconds == 10 && context.firstObservedOutcomeOffsetMilliseconds == nil)
        #expect(context.heldFlow?.checkpointRetransmit == .init(count: 1, firstOffsetMilliseconds: 1_000))
        #expect(context.heldFlow?.ending == .windowBoundary && context.heldFlow?.hold == .completeQuestion)
        let data = try JSONEncoder().encode(NetworkSpikeHeldFlowContextRecord(caseID: .tcpHoldHealthyStream, method: .getaddrinfo,
                                                                             context: context))
        let text = try #require(String(data: data, encoding: .utf8))
        #expect(text.contains("\"scope\":\"heldFlowContext\"") && !text.contains("192") && !text.contains("50000")
            && !text.contains("clientISN") && !text.contains("clientPort") && !text.contains("frame") && !text.contains("engine"))
        #expect(try JSONDecoder().decode(NetworkSpikeHeldFlowContext.self, from: JSONEncoder().encode(context)) == context)
        let message = NetworkSpikeWorkerMessage.heldFlowContext(context)
        #expect(try NetworkSpikeWorkerMessage.decode(message.frame()) == message)
    }

    @Test("A recorded class decodes strictly: a first offset exactly when counted, within bounds")
    func healthySeenDecoding() throws {
        func decode(_ json: String) throws -> NetworkSpikeHeldFlowObservation.Seen {
            try JSONDecoder().decode(NetworkSpikeHeldFlowObservation.Seen.self, from: Data(json.utf8))
        }
        #expect(try decode(#"{"count":0}"#) == .init())
        #expect(try decode(#"{"count":2,"firstOffsetMilliseconds":7}"#) == .init(count: 2, firstOffsetMilliseconds: 7))
        for bad in [#"{"count":1}"#, #"{"count":0,"firstOffsetMilliseconds":7}"#, #"{"count":1,"firstOffsetMilliseconds":600001}"#,
                    #"{"count":4294967295,"firstOffsetMilliseconds":1}"#] {
            #expect(throws: (any Error).self) { try decode(bad) }
        }
    }

    @Test("The supervisor protocol accepts a held-flow context while ready, without ledger changes")
    func healthyContextProtocol() throws {
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let manifest = try NetworkSpikeManifest(nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"),
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        var p = NetworkSpikeSupervisorProtocol(manifest: manifest)
        _ = try p.receive(.hello(manifest.nonce), save: { _ in })
        let r = healthyResult()
        let context = NetworkSpikeHeldFlowContext(variant: .tcpHoldHealthy, window: window(r, observation: nil), result: r, observation: nil)
        #expect(try p.receive(.heldFlowContext(context), save: { _ in Issue.record("no save") }) == nil && p.phase == .ready)
    }

    @Test("Checkpoint gate: the fault waits for the engine's checkpoint, is marked before and after, and starts the window")
    func checkpointGated() throws {
        var e = Fake(); e.triggerAt = 1_000_000; e.checkpointAt = 1_300_000
        let r = try NetworkSpikeFaultLookupDriver.run(&e, checkpointGate: true)
        #expect(e.faults == 1 && r.trigger != nil && r.clock != nil && r.windowComplete && !r.checkpointNotObserved)
        let offset = try #require(r.checkpointOffsetMicroseconds)
        #expect(offset >= 300_000 && offset < 400_000)
        #expect(e.pcbEvents == ["begin", "checkpoint@0", "faultRequest@0", "faultComplete@1", "end"])
        // The sampler's origin is the driver's own trigger-receipt reading.
        let receipt = try #require(e.pcbReceipt)
        #expect(receipt >= 1_000_000 && receipt < 1_100_000)
    }

    @Test("Checkpoint gate: no checkpoint within the wait applies no fault, is checkpointNotObserved and still stops the client")
    func checkpointMissing() throws {
        var e = Fake(); e.triggerAt = 1_000_000
        let r = try NetworkSpikeFaultLookupDriver.run(&e, checkpointGate: true)
        #expect(e.faults == 0 && r.checkpointNotObserved && r.clock == nil && !r.windowComplete && r.afterFault == nil)
        #expect(r.checkpointOffsetMicroseconds == nil && e.stops == 1 && e.pcbEvents == ["begin", "end"])
        #expect(r.elapsedMicroseconds >= 16_000_000 && r.elapsedMicroseconds < 17_000_000)
    }

    @Test("Checkpoint gate: a checkpoint arriving after the wait is never acted on")
    func checkpointLate() throws {
        var e = Fake(); e.triggerAt = 1_000_000; e.checkpointAt = 16_500_000
        let r = try NetworkSpikeFaultLookupDriver.run(&e, checkpointGate: true)
        #expect(e.faults == 0 && r.checkpointNotObserved)
    }

    @Test("Checkpoint gate: a poll that reports the checkpoint but returns after the cutoff is not accepted")
    func checkpointPollCrossesDeadline() throws {
        var e = Fake(); e.triggerAt = 1_000_000; e.checkpointAt = 15_900_000; e.checkpointStall = 500_000
        let r = try NetworkSpikeFaultLookupDriver.run(&e, checkpointGate: true)
        #expect(e.faults == 0 && r.checkpointNotObserved && r.checkpointOffsetMicroseconds == nil)
        #expect(!e.pcbEvents.contains { $0.hasPrefix("checkpoint") })
    }

    @Test("Without the gate the checkpoint is ignored and the PCB hooks are never called")
    func ungatedIgnoresCheckpoint() throws {
        var e = Fake(); e.triggerAt = 1_000_000; e.checkpointAt = 0
        let r = try NetworkSpikeFaultLookupDriver.run(&e)
        #expect(e.faults == 1 && r.checkpointOffsetMicroseconds == nil && !r.checkpointNotObserved && e.pcbEvents.isEmpty)
    }

    @Test("The PCB timeline keeps actual offsets, points and outcomes, bounded; its summary is unavailable unless pinned before the fault")
    func pcbTimeline() throws {
        var t = NetworkSpikePCBTimeline()
        let state = NetworkSpikePCBSample.State(state: 4, retransmitShift: 1, inFlight: 40, nextBehindMaximum: 0)
        t.append(.matched(state), start: 300_500, end: 310_000, point: .checkpoint)
        t.marked(.faultRequest, at: 320_000)
        t.append(.absent, start: 315_000, end: 400_000)
        t.marked(.faultComplete, at: 420_000)
        t.append(.failed(.framing), start: 2_500_000, end: 2_510_000)
        #expect(t.entries.map(\.outcome) == [.matched, .absent, .failed])
        #expect(t.entries[0].startMilliseconds == 300 && t.entries[0].endMilliseconds == 310)
        #expect(t.entries[0].point == .checkpoint && t.entries[0].state == state && t.entries[1].state == nil)
        // Ended before the request: pre; straddling it: transition; started after completion: post.
        #expect(t.entries.map(t.phase) == [.preFault, .transition, .postFault])
        for i in 0..<200 { t.append(.skipped, start: Int64(i), end: Int64(i)) }
        #expect(t.entries.count == NetworkSpikePCBTimeline.maximumSamples && t.limitExceeded)
        let s = NetworkSpikePCBSummary(gate: .pinned, pinnedBeforeFault: true, timeline: t)
        #expect(s.unavailable)
        let data = try JSONEncoder().encode(NetworkSpikePCBSummary(gate: .flowNotFound, pinnedBeforeFault: false, timeline: .init()))
        #expect(try JSONDecoder().decode(NetworkSpikePCBSummary.self, from: data).unavailable)
    }
}

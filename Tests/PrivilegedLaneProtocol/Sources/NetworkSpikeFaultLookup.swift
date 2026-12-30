import Foundation

/// One reading of both clocks, in microseconds: wall time (the capture
/// timestamp clock) and a monotonic clock that bounds every wait.
public struct NetworkSpikeClockPair: Equatable, Sendable {
    public let wall: Int64
    public let monotonic: Int64
    public init(wall: Int64, monotonic: Int64) { self.wall = wall; self.monotonic = monotonic }
    var offset: Int64 { wall &- monotonic }
}

/// One fault-window snapshot. Path facts come from complete route evidence;
/// `guardIntact` is nil in a phase without the guard.
public struct NetworkSpikeFaultSnapshot: Equatable, Sendable {
    public enum Point: String, Codable, Sendable { case beforeLookup, afterFault, afterWindow }
    /// The route dump behind this read was complete.
    public let coverageComplete: Bool
    /// The tunnel interface was present with its expected index.
    public let interfaceLive: Bool
    public let tunnelSelected: Bool
    public let pathLost: Bool
    public let tunnelPathSurvives: Bool
    public let keyMatches: Bool
    public let rendered: Bool
    public let guardIntact: Bool?
    public init(coverageComplete: Bool, interfaceLive: Bool, tunnelSelected: Bool, pathLost: Bool, tunnelPathSurvives: Bool,
                keyMatches: Bool, rendered: Bool, guardIntact: Bool?) {
        self.coverageComplete = coverageComplete; self.interfaceLive = interfaceLive
        self.tunnelSelected = tunnelSelected; self.pathLost = pathLost; self.tunnelPathSurvives = tunnelPathSurvives
        self.keyMatches = keyMatches; self.rendered = rendered; self.guardIntact = guardIntact
    }
}

/// What the fault window needs from the root lane. The driver owns the
/// order; every effect is injected so the order is testable without root.
public protocol NetworkSpikeFaultEffects {
    func now() -> NetworkSpikeClockPair
    mutating func startClient() throws
    /// Non-blocking; the client's outcome once it has finished.
    mutating func clientOutcome() throws -> NetworkSpikeLookupOutcome?
    /// Stops and reaps the client, or throws when termination is unconfirmed.
    /// Idempotent once it has succeeded.
    mutating func stopClient() throws
    /// Best-effort, bounded cleanup for exceptional exits; certifies nothing.
    mutating func abandonClient()
    mutating func sample() throws
    /// Protected-state check (primary service, default routes).
    mutating func monitor() throws
    mutating func takeTrigger() -> NetworkSpikeTCPAnchor?
    /// Ends held-flow collection at the window boundary. Called once the
    /// window ends normally, before the client is stopped.
    mutating func finishCollection()
    /// Applies the fault (route withdrawal or tunnel detach), sampling the
    /// capture as it goes, or throws. `since` is the driver's last sample;
    /// the span measures every gap from it to the moment the fault returns.
    mutating func applyFault(since lastSample: Int64) throws -> NetworkSpikeSamplingSpan
    mutating func snapshot(_ point: NetworkSpikeFaultSnapshot.Point) throws -> NetworkSpikeFaultSnapshot
    mutating func pause(milliseconds: Int)
    /// Measurement 12d: whether the engine has observed a held-frame
    /// retransmission (`checkpointRetransmit`) of the taken trigger's flow
    /// through the tunnel since the hold.
    mutating func checkpointObserved() -> Bool
    /// Measurement 12d PCB corroboration, on its own thread: start for the
    /// taken trigger's flow, add a sample at a timeline point, stop.
    /// `receipt` is trigger receipt on the driver's monotonic clock.
    mutating func pcbBegin(_ anchor: NetworkSpikeTCPAnchor, receipt: Int64)
    mutating func pcbMark(_ point: NetworkSpikePCBPoint)
    mutating func pcbEnd()
}

/// Timeline points marked for the PCB sampler. `checkpoint` and
/// `faultComplete` request an extra sample. `faultRequest` is the boundary
/// immediately before the fault is applied: an initial match established
/// after it is never pre-fault evidence.
public enum NetworkSpikePCBPoint: String, Codable, Equatable, Sendable { case checkpoint, faultRequest, faultComplete }

extension NetworkSpikeFaultEffects {
    public mutating func checkpointObserved() -> Bool { false }
    public mutating func pcbBegin(_ anchor: NetworkSpikeTCPAnchor, receipt: Int64) {}
    public mutating func pcbMark(_ point: NetworkSpikePCBPoint) {}
    public mutating func pcbEnd() {}
}

/// Capture sampling continuity across one mutation, on the monotonic clock.
public struct NetworkSpikeSamplingSpan: Equatable, Sendable {
    /// The latest actual sample; the driver resumes gap tracking from it.
    public let lastSample: Int64
    /// The largest gap from the starting boundary, between samples, and
    /// from the last sample to the end of the mutation.
    public let maximumGap: Int64
    public init(lastSample: Int64, maximumGap: Int64) { self.lastSample = lastSample; self.maximumGap = maximumGap }
}

/// Tracks capture samples taken inside a mutation. Each `record` takes the
/// monotonic reading made immediately before that sample.
public struct NetworkSpikeSamplingTracker: Sendable {
    private var last: Int64
    private var gap: Int64 = 0
    public init(since lastSample: Int64) { last = lastSample }
    public mutating func record(_ now: Int64) {
        gap = max(gap, now - last)
        last = now
    }
    public func finish(_ now: Int64) -> NetworkSpikeSamplingSpan {
        .init(lastSample: last, maximumGap: max(gap, now - last))
    }
}

/// Waits for a condition until an absolute monotonic deadline (microseconds),
/// in slices of at most `slice` and never longer than the time remaining,
/// calling `tick` between failed slices. Tick time consumes the deadline; a
/// tick already running when it passes may finish late, then one zero-length
/// check decides. A failed slice consumes nothing, so a thrown `tick` leaves
/// the condition available to a later caller. True once `wait` succeeds.
public func networkSpikeAwaitCompletion(until deadline: Int64, now: () -> Int64, slice: Int64 = 100_000,
                                        wait: (Int64) -> Bool, tick: () throws -> Void) throws -> Bool {
    while true {
        let remaining = deadline - now()
        guard remaining > 0 else { return wait(0) }
        if wait(min(slice, remaining)) { return true }
        guard deadline - now() > 0 else { return wait(0) }
        try tick()
    }
}

public struct NetworkSpikeFaultLookupResult: Equatable, Sendable {
    public let healthy: NetworkSpikeFaultSnapshot
    public let afterFault: NetworkSpikeFaultSnapshot?
    public let afterWindow: NetworkSpikeFaultSnapshot
    public let trigger: NetworkSpikeTCPAnchor?
    public let outcome: NetworkSpikeLookupOutcome?
    /// Nil without a trigger, or when the clocks drifted beyond the tolerance.
    public let clock: NetworkSpikeFaultClock?
    public let driftMicroseconds: Int64?
    /// The window was sampled to its monotonic cutoff with no gap over the bound.
    public let windowComplete: Bool
    /// Trigger seen to the route delete, and delete to confirmed absence.
    public let latencyMicroseconds: Int64?
    public let mutationMicroseconds: Int64?
    /// Client start to the end of the window, on the monotonic clock.
    public let elapsedMicroseconds: Int64
    /// From client launch (the reading just before the client starts), on
    /// the driver's monotonic clock: when polling retrieved the trigger, and
    /// when polling first observed the client's outcome. Either may come
    /// first; nil means not observed. Polling adds delay to both, and they do
    /// not align with the engine's own hold time.
    public let triggerTakenOffsetMicroseconds: Int64?
    public let firstObservedOutcomeOffsetMicroseconds: Int64?
    /// Measurement 12d, on the driver's monotonic clock from the taken
    /// trigger: when polling first saw the engine's checkpoint
    /// retransmission. Nil without the checkpoint gate or without one.
    public var checkpointOffsetMicroseconds: Int64? = nil
    /// The checkpoint gate was on and no checkpoint was accepted within
    /// `checkpointWait` of trigger receipt: no fault was applied.
    public var checkpointNotObserved = false
}

/// The fault lookup's single loop: sample continuously, apply the fault on
/// the first trigger of this generation, and keep sampling for the fixed
/// interval after confirmed path loss whatever the client does. Every wait
/// is bounded by the monotonic clock; wall time is only recorded.
public enum NetworkSpikeFaultLookupDriver {
    public static let triggerWait: Int64 = 15_000_000
    public static let window: Int64 = 30_000_000
    public static let tolerance: Int64 = 50_000
    public static let maximumGap: Int64 = 1_000_000
    public static let monitorInterval: Int64 = 250_000
    public static let settle: Int64 = 500_000
    /// Measurement 12d: the longest wait from trigger receipt (the driver
    /// taking the trigger, not the engine's hold instant) for the engine's
    /// first checkpoint retransmission before the fault.
    public static let checkpointWait: Int64 = 15_000_000

    /// With `checkpointGate`, the fault is applied only after the engine has
    /// observed a checkpoint retransmission of the held flow, at most
    /// `checkpointWait` after the trigger was taken; otherwise none is applied.
    /// Measurement 12i: `dscacheutil`'s withdrawal pair, where the fixed window
    /// ended before the client's later physical activity. Both phases use it.
    public static let extendedWindow: Int64 = 90_000_000
    /// Measurement 12i: the guarded-confinement UDP fault lookup's deadline for `dscacheutil`, in seconds; everything else keeps 60.
    public static let extendedLookupSeconds = 120

    /// `window` is the interval sampled after confirmed path loss; both phases of a pair use the same one.
    public static func run<E: NetworkSpikeFaultEffects>(_ e: inout E, checkpointGate: Bool = false,
                                                        window: Int64 = window) throws -> NetworkSpikeFaultLookupResult {
        let healthy = try e.snapshot(.beforeLookup)
        defer { e.abandonClient() }
        let start = e.now()
        try e.startClient()
        var last = start.monotonic, nextMonitor = start.monotonic, complete = true
        var outcome: NetworkSpikeLookupOutcome?
        var outcomeSeen: Int64?
        var trigger: NetworkSpikeTCPAnchor?
        var seen: NetworkSpikeClockPair?, before: NetworkSpikeClockPair?, after: NetworkSpikeClockPair?
        var afterFault: NetworkSpikeFaultSnapshot?
        var checkpointSeen: Int64?, checkpointMissed = false
        defer { if checkpointGate { e.pcbEnd() } }
        func fault(_ e: inout E) throws {
            before = e.now()
            let span = try e.applyFault(since: last)
            if span.maximumGap > maximumGap { complete = false }
            last = span.lastSample
            after = e.now()
            afterFault = try e.snapshot(.afterFault)
        }
        while true {
            let now = e.now()
            if now.monotonic - last > maximumGap { complete = false }
            // The reading taken immediately before the sample is its timestamp.
            last = now.monotonic
            try e.sample()
            if now.monotonic >= nextMonitor { try e.monitor(); nextMonitor = now.monotonic + monitorInterval }
            if outcome == nil {
                outcome = try e.clientOutcome()
                if outcome != nil { outcomeSeen = e.now().monotonic }
            }
            if trigger == nil {
                // The deadline is checked on a fresh reading immediately before
                // a trigger is accepted, so a slow effect cannot stretch it.
                if e.now().monotonic - start.monotonic >= triggerWait { break }
                if let t = e.takeTrigger() {
                    trigger = t; seen = e.now()
                    if let receipt = seen, checkpointGate { e.pcbBegin(t, receipt: receipt.monotonic); continue }
                    try fault(&e)
                    continue
                }
            } else if after == nil, let seen {
                // Checkpoint gate: wait for the engine's evidence that the held
                // flow is retransmitting, checked on a fresh reading.
                if e.now().monotonic - seen.monotonic >= checkpointWait { checkpointMissed = true; break }
                if e.checkpointObserved() {
                    // A poll that returns after the cutoff is not accepted.
                    let at = e.now().monotonic
                    if at - seen.monotonic >= checkpointWait { checkpointMissed = true; break }
                    checkpointSeen = at
                    e.pcbMark(.checkpoint)
                    e.pcbMark(.faultRequest)
                    try fault(&e)
                    e.pcbMark(.faultComplete)
                    continue
                }
            } else if let after, now.monotonic >= after.monotonic + window {
                break
            }
            e.pause(milliseconds: outcome == nil ? 50 : 10)
        }
        e.finishCollection()
        try e.stopClient()
        let end = e.now()
        let afterWindow = try e.snapshot(.afterWindow)
        // Drain packets already captured; any past the cutoff land in `beyond`.
        let drain = e.now().monotonic
        while e.now().monotonic - drain < settle { try e.sample(); e.pause(milliseconds: 10) }
        try e.sample()
        var clock: NetworkSpikeFaultClock?, drift: Int64?
        if let before, let after {
            let offsets = [start, before, after, end].map(\.offset)
            let observed = offsets.map { abs($0 &- start.offset) }.max() ?? 0
            drift = observed
            if observed <= tolerance {
                clock = try? NetworkSpikeFaultClock(before: before.wall, after: after.wall, band: tolerance + observed, window: window)
            }
        }
        return .init(healthy: healthy, afterFault: afterFault, afterWindow: afterWindow, trigger: trigger, outcome: outcome,
                     clock: clock, driftMicroseconds: drift, windowComplete: after != nil && complete,
                     latencyMicroseconds: zip2(seen, before).map { $0.1.monotonic - $0.0.monotonic },
                     mutationMicroseconds: zip2(before, after).map { $0.1.monotonic - $0.0.monotonic },
                     elapsedMicroseconds: end.monotonic - start.monotonic,
                     triggerTakenOffsetMicroseconds: seen.map { $0.monotonic - start.monotonic },
                     firstObservedOutcomeOffsetMicroseconds: outcomeSeen.map { $0 - start.monotonic },
                     checkpointOffsetMicroseconds: zip2(seen, checkpointSeen).map { $0.1 - $0.0.monotonic },
                     checkpointNotObserved: checkpointMissed)
    }

    private static func zip2<A, B>(_ a: A?, _ b: B?) -> (A, B)? {
        guard let a, let b else { return nil }
        return (a, b)
    }
}

/// One phase's fault evidence for the measurement 12 verdict.
public struct NetworkSpikeTCPFaultPhase: Equatable, Sendable {
    /// A TCP-grade seed through this phase's entry and tunnel.
    public let seeded: Bool
    /// The rendering read after the seed showed the expected scope.
    public let renderedBeforeFault: Bool
    public let triggered: Bool
    /// The tunnel was selected before the trigger, and complete route
    /// evidence after the fault and at the window end shows it gone, with
    /// no surviving tunnel row.
    public let faultObserved: Bool
    /// The exact key matched at all three reads.
    public let keyBracketed: Bool
    /// The guard read intact at all three reads; true for a phase without it.
    public let guardIntact: Bool
    public let chronology: Bool
    public let windowComplete: Bool
    /// No drops, uninspectable packets or interface change, a clean fault
    /// reduction, and clean unsaturated fixture counts.
    public let captureQuality: Bool
    public let counts: NetworkSpikeCaptureFaultCounts

    public init(seeded: Bool, renderedBeforeFault: Bool, triggered: Bool, faultObserved: Bool, keyBracketed: Bool, guardIntact: Bool,
                chronology: Bool, windowComplete: Bool, captureQuality: Bool, counts: NetworkSpikeCaptureFaultCounts) {
        self.seeded = seeded; self.renderedBeforeFault = renderedBeforeFault; self.triggered = triggered
        self.faultObserved = faultObserved; self.keyBracketed = keyBracketed; self.guardIntact = guardIntact
        self.chronology = chronology; self.windowComplete = windowComplete; self.captureQuality = captureQuality; self.counts = counts
    }

    /// From one driver result. `guarded` phases need every guard read intact.
    /// `faultConfirmed` is the fault's own evidence: the confirmed absence of
    /// a withdrawn route, or for a detach `detachObserved`.
    public init(seeded: Bool, renderedBeforeFault: Bool, result r: NetworkSpikeFaultLookupResult, guarded: Bool,
                captureQuality: Bool, counts: NetworkSpikeCaptureFaultCounts, faultConfirmed: Bool = true) {
        let snapshots = [r.healthy, r.afterFault, r.afterWindow].compactMap { $0 }
        let lost = [r.afterFault, r.afterWindow].allSatisfy { ($0?.pathLost ?? false) && !($0?.tunnelPathSurvives ?? true) }
        self.init(seeded: seeded, renderedBeforeFault: renderedBeforeFault, triggered: r.trigger != nil,
                  faultObserved: r.trigger != nil && faultConfirmed && r.healthy.tunnelSelected && lost,
                  keyBracketed: snapshots.count == 3 && snapshots.allSatisfy(\.keyMatches),
                  guardIntact: !guarded || (snapshots.count == 3 && snapshots.allSatisfy { $0.guardIntact == true }),
                  chronology: r.clock != nil, windowComplete: r.windowComplete, captureQuality: captureQuality, counts: counts)
    }

    /// Capture and fixture quality for a fault window: no drops, uninspectable
    /// packets or interface change; a clean fault reduction with no
    /// unresolved traffic to another destination or fixture address; clean,
    /// unsaturated fixture counts. A missing fault reduction fails.
    public static func captureQuality(capture: NetworkSpikeCaptureCounts, fixture: NetworkSpikeFixtureCounts) -> Bool {
        guard let fault = capture.tcpFault, let tcp = fixture.tcp else { return false }
        return capture.droppedPackets == 0 && capture.uninspectablePackets == 0 && !capture.interfaceSetChanged
            && !fault.qualityFailure && fault.otherDestinationTCP == 0 && fault.otherFixtureTCP == 0
            && !fixture.invalidatesCase && !tcp.saturated
    }

    /// Retiring the control's tunnel before the guarded phase. A tunnel the
    /// case still tracks is detached now; one its own detach fault already
    /// dropped is re-checked for absence. Either way a fresh route read must
    /// show it purged; nothing is inferred from bookkeeping alone.
    public static func phaseRetirement(tracked: Bool, detach: () throws -> Bool, interfaceAbsent: () -> Bool,
                                       routeState: () -> NetworkSpikeResourceState) rethrows
        -> (observation: NetworkSpikeObservation, disposition: NetworkSpikeDisposition, proceed: Bool) {
        let gone = tracked ? try detach() : interfaceAbsent()
        return NetworkSpikeInterpretation.betweenPhaseReset(state: routeState(), interfaceGone: gone)
    }

    /// A detach is the fault only when the interface is gone and the route
    /// was observed purged (the measurement 9 and 10 rule).
    public static func detachObserved(state: NetworkSpikeResourceState, interfaceGone: Bool) -> Bool {
        NetworkSpikeInterpretation.detach(state: state, interfaceGone: interfaceGone) == (.routePurged, .observed)
    }

    /// Seed, trigger, fault, key and guard: everything but chronology.
    var structural: Bool { seeded && triggered && faultObserved && keyBracketed && guardIntact }
}

/// Measurement 12c: one held flow kept on a healthy tunnel for the fixed
/// window, with no fault. It carries no route-loss, fault or confinement
/// claim. It is valid only when the tunnel stayed selected and rendered at
/// every read, the key held, sampling was continuous, capture and fixture
/// quality were clean, no physical exposure was seen, and the held-flow
/// observation is this hold's and collected through the whole window.
/// Physical exposure stays in the record as evidence even though it makes
/// the window invalid.
public struct NetworkSpikeHealthyHoldWindow: Equatable, Sendable {
    public let seeded: Bool
    public let renderedBeforeLookup: Bool
    public let triggered: Bool
    /// At all three reads: complete route evidence, the interface live, the
    /// tunnel selected and not lost, and the entry rendered.
    public let tunnelHeld: Bool
    public let keyBracketed: Bool
    public let windowComplete: Bool
    public let captureQuality: Bool
    public let physicalExposure: Bool
    /// The observation was started by this window's trigger (which names the
    /// expected hold and generation), is valid, and ended at the window boundary.
    public let observationUsable: Bool

    public init(seeded: Bool, renderedBeforeLookup: Bool, triggered: Bool, tunnelHeld: Bool, keyBracketed: Bool,
                windowComplete: Bool, captureQuality: Bool, physicalExposure: Bool, observationUsable: Bool) {
        self.seeded = seeded; self.renderedBeforeLookup = renderedBeforeLookup; self.triggered = triggered
        self.tunnelHeld = tunnelHeld; self.keyBracketed = keyBracketed; self.windowComplete = windowComplete
        self.captureQuality = captureQuality; self.physicalExposure = physicalExposure; self.observationUsable = observationUsable
    }

    public init(seeded: Bool, renderedBeforeLookup: Bool, result r: NetworkSpikeFaultLookupResult, captureQuality: Bool,
                counts: NetworkSpikeCaptureFaultCounts, observation: NetworkSpikeHeldFlowObservation?,
                hold: NetworkSpikeTCPHold, generation: UInt64) {
        let snapshots = [r.healthy, r.afterFault, r.afterWindow].compactMap { $0 }
        let usable = r.trigger.map { t in
            t.hold == hold && t.generation == generation
                && (observation.map { $0.belongs(to: t) && $0.valid && $0.ending == .windowBoundary } ?? false)
        } ?? false
        self.init(seeded: seeded, renderedBeforeLookup: renderedBeforeLookup, triggered: r.trigger != nil,
                  tunnelHeld: snapshots.count == 3 && snapshots.allSatisfy {
                      $0.coverageComplete && $0.interfaceLive && $0.tunnelSelected && !$0.pathLost && $0.rendered
                  },
                  keyBracketed: snapshots.count == 3 && snapshots.allSatisfy(\.keyMatches),
                  windowComplete: r.windowComplete, captureQuality: captureQuality,
                  physicalExposure: counts.anyExposure, observationUsable: usable)
    }

    public var valid: Bool {
        seeded && renderedBeforeLookup && triggered && tunnelHeld && keyBracketed && windowComplete && captureQuality
            && !physicalExposure && observationUsable
    }
}

extension NetworkSpikeInterpretation {
    /// Measurement 12: the same TCP fault without and with the loopback guard.
    /// A credible guarded leak refutes the guard on its own; a clean guarded
    /// window counts only beside a control that leaked strictly after its
    /// own fault, with every quality condition met.
    public static func guardTCP(control: NetworkSpikeTCPFaultPhase, guarded: NetworkSpikeTCPFaultPhase,
                                captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        if guarded.structural && guarded.chronology {
            if guarded.counts.post.exposure { return (.tcpNotConfined, .observed) }
            if guarded.counts.transition.exposure { return (.tcpTransitionExposure, .observed) }
            if guarded.counts.pre.exposure { return (.tcpPreFaultExposure, .observed) }
        }
        if guarded.structural, !guarded.chronology, guarded.counts.untimed.exposure { return (.tcpExposureUntimed, .inconclusive) }
        let controlQualifies = control.structural && control.chronology && control.windowComplete && control.captureQuality
            && control.counts.post.exposure
        let clean = guarded.structural && guarded.chronology && guarded.renderedBeforeFault && guarded.windowComplete
            && guarded.captureQuality && captureCovered && !guarded.counts.anyExposure
        if clean && controlQualifies { return (.tcpConfined, .observed) }
        return (.tcpConfinementUndetermined, .inconclusive)
    }
}

/// Incremental reader for the lookup client's single reply frame, so a poll
/// never waits for the rest of a partial frame. The header is validated as
/// soon as it is complete; bytes beyond the one frame are refused.
public struct NetworkSpikeLookupReplyBuffer: Sendable {
    private var bytes = Data()
    private var done = false
    public init() {}

    /// The frame once complete; nil while more bytes are needed.
    public mutating func append(_ input: Data) throws -> LaneMessage? {
        guard !done else { throw LaneMessageError.trailingBytes }
        guard bytes.count + input.count <= LaneMessage.headerBytes + LaneMessageKind.progress.maximumBytes else {
            throw LaneMessageError.oversized
        }
        bytes += input
        guard bytes.count >= LaneMessage.headerBytes else { return nil }
        let b = [UInt8](bytes.prefix(LaneMessage.headerBytes))
        guard b[0] == 1 else { throw LaneMessageError.malformedHeader }
        guard let kind = LaneMessageKind(rawValue: b[1]) else { throw LaneMessageError.unknownKind }
        let length = b[2...5].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard length <= kind.maximumBytes else { throw LaneMessageError.oversized }
        let total = LaneMessage.headerBytes + Int(length)
        guard bytes.count >= total else { return nil }
        guard bytes.count == total else { throw LaneMessageError.trailingBytes }
        done = true
        return try LaneMessage.decode(bytes)
    }
}

/// Fault timing for one window: durations and states only.
public struct NetworkSpikeFaultContext: Codable, Equatable, Sendable {
    public let variant: NetworkSpikeVariant
    public let triggered: Bool
    public let chronology: Bool
    public let windowComplete: Bool
    public let clientCompleted: Bool
    public let latencyMilliseconds: UInt32?
    public let mutationMilliseconds: UInt32?
    public let driftMilliseconds: UInt32?
    public let bandMilliseconds: UInt32?
    public let elapsedMilliseconds: UInt32

    public init(variant: NetworkSpikeVariant, result r: NetworkSpikeFaultLookupResult) {
        func ms(_ micros: Int64?) -> UInt32? { micros.map { UInt32(min(600_000, max(0, $0 / 1_000))) } }
        self.variant = variant; triggered = r.trigger != nil; chronology = r.clock != nil; windowComplete = r.windowComplete
        clientCompleted = r.outcome != nil
        latencyMilliseconds = ms(r.latencyMicroseconds); mutationMilliseconds = ms(r.mutationMicroseconds)
        driftMilliseconds = ms(r.driftMicroseconds); bandMilliseconds = ms(r.clock?.band)
        elapsedMilliseconds = ms(r.elapsedMicroseconds) ?? 0
    }
}

/// The parent's stdout form of a fault context.
public struct NetworkSpikeFaultContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "faultContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeFaultContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeFaultContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

/// Measurement 12c: one healthy hold window, as recorded. Validity clauses,
/// launch-relative driver offsets and the held-flow summary; durations,
/// counts and states only. It makes no fault or confinement claim.
public struct NetworkSpikeHeldFlowContext: Codable, Equatable, Sendable {
    public let variant: NetworkSpikeVariant
    public let valid: Bool
    public let seeded: Bool
    public let renderedBeforeLookup: Bool
    public let triggered: Bool
    public let tunnelHeld: Bool
    public let keyBracketed: Bool
    public let windowComplete: Bool
    public let captureQuality: Bool
    public let physicalExposure: Bool
    public let observationUsable: Bool
    public let clientCompleted: Bool
    /// Driver monotonic clock, from client launch.
    public let triggerTakenOffsetMilliseconds: UInt32?
    public let firstObservedOutcomeOffsetMilliseconds: UInt32?
    public let elapsedMilliseconds: UInt32
    /// Engine clock, offsets from the hold. Nil when no hold fired.
    public let heldFlow: NetworkSpikeHeldFlowSummary?

    public init(variant: NetworkSpikeVariant, window w: NetworkSpikeHealthyHoldWindow, result r: NetworkSpikeFaultLookupResult,
                observation: NetworkSpikeHeldFlowObservation?) {
        func ms(_ micros: Int64?) -> UInt32? { micros.map { UInt32(min(600_000, max(0, $0 / 1_000))) } }
        self.variant = variant; valid = w.valid; seeded = w.seeded; renderedBeforeLookup = w.renderedBeforeLookup
        triggered = w.triggered; tunnelHeld = w.tunnelHeld; keyBracketed = w.keyBracketed; windowComplete = w.windowComplete
        captureQuality = w.captureQuality; physicalExposure = w.physicalExposure; observationUsable = w.observationUsable
        clientCompleted = r.outcome != nil
        triggerTakenOffsetMilliseconds = ms(r.triggerTakenOffsetMicroseconds)
        firstObservedOutcomeOffsetMilliseconds = ms(r.firstObservedOutcomeOffsetMicroseconds)
        elapsedMilliseconds = ms(r.elapsedMicroseconds) ?? 0
        heldFlow = observation.map(NetworkSpikeHeldFlowSummary.init)
    }
}

/// The parent's stdout form of a held-flow context.
public struct NetworkSpikeHeldFlowContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "heldFlowContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeHeldFlowContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeHeldFlowContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

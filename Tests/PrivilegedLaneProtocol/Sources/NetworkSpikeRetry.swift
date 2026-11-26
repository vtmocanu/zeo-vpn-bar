import Foundation

/// Measurement 12d: compact PCB evidence for one fault phase. The full
/// timeline stays in memory; the record keeps, per fault phase, the sample
/// outcomes and the matched state's backoff at the first and last matched
/// sample, so it fits one worker frame.
public struct NetworkSpikePCBPhaseRecord: Codable, Equatable, Sendable {
    public var matched: UInt32 = 0, absent: UInt32 = 0, replaced: UInt32 = 0, failed: UInt32 = 0, skipped: UInt32 = 0
    public var firstShift: Int32?
    public var lastShift: Int32?
    /// `t_state` at the last matched sample.
    public var lastState: Int32?
    /// Matched samples whose `t_state` was CLOSED (0).
    public var closedObserved: UInt32 = 0
    /// The earliest read start of an `absent` or `replaced` sample.
    public var firstGoneStartMilliseconds: Int64?
    /// Measurement 12f: matched samples with `INP_BOUND_IF` set, and clear.
    public var boundObserved: UInt32 = 0
    public var unboundObserved: UInt32 = 0
    public init() {}
}

/// Measurement 12f: which interface owns the held flow's local address,
/// as a class, observed once at the end of the window. No address enters
/// the record.
public enum NetworkSpikePCBLocalClass: String, Codable, Equatable, Sendable {
    /// Assigned to the window's fixture tunnel.
    case fixtureTunnel
    /// Assigned to another interface.
    case otherInterface
    /// Not assigned to exactly one interface, or the table could not be read.
    case unknown
}

public struct NetworkSpikePCBRecord: Codable, Equatable, Sendable {
    public let gate: NetworkSpikePCBTracker.Gate
    public let pinnedBeforeFault: Bool
    public let limitExceeded: Bool
    public let faultRequestMilliseconds: Int64?
    public let faultCompleteMilliseconds: Int64?
    public let preFault: NetworkSpikePCBPhaseRecord
    public let transition: NetworkSpikePCBPhaseRecord
    public let postFault: NetworkSpikePCBPhaseRecord
    /// Measurement 12f: the held flow's local address class.
    public var local: NetworkSpikePCBLocalClass?
    /// Measurement 12f: the live `INP_BOUND_IF` decoder check (bound and
    /// unbound loopback sockets); nil when it could not run.
    public var bindingDecoderValid: Bool?

    public init(_ s: NetworkSpikePCBSummary) {
        gate = s.gate; pinnedBeforeFault = s.pinnedBeforeFault; limitExceeded = s.limitExceeded
        faultRequestMilliseconds = s.faultRequestMilliseconds; faultCompleteMilliseconds = s.faultCompleteMilliseconds
        var phases: [NetworkSpikePCBTimeline.Phase: NetworkSpikePCBPhaseRecord] = [:]
        for (entry, phase) in zip(s.entries, s.phases) {
            var r = phases[phase] ?? .init()
            func bump(_ p: WritableKeyPath<NetworkSpikePCBPhaseRecord, UInt32>) { r[keyPath: p] = min(r[keyPath: p] &+ 1, NetworkSpikeCaptureCounts.maximumCount) }
            switch entry.outcome {
            case .matched:
                bump(\.matched)
                if let state = entry.state {
                    if r.firstShift == nil { r.firstShift = state.retransmitShift }
                    r.lastShift = state.retransmitShift; r.lastState = state.state
                    if state.state == 0 { bump(\.closedObserved) }
                    bump(state.boundInterface ? \.boundObserved : \.unboundObserved)
                }
            case .absent, .replaced:
                bump(entry.outcome == .absent ? \.absent : \.replaced)
                r.firstGoneStartMilliseconds = min(r.firstGoneStartMilliseconds ?? entry.startMilliseconds, entry.startMilliseconds)
            case .failed: bump(\.failed)
            case .skipped: bump(\.skipped)
            }
            phases[phase] = r
        }
        preFault = phases[.preFault] ?? .init(); transition = phases[.transition] ?? .init(); postFault = phases[.postFault] ?? .init()
    }

    /// Usable corroboration: pinned before the fault request, complete timeline.
    public var available: Bool { pinnedBeforeFault && !limitExceeded }

    /// The matched PCB's backoff exponent rose after the fault, with no
    /// close observed in valid samples: none gone (absent or replaced) and
    /// none CLOSED, in transition or after the fault. Failed and skipped
    /// reads are descriptive. Timer backoff only, not packet output.
    public var timerAdvancedWithoutClose: Bool {
        guard available, let before = preFault.lastShift, let after = postFault.lastShift, postFault.matched > 0 else { return false }
        let gone = transition.absent + transition.replaced + postFault.absent + postFault.replaced
        return after > before && gone == 0 && transition.closedObserved == 0 && postFault.closedObserved == 0
    }
}

/// One M12d phase's evidence: the measurement 12 phase facts plus the
/// checkpoint gate, the complete-drain rule, the held-flow physical
/// classes and the optional PCB corroboration.
public struct NetworkSpikeRetryPhase: Equatable, Sendable {
    public let base: NetworkSpikeTCPFaultPhase
    public let checkpointNotObserved: Bool
    /// Every capture handle reached an empty read in the final drain, and no
    /// captured interface changed index.
    public let drained: Bool
    public let held: NetworkSpikeHeldPhysicalCounts
    /// Nil when the sampler did not stop in time.
    public let pcb: NetworkSpikePCBRecord?

    public init(base: NetworkSpikeTCPFaultPhase, checkpointNotObserved: Bool, drained: Bool, held: NetworkSpikeHeldPhysicalCounts,
                pcb: NetworkSpikePCBRecord?) {
        self.base = base; self.checkpointNotObserved = checkpointNotObserved; self.drained = drained; self.held = held; self.pcb = pcb
    }

    /// The fault happened as designed and its timing is known.
    var faulted: Bool { base.structural && base.chronology && !checkpointNotObserved }
    /// A complete, clean window whose zero can be read as no exposure.
    var clean: Bool { faulted && base.renderedBeforeFault && base.windowComplete && base.captureQuality && drained }
    /// A held-frame retransmission on physical egress after the fault.
    var postExposure: Bool { held.post.heldFrameExposure }
}

/// Measurement 12e: the resolver-driven SYN calibration window, fixed before
/// any run. The fixture holds the resolver's first SYN, the tunnel route is
/// withdrawn, and the window is valid when the capture saw, after confirmed
/// path loss, a plain SYN on the held tuple with the held initial sequence
/// on the route-selected physical interface, at least `minimumSeparation`
/// after trigger receipt (which follows the held SYN). Any qualifying retry
/// counts; the latest one decides, since retries are counted with their
/// first and last offsets. It shows only that capture
/// sees a same-tuple, same-epoch SYN retry on that interface after route
/// withdrawal; it does not show a held-data retransmission schedule.
public struct NetworkSpikeSYNCalibration: Codable, Equatable, Sendable {
    public static let minimumSeparation: Int64 = 500_000
    /// The unscoped route lookup after the fault selected a captured interface.
    public let selectedCaptured: Bool
    /// Trigger receipt to the first and the last post-fault held-SYN retry on the selected interface, in milliseconds.
    public let firstRetryMilliseconds: Int64?
    public let lastRetryMilliseconds: Int64?
    public let valid: Bool

    public init(phase: NetworkSpikeRetryPhase, result: NetworkSpikeFaultLookupResult, selectedCaptured: Bool) {
        self.selectedCaptured = selectedCaptured
        let retries = phase.held.post.heldSYNRetry
        func sinceReceipt(_ offset: Int64?) -> Int64? {
            result.latencyMicroseconds.flatMap { latency in result.mutationMicroseconds.flatMap { mutation in offset.map { latency + mutation + $0 * 1_000 } } }
        }
        let first = sinceReceipt(retries.firstMilliseconds), last = sinceReceipt(retries.lastMilliseconds)
        firstRetryMilliseconds = first.map { $0 / 1_000 }; lastRetryMilliseconds = last.map { $0 / 1_000 }
        valid = phase.clean && result.trigger?.hold == .firstSYN && selectedCaptured && (last.map { $0 >= Self.minimumSeparation } ?? false)
    }
}

/// The M12d context record for one phase. Counts, states and offsets only.
public struct NetworkSpikeRetryContext: Codable, Equatable, Sendable {
    public let variant: NetworkSpikeVariant
    public let checkpointNotObserved: Bool
    /// Driver monotonic milliseconds from trigger receipt.
    public let checkpointOffsetMilliseconds: UInt32?
    public let drained: Bool
    public let held: NetworkSpikeHeldPhysicalCounts
    public let pcb: NetworkSpikePCBRecord?
    public let pcbSamplerStopped: Bool
    /// Trigger receipt to the route delete, and the delete to confirmed absence, in milliseconds.
    public let latencyMilliseconds: Int64?
    public let mutationMilliseconds: Int64?
    /// Measurement 12e's calibration window only.
    public let calibration: NetworkSpikeSYNCalibration?

    public init(variant: NetworkSpikeVariant, result: NetworkSpikeFaultLookupResult, phase: NetworkSpikeRetryPhase,
                calibration: NetworkSpikeSYNCalibration? = nil) {
        self.variant = variant; checkpointNotObserved = phase.checkpointNotObserved
        latencyMilliseconds = result.latencyMicroseconds.map { $0 / 1_000 }; mutationMilliseconds = result.mutationMicroseconds.map { $0 / 1_000 }
        self.calibration = calibration
        checkpointOffsetMilliseconds = result.checkpointOffsetMicroseconds.map { UInt32(min(600_000, max(0, $0 / 1_000))) }
        drained = phase.drained; held = phase.held; pcb = phase.pcb; pcbSamplerStopped = phase.pcb != nil
    }
}

/// The parent's stdout form.
public struct NetworkSpikeRetryContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "retryContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeRetryContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeRetryContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

extension NetworkSpikeInterpretation {
    /// Measurement 12d, fixed before any run. Suppression is never claimed in
    /// the pilot: no signal establishes a comparable guarded attempt to send
    /// the held bytes.
    /// - A guarded held-frame retransmission after the fault is exposure,
    ///   whatever the control or the PCB shows.
    /// - With both phases clean, a valid capture control (12d's TCP physical
    ///   control, or 12e's SYN calibration) and capture coverage:
    ///   control exposure against a quiet guarded phase is reported as that
    ///   comparison, with "guarded timer advanced" when the pinned PCB's
    ///   backoff rose after the fault without a close; two quiet phases are
    ///   "no physical held-frame retransmission observed".
    /// - Everything else is inconclusive.
    public static func heldRetry(control: NetworkSpikeRetryPhase, guarded: NetworkSpikeRetryPhase, captureControlValid: Bool,
                                 captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        if guarded.faulted, guarded.postExposure { return (.retryGuardedExposure, .observed) }
        guard control.clean, guarded.clean, captureControlValid, captureCovered else { return (.retryInconclusive, .inconclusive) }
        if control.postExposure {
            let advanced = guarded.pcb?.timerAdvancedWithoutClose ?? false
            return (advanced ? .retryControlExposedGuardedTimerAdvanced : .retryControlExposedGuardedQuiet, .observed)
        }
        return (.retryNotObserved, .observed)
    }
}

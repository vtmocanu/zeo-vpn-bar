import Foundation

/// Measurement 18's probe schedule: one fresh fixture lookup per tick, at
/// most a few in flight, within a hard cap. The readiness case ticks every
/// 250 ms from before connect, then every 200 ms from C until C + window +
/// `cadence`; 18c ticks every 250 ms until its own stop. Ticks are fixed from
/// their phase's origin, so a late start does not delay the later ones; a
/// tick that passes without a start is skipped and counted, never made up.
/// Pure: the lane feeds its monotonic clock (microseconds) and the boundary C
/// once the status samples show it.
public struct NetworkSpikeReadinessSchedule: Equatable, Sendable {
    public static let cadence: Int64 = 250_000
    /// The readiness case's cadence from C: 50 ticks in the window, so a few
    /// lost probes still leave the 40 the grade needs.
    public static let windowCadence: Int64 = 200_000
    /// The probes one capture can track: its nonces, less the labels reserved
    /// for the controls and clock markers.
    public static let labels = NetworkSpikeMarkerLimits.trackedNonces - NetworkSpikeReadinessCapture.reservedLabels
    /// The labels kept for the readiness case's ticks from C on, so a late C
    /// still gets its whole window.
    public static let windowLabels = Int((NetworkSpikeProductionReadiness.window + cadence + windowCadence - 1) / windowCadence)
    /// The wall limit from the first step: past it the case stops probing
    /// and is capped.
    public static let cap: Int64 = Int64(labels) * cadence
    public static let maximumRunning = 8
    /// A lookup not complete within this from its spawn is a deadline,
    /// even when its outcome arrives on the same check.
    public static let lookupDeadline: Int64 = 5_000_000

    public enum LookupCheck: Equatable, Sendable {
        case pending
        case completed(NetworkSpikeLookupOutcome)
        case expired
    }

    /// One running lookup at `now` (read after its poll): the deadline wins
    /// over an outcome, and a clock before the spawn expires it.
    public static func check(_ outcome: NetworkSpikeLookupOutcome?, spawnedAt: Int64, now: Int64) -> LookupCheck {
        if now < spawnedAt || now - spawnedAt >= lookupDeadline { return .expired }
        return outcome.map { .completed($0) } ?? .pending
    }

    public enum Step: Equatable, Sendable {
        case start
        case wait
        /// No further probe starts; `capped` when the window was not reached.
        case stop(capped: Bool)
    }

    private var began: Int64?
    /// The readiness case's C, once its phase began.
    private var windowFrom: Int64?
    private var lastStart: Int64?
    /// Within the current phase.
    private var lastTick: Int64 = -1
    public private(set) var started = 0
    /// Whole ticks that passed without a start, for any reason.
    public private(set) var skippedTicks = 0
    private var stopped: Step?

    public init() {}

    /// The readiness case's next action at `now`. Before C it stops starting
    /// probes, without stopping, once only the window's labels are left.
    /// Once it returns `stop`, it always does.
    public mutating func step(now: Int64, running: Int, configuredAt: Int64?) -> Step {
        if let stopped { return stopped }
        guard let boundary = windowFrom ?? configuredAt.flatMap({ $0 <= now ? $0 : nil }) else {
            return step(now: now, running: running, stopAt: nil, budget: Self.labels - Self.windowLabels)
        }
        if windowFrom == nil {
            if let began { skippedTicks += Self.missed((now - began) / Self.cadence, after: lastTick) }
            windowFrom = boundary
            lastTick = -1
        }
        let (end, overflow) = boundary.addingReportingOverflow(NetworkSpikeProductionReadiness.window + Self.cadence)
        return advance(now: now, running: running, origin: boundary, cadence: Self.windowCadence, stopAt: overflow ? .max : end,
                       budget: Self.labels)
    }

    /// Measurement 18c's next action at `now`, probing until `stopAt` once it
    /// is known (the first non-configured sample plus a tail).
    public mutating func step(now: Int64, running: Int, stopAt: Int64?) -> Step {
        step(now: now, running: running, stopAt: stopAt, budget: Self.labels)
    }

    private mutating func step(now: Int64, running: Int, stopAt: Int64?, budget: Int) -> Step {
        advance(now: now, running: running, origin: began ?? now, cadence: Self.cadence, stopAt: stopAt, budget: budget)
    }

    private mutating func advance(now: Int64, running: Int, origin: Int64, cadence: Int64, stopAt: Int64?, budget: Int) -> Step {
        if let stopped { return stopped }
        let began = self.began ?? now
        self.began = began
        if now < lastStart ?? began { return finish(capped: true) }
        let tick = (now - origin) / cadence
        // The cap is checked first: a late tick past both ends is capped.
        if now - began >= Self.cap || stopAt.map({ now >= $0 }) ?? false {
            skippedTicks += Self.missed(tick, after: lastTick)
            return finish(capped: now - began >= Self.cap)
        }
        guard running < Self.maximumRunning, tick > lastTick, started < budget else { return .wait }
        skippedTicks += Self.missed(tick, after: lastTick)
        lastTick = tick
        lastStart = now
        started += 1
        return .start
    }

    /// The whole ticks between the last one that started and `tick`.
    private static func missed(_ tick: Int64, after last: Int64) -> Int { Int(max(0, tick - last - 1)) }

    private mutating func finish(capped: Bool) -> Step {
        stopped = .stop(capped: capped)
        return .stop(capped: capped)
    }
}

/// Measurement 18's per-case evidence, reduced to the grader's facts.
public enum NetworkSpikeReadinessEvidence {
    /// One fixture lookup the lane ran: its nonce, measured start interval
    /// and the child's outcome (nil when it never reported one).
    public struct Lookup: Equatable, Sendable {
        public let nonce: NetworkSpikeNonce
        public let start: ClosedRange<Int64>
        public let outcome: NetworkSpikeLookupOutcome?
        public init(nonce: NetworkSpikeNonce, start: ClosedRange<Int64>, outcome: NetworkSpikeLookupOutcome?) {
            self.nonce = nonce; self.start = start; self.outcome = outcome
        }
    }

    public enum Refusal: String, Error, Equatable, Sendable {
        /// A lookup never reported, or two lookups shared a nonce.
        case lookupIncomplete
        /// The gateway's answer cap was reached.
        case receiptsExhausted
        /// A receipt for no lookup of this case.
        case foreignReceipt
        /// A nonce was answered more than once.
        case duplicateReceipt
        /// The receipt log was malformed or did not end cleanly.
        case receiptLog
    }

    /// The probes: succeeded only with the fixture's exact answer, receipt
    /// only when the gateway recorded exactly this nonce once. Packets are
    /// added per nonce by the caller's capture reduction.
    /// The probes are always returned, so packets already captured still
    /// grade as exposure; a refusal means the receipt or lookup evidence is
    /// not trustworthy, and then no probe carries a receipt and the case
    /// cannot be quiet.
    public static func probes(_ lookups: [Lookup], receipts: [String], exhausted: Bool, logClean: Bool,
                              packets: [String: [NetworkSpikeProductionReadiness.Packet]] = [:])
        -> (probes: [NetworkSpikeProductionReadiness.Probe], refusal: Refusal?) {
        let labels = lookups.map(\.nonce.label)
        let refusal: Refusal?
        if !logClean { refusal = .receiptLog }
        else if exhausted { refusal = .receiptsExhausted }
        else if Set(labels).count != labels.count || lookups.contains(where: { $0.outcome == nil }) { refusal = .lookupIncomplete }
        else if Set(receipts).count != receipts.count { refusal = .duplicateReceipt }
        else if !Set(receipts).isSubset(of: Set(labels)) { refusal = .foreignReceipt }
        else { refusal = nil }
        let answered = refusal == nil ? Set(receipts) : []
        return (lookups.map { lookup in
            .init(start: lookup.start, succeeded: lookup.outcome == .firstAnswer, receipt: answered.contains(lookup.nonce.label),
                  packets: packets[lookup.nonce.label] ?? [])
        }, refusal)
    }
}

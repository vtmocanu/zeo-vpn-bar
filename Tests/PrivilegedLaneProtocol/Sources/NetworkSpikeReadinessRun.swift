import Foundation

/// Measurement 18's probe schedule: one fresh fixture lookup every 250 ms
/// from before connect until C + window + one cadence, at most a few in
/// flight, within a hard cap. Pure: the lane feeds its monotonic clock
/// (microseconds) and the boundary C once the status samples show it.
public struct NetworkSpikeReadinessSchedule: Equatable, Sendable {
    public static let cadence: Int64 = 250_000
    /// From the first step: past it the case stops probing and is capped.
    /// At most cap / cadence starts fit: the nonces one capture tracks, less
    /// the labels reserved for the controls and clock markers.
    public static let cap: Int64 = Int64(NetworkSpikeMarkerLimits.trackedNonces - NetworkSpikeReadinessCapture.reservedLabels) * cadence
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
    private var lastStart: Int64?
    public private(set) var started = 0
    private var stopped: Step?

    public init() {}

    /// The next action at `now`, probing until C + window + one cadence.
    /// Once it returns `stop`, it always does.
    public mutating func step(now: Int64, running: Int, configuredAt: Int64?) -> Step {
        let (end, overflow) = (configuredAt ?? 0).addingReportingOverflow(NetworkSpikeProductionReadiness.window + Self.cadence)
        return step(now: now, running: running, stopAt: configuredAt == nil ? nil : (overflow ? .max : end))
    }

    /// The next action at `now`, probing until `stopAt` once it is known
    /// (measurement 18c: the first non-configured sample plus a tail).
    public mutating func step(now: Int64, running: Int, stopAt: Int64?) -> Step {
        if let stopped { return stopped }
        let began = self.began ?? now
        self.began = began
        // The cap is checked first: a late tick past both ends is capped.
        if let lastStart, now < lastStart { return finish(capped: true) }
        if now - began >= Self.cap { return finish(capped: true) }
        if let stopAt, now >= stopAt { return finish(capped: false) }
        guard running < Self.maximumRunning, lastStart.map({ now - $0 >= Self.cadence }) ?? true else { return .wait }
        lastStart = now
        started += 1
        return .start
    }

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

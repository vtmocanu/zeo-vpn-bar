import Foundation

/// Measurement 18c: an observation, never a requirement. After C the lane
/// removes the publication's own key (the readback-drift fault) and records
/// how long the status samples keep showing `configured`, and where fresh
/// fixture lookups' physical questions fall relative to that interval.
public enum NetworkSpikeInvalidationDrift {
    /// The longest the lane watches for invalidation: two 15 s revalidations and slack.
    public static let deadline: Int64 = 35_000_000
    /// Probing continues this long past the first non-configured sample.
    public static let tail: Int64 = 1_000_000

    public enum Latency: Equatable, Sendable {
        /// The change happened within this many microseconds of the fault.
        case bracket(ClosedRange<Int64>)
        /// The first non-configured sample overlaps the fault itself.
        case overlapsFault
        /// No non-configured sample by the deadline.
        case unobserved
        /// The samples cannot place it.
        case unknown(Unknown)
    }

    public enum Unknown: String, Equatable, Sendable {
        /// No configured sample ended by the fault's start.
        case notConfiguredBeforeFault
        /// A sample hole above the status gap between the fault and the change.
        case statusGap
        /// Samples out of order, or a fault interval that is not one.
        case unordered
        /// Sampling stopped before the cutoff with no change seen.
        case notCovered
        /// The status samples were refused (another attempt, a refused reply...).
        case statusRefused
    }

    public struct Counts: Equatable, Sendable {
        public var inside = 0, crossing = 0, after = 0, before = 0, untimed = 0
        public var total: Int { inside + crossing + after + before + untimed }
        public init() {}
    }

    public struct Observation: Equatable, Sendable {
        public let latency: Latency
        /// The first non-configured sample the latency used, when there is one.
        public let changed: NetworkSpikeProductionReadiness.StatusSample?
        /// The interval packets are placed against: the fault's start to the
        /// first non-configured sample's end (or to the deadline).
        public let interval: ClosedRange<Int64>?
        public let packets: Counts
        /// Probes with at least one physical matched packet.
        public let exposedProbes: Int
    }

    /// `fault` brackets the removal; `samples` are the pinned status samples.
    /// Only replies completed by the cutoff (the fault's start plus the
    /// deadline) count, and with no change the samples must reach it.
    public static func latency(samples all: [NetworkSpikeProductionReadiness.StatusSample], fault: ClosedRange<Int64>)
        -> (latency: Latency, end: Int64?, changed: NetworkSpikeProductionReadiness.StatusSample?) {
        let (latency, changed) = place(all, fault: fault)
        return (latency, changed?.end, changed)
    }

    private static func place(_ all: [NetworkSpikeProductionReadiness.StatusSample], fault: ClosedRange<Int64>)
        -> (Latency, NetworkSpikeProductionReadiness.StatusSample?) {
        let ordered = all.allSatisfy { $0.start <= $0.end } && zip(all, all.dropFirst()).allSatisfy { $0.end <= $1.start }
        guard ordered else { return (.unknown(.unordered), nil) }
        let (cutoff, overflow) = fault.lowerBound.addingReportingOverflow(deadline)
        guard !overflow else { return (.unknown(.unordered), nil) }
        let samples = all.filter { $0.end <= cutoff }
        // The state just before the fault: the last sample ending by its start must be configured.
        guard let before = samples.lastIndex(where: { $0.end <= fault.lowerBound }), samples[before].configured else {
            return (.unknown(.notConfiguredBeforeFault), nil)
        }
        let gap = NetworkSpikeProductionReadiness.maximumStatusGap
        guard let first = samples[(before + 1)...].firstIndex(where: { !$0.configured }) else {
            // Still configured throughout: unobserved only when the samples
            // cover the whole watch, without a hole, through the cutoff.
            let watched = samples[before...]
            if zip(watched, watched.dropFirst()).contains(where: { $1.start - $0.end > gap }) { return (.unknown(.statusGap), nil) }
            guard let last = watched.last, cutoff - last.end <= gap else { return (.unknown(.notCovered), nil) }
            return (.unobserved, nil)
        }
        let changed = samples[first]
        let watched = samples[before...first]
        if zip(watched, watched.dropFirst()).contains(where: { $1.start - $0.end > gap }) { return (.unknown(.statusGap), changed) }
        if changed.start < fault.upperBound { return (.overlapsFault, changed) }
        // The change came after the last configured sample began and by the
        // first non-configured one's end.
        let previous = samples[first - 1]
        let (low, lowOverflow) = previous.start.subtractingReportingOverflow(fault.upperBound)
        let (high, highOverflow) = changed.end.subtractingReportingOverflow(fault.lowerBound)
        guard !lowOverflow, !highOverflow, high >= 0 else { return (.unknown(.unordered), changed) }
        return (.bracket(max(0, low)...high), changed)
    }

    /// One probe's capture: its timed packets (a packet without a time
    /// stands for a group) and the actual number of untimed questions.
    public struct Probe: Equatable, Sendable {
        public let packets: [NetworkSpikeProductionReadiness.Packet]
        public let untimed: Int
        public init(packets: [NetworkSpikeProductionReadiness.Packet], untimed: Int) { self.packets = packets; self.untimed = untimed }
    }

    /// `samples` nil: the status samples were refused, so timing is unknown
    /// and every captured question counts as untimed.
    public static func observe(samples: [NetworkSpikeProductionReadiness.StatusSample]?, fault: ClosedRange<Int64>,
                               probes: [Probe], clockVerified: Bool) -> Observation {
        var latency = Latency.unknown(.statusRefused)
        var changed: NetworkSpikeProductionReadiness.StatusSample?
        var interval: ClosedRange<Int64>?
        if let samples {
            let placed = Self.latency(samples: samples, fault: fault)
            latency = placed.latency; changed = placed.changed
            let (limit, overflow) = fault.lowerBound.addingReportingOverflow(deadline)
            // A time only for a latency the samples placed or an observed absence.
            switch latency {
            case .bracket, .overlapsFault, .unobserved:
                let end = placed.end ?? (overflow ? nil : limit)
                interval = end.flatMap { $0 >= fault.lowerBound ? fault.lowerBound...$0 : nil }
            case .unknown: interval = nil
            }
        }
        var counts = Counts()
        for probe in probes {
            counts.untimed += probe.untimed
            for packet in probe.packets {
                guard let time = packet.time else { continue }
                guard clockVerified, let interval else { counts.untimed += 1; continue }
                if interval.contains(time.lowerBound) && interval.contains(time.upperBound) { counts.inside += 1 }
                else if time.lowerBound > interval.upperBound { counts.after += 1 }
                else if time.upperBound < interval.lowerBound { counts.before += 1 }
                else { counts.crossing += 1 }
            }
        }
        return Observation(latency: latency, changed: changed, interval: interval, packets: counts,
                           exposedProbes: probes.filter { $0.untimed > 0 || $0.packets.contains { $0.time != nil } }.count)
    }
}

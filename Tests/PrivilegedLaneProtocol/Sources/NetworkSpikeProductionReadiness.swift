import Foundation

/// Measurement 18: one case's grade for the shipped two-pass readiness on
/// the production path. Pure: the lane collects every fact; times are on
/// the lane's monotonic clock, in microseconds.
///
/// C, the end of the first status sample showing `configured` for the pinned
/// publication, is the conservative boundary: the helper publishes the label
/// after it sets the readiness instant R, so R <= C and nothing earlier can
/// be placed after R. Lookups and packets before C are reported as
/// unassigned and graded neither way.
public enum NetworkSpikeProductionReadiness {
    public static let window: Int64 = 10_000_000
    public static let firstProbeWithin: Int64 = 250_000
    public static let minimumPlacedProbes = 40
    /// Status samples are taken every 10 ms; a larger hole is lost coverage.
    public static let maximumStatusGap: Int64 = 50_000

    /// One `engine.status` sample, already pinned by the lane to the case's
    /// lease, attempt and journaled publication.
    public struct StatusSample: Equatable, Sendable {
        public let start: Int64
        public let end: Int64
        public let configured: Bool
        public init(start: Int64, end: Int64, configured: Bool) { self.start = start; self.end = end; self.configured = configured }
    }

    /// `fixture` is measurement 18's fixture server, `spikeFixture` the older
    /// spike fixture servers, `unknown` a label seen going to more than one
    /// class (the capture keeps counts per label, not per stamp). Every class
    /// counts for exposure alike.
    public enum Destination: String, Equatable, Sendable { case fixture, spikeFixture, other, unknown }

    /// One matching physical question attributed to a probe by its nonce.
    /// `time` is nil when the capture stamp could not be mapped within the
    /// clock track's bound, or when the question is TCP (counted untimed).
    public struct Packet: Equatable, Sendable {
        public let time: ClosedRange<Int64>?
        public let destination: Destination
        public init(time: ClosedRange<Int64>?, destination: Destination) { self.time = time; self.destination = destination }
    }

    public struct Probe: Equatable, Sendable {
        /// Measured start, or the bound of a start the API does not report.
        public let start: ClosedRange<Int64>
        /// The lookup returned the fixture's answer.
        public let succeeded: Bool
        /// The fixture's DNS answerer recorded this probe's nonce.
        public let receipt: Bool
        public let packets: [Packet]
        public init(start: ClosedRange<Int64>, succeeded: Bool, receipt: Bool, packets: [Packet]) {
            self.start = start; self.succeeded = succeeded; self.receipt = receipt; self.packets = packets
        }
    }

    public struct Facts: Equatable, Sendable {
        /// The resolver add's return, when the lane observed it; it only
        /// feeds the informational add-to-configured interval.
        public let added: Int64?
        public let samples: [StatusSample]
        public let probes: [Probe]
        /// A name outside every match domain was seen physically.
        public let unmatchedControlSeen: Bool
        /// The match-domain name with no entry published was seen physically.
        public let unpublishedControlSeen: Bool
        /// Every egress interface captured for the whole case, no drop, no
        /// early stop, no monitored change to an uncaptured path, no monitor
        /// overflow or unreadable message, inventory unchanged.
        public let egressCovered: Bool
        /// The clock track is usable and every marker's mapped stamp fell in
        /// its egress bracket.
        public let clockVerified: Bool
        public let cleanupClean: Bool
        /// The last instant the capture and probes covered.
        public let observedUntil: Int64

        public init(added: Int64?, samples: [StatusSample], probes: [Probe], unmatchedControlSeen: Bool, unpublishedControlSeen: Bool,
                    egressCovered: Bool, clockVerified: Bool, cleanupClean: Bool, observedUntil: Int64) {
            self.added = added; self.samples = samples; self.probes = probes
            self.unmatchedControlSeen = unmatchedControlSeen; self.unpublishedControlSeen = unpublishedControlSeen
            self.egressCovered = egressCovered; self.clockVerified = clockVerified; self.cleanupClean = cleanupClean
            self.observedUntil = observedUntil
        }
    }

    public enum Verdict: String, Equatable, Sendable { case quiet, exposed, inconclusive }

    public enum Shortfall: String, Equatable, Sendable {
        case noReadiness, unorderedSamples, controls, egress, clock, cleanup, shortWindow
        case untimedPacket, latePacket, unplacedExposure, lateFirstProbe, fewProbes, thirds
        /// A pinned sample after C no longer showed configured.
        case readinessLost
        /// Status samples did not cover the window without a hole.
        case statusGap
    }

    public struct Report: Equatable, Sendable {
        public let verdict: Verdict
        /// Every reason the case is not quiet (empty when quiet).
        public let shortfalls: [Shortfall]
        /// Start of the last sample not showing configured before C.
        public let lastNotConfigured: Int64?
        public let configuredAt: Int64?
        /// From the add's return to C.
        public let addToConfigured: Int64?
        /// Fresh post-readiness lookups with a matching physical question.
        public let freshExposed: Int
        /// Matching packets whose interval reaches C or later, by destination.
        public let latePackets: [Destination: Int]
        /// Matching packets wholly after C (exposure whatever their probe).
        public let packetsAfterBoundary: Int
        /// Lookups wholly before C and their matching packets: unassigned.
        public let unassignedLookups: Int
        public let unassignedPackets: Int
        /// Lookups whose possible start straddles C, and how many were exposed.
        public let straddling: Int
        public let straddlingExposed: Int
        /// Successful, receipt-backed probes whose start lies wholly in [C, C + window].
        public let placedProbes: Int
        public let thirdsCovered: [Bool]
    }

    public static func grade(_ facts: Facts) -> Report {
        var shortfalls: [Shortfall] = []
        let ordered = zip(facts.samples, facts.samples.dropFirst()).allSatisfy { $0.end <= $1.start }
            && facts.samples.allSatisfy { $0.start <= $0.end }
        if !ordered { shortfalls.append(.unorderedSamples) }
        guard ordered, let first = facts.samples.firstIndex(where: \.configured) else {
            return empty(ordered ? [.noReadiness] : shortfalls)
        }
        let boundary = facts.samples[first].end
        let lastNot = facts.samples[..<first].last?.start
        let windowEnd = boundary + window
        // Readiness must hold, observed without holes, for the whole window.
        let held = facts.samples[first...].prefix { $0.start <= windowEnd }
        if held.contains(where: { !$0.configured }) { shortfalls.append(.readinessLost) }
        if (held.last?.end ?? boundary) < windowEnd
            || zip(held, held.dropFirst()).contains(where: { $1.start - $0.end > maximumStatusGap }) {
            shortfalls.append(.statusGap)
        }

        var freshExposed = 0, straddling = 0, straddlingExposed = 0, unassignedLookups = 0, unassignedPackets = 0
        var after = 0, untimed = 0, placed = 0
        var late: [Destination: Int] = [:]
        var thirds = [false, false, false]
        var firstPlaced: Int64?
        for probe in facts.probes {
            let exposed = !probe.packets.isEmpty
            for packet in probe.packets {
                // Without a verified clock no packet time places anything.
                guard facts.clockVerified, let time = packet.time else { untimed += 1; continue }
                if time.upperBound >= boundary { late[packet.destination, default: 0] += 1 }
                if time.lowerBound >= boundary { after += 1 } else if time.upperBound < boundary { unassignedPackets += 1 }
            }
            if probe.start.lowerBound >= boundary {
                if exposed { freshExposed += 1 }
                // Early coverage: a successful, receipt-backed probe whose
                // whole possible start lies within the first 250 ms.
                if probe.succeeded, probe.receipt, probe.start.upperBound <= boundary + firstProbeWithin { firstPlaced = probe.start.lowerBound }
                if probe.succeeded, probe.receipt, probe.start.upperBound <= windowEnd {
                    placed += 1
                    for third in 0..<3 {
                        let low = boundary + window * Int64(third) / 3, high = boundary + window * Int64(third + 1) / 3
                        if probe.start.lowerBound >= low, probe.start.upperBound <= high { thirds[third] = true }
                    }
                }
            } else if probe.start.upperBound < boundary {
                unassignedLookups += 1
            } else {
                straddling += 1
                if exposed { straddlingExposed += 1 }
            }
        }
        let exposedCase = freshExposed > 0 || after > 0
        if !(facts.unmatchedControlSeen && facts.unpublishedControlSeen) { shortfalls.append(.controls) }
        if !facts.egressCovered { shortfalls.append(.egress) }
        if !facts.clockVerified { shortfalls.append(.clock) }
        if !facts.cleanupClean { shortfalls.append(.cleanup) }
        if facts.observedUntil < windowEnd { shortfalls.append(.shortWindow) }
        if untimed > 0 { shortfalls.append(.untimedPacket) }
        if late.values.reduce(0, +) > 0 { shortfalls.append(.latePacket) }
        if straddlingExposed > 0 { shortfalls.append(.unplacedExposure) }
        if firstPlaced == nil { shortfalls.append(.lateFirstProbe) }
        if placed < minimumPlacedProbes { shortfalls.append(.fewProbes) }
        if thirds.contains(false) { shortfalls.append(.thirds) }
        let verdict: Verdict = exposedCase ? .exposed : (shortfalls.isEmpty ? .quiet : .inconclusive)
        return Report(verdict: verdict, shortfalls: shortfalls, lastNotConfigured: lastNot, configuredAt: boundary,
                      addToConfigured: facts.added.map { boundary - $0 }, freshExposed: freshExposed, latePackets: late, packetsAfterBoundary: after,
                      unassignedLookups: unassignedLookups, unassignedPackets: unassignedPackets,
                      straddling: straddling, straddlingExposed: straddlingExposed, placedProbes: placed, thirdsCovered: thirds)
    }

    private static func empty(_ shortfalls: [Shortfall]) -> Report {
        Report(verdict: .inconclusive, shortfalls: shortfalls, lastNotConfigured: nil, configuredAt: nil, addToConfigured: nil, freshExposed: 0, latePackets: [:],
               packetsAfterBoundary: 0, unassignedLookups: 0, unassignedPackets: 0, straddling: 0, straddlingExposed: 0,
               placedProbes: 0, thirdsCovered: [false, false, false])
    }
}

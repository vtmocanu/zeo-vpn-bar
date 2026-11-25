import Foundation

/// Measurement 15 (the first answer as a readiness marker), pure grading.
/// Probes reuse measurement 14's record: child-side start and end times on
/// the case clock, receipt-backed answers and exposure. Times are
/// microseconds from the case origin.
public struct NetworkSpikeMarkerFacts: Codable, Equatable, Sendable {
    public let captureValid: Bool
    public let controlsValid: Bool
    public let cleanupClean: Bool
    /// When the store add returned.
    public let addReturnedMicroseconds: Int64?
    /// When A's exact key and rendering were verified after the add.
    public let keyVerifiedMicroseconds: Int64?
    /// When probing stopped (no probe starts after it).
    public let probingEndedMicroseconds: Int64?
    /// The per-lookup deadline: a probe with no end reached it at start plus
    /// this. Nil when unknown, which leaves consecutive answers unproven.
    public let lookupDeadlineMicroseconds: Int64?
    public let probes: [NetworkSpikeReplacementProbe]

    public init(captureValid: Bool, controlsValid: Bool, cleanupClean: Bool, addReturnedMicroseconds: Int64?, keyVerifiedMicroseconds: Int64?,
                probingEndedMicroseconds: Int64?, lookupDeadlineMicroseconds: Int64? = 5_000_000, probes: [NetworkSpikeReplacementProbe]) {
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.cleanupClean = cleanupClean
        self.addReturnedMicroseconds = addReturnedMicroseconds; self.keyVerifiedMicroseconds = keyVerifiedMicroseconds
        self.probingEndedMicroseconds = probingEndedMicroseconds; self.lookupDeadlineMicroseconds = lookupDeadlineMicroseconds
        self.probes = probes
    }

    /// Fresh probes may qualify only when started after both the add returned
    /// and the key and rendering were verified.
    public var gate: Int64? {
        guard let added = addReturnedMicroseconds, let verified = keyVerifiedMicroseconds else { return nil }
        return max(added, verified)
    }

    func qualifies(_ probe: NetworkSpikeReplacementProbe) -> Bool {
        guard let gate, probe.answer == .first, probe.startMicroseconds > gate else { return false }
        return true
    }

    /// Probes started after the gate with their terminal time: the child's
    /// end, or start plus the lookup deadline for one that reached it (nil
    /// when the deadline is unknown), in terminal order.
    var terminals: [(probe: NetworkSpikeReplacementProbe, at: Int64?)] {
        guard let gate else { return [] }
        return probes.filter { $0.startMicroseconds > gate }
            .map { probe in (probe, probe.endMicroseconds ?? lookupDeadlineMicroseconds.map { probe.startMicroseconds + $0 }) }
            .sorted { ($0.at ?? .max, $0.probe.startMicroseconds) < ($1.at ?? .max, $1.probe.startMicroseconds) }
    }

    /// The primary marker: the child completion of the first qualifying answer.
    public var primaryMarker: Int64? {
        terminals.first { $0.probe.endMicroseconds != nil && qualifies($0.probe) }?.probe.endMicroseconds
    }

    /// The secondary marker: the completion of the second of the first two
    /// consecutive qualifying answers in terminal order; any nonqualifying
    /// result in between, a timeout included, breaks the sequence. With an
    /// unknown deadline a timed-out probe has no terminal time, so
    /// consecutiveness is unproven and there is no secondary marker.
    public var secondaryMarker: Int64? {
        let ordered = terminals
        guard ordered.allSatisfy({ $0.at != nil }), ordered.count >= 2 else { return nil }
        for index in 1..<ordered.count where qualifies(ordered[index - 1].probe) && qualifies(ordered[index].probe) {
            return ordered[index].probe.endMicroseconds
        }
        return nil
    }
}

/// Window coverage for one marker, reported beside its result.
public struct NetworkSpikeMarkerWindow: Codable, Equatable, Sendable {
    public let markerMicroseconds: Int64?
    /// The window is a fixed `NetworkSpikeMarker.window` after the marker;
    /// covered when probing continued to its end.
    public let windowCovered: Bool
    public let successfulProbes: Int
    public let thirdsCovered: Int
    public let exposedProbes: Int
}

public enum NetworkSpikeMarker {
    /// The marker must be established within this time after the add.
    public static let deadline: Int64 = 10_000_000
    /// The fixed observation window after the marker.
    public static let window: Int64 = 10_000_000
    public static let minimumProbes = 6

    /// The window evidence after `marker`: probes started in (marker, marker + window].
    public static func window(after marker: Int64?, facts: NetworkSpikeMarkerFacts) -> NetworkSpikeMarkerWindow {
        guard let marker else {
            return .init(markerMicroseconds: nil, windowCovered: false, successfulProbes: 0, thirdsCovered: 0, exposedProbes: 0)
        }
        let end = marker + window
        let inside = facts.probes.filter { $0.startMicroseconds > marker && $0.startMicroseconds <= end }
        // Only receipt-backed answers from the first server count in this first-server-only case.
        let successful = inside.filter { $0.answer == .first }
        let third = window / 3
        let thirds = (0..<3).filter { k in
            let low = marker + Int64(k) * third, high = k == 2 ? end : marker + Int64(k + 1) * third
            return successful.contains { $0.startMicroseconds > low && $0.startMicroseconds <= high }
        }.count
        let covered = (facts.probingEndedMicroseconds ?? .min) >= end
        return .init(markerMicroseconds: marker, windowCovered: covered, successfulProbes: successful.count, thirdsCovered: thirds,
                     exposedProbes: inside.filter(\.exposed).count)
    }

    /// One marker's result. An exposed post-marker probe on valid capture is
    /// exposure whether or not it answered; a quiet result needs the marker
    /// within the deadline, a covered window, six successful probes with one
    /// in each third, and valid capture, controls and cleanup.
    public static func grade(_ facts: NetworkSpikeMarkerFacts, marker: Int64?) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        let evidence = window(after: marker, facts: facts)
        if facts.captureValid, evidence.exposedProbes > 0 { return (.markerExposed, .observed) }
        guard facts.captureValid, facts.controlsValid, facts.cleanupClean, let marker, let added = facts.addReturnedMicroseconds,
              marker - added <= deadline, evidence.windowCovered, evidence.successfulProbes >= minimumProbes, evidence.thirdsCovered == 3
        else { return (.markerInconclusive, .inconclusive) }
        return (.markerQuiet, .observed)
    }
}

/// Measurement 15's separately reported, never graded, observations.
public struct NetworkSpikeMarkerReport: Codable, Equatable, Sendable {
    /// Probes started at or before the primary marker with a matching physical question.
    public let preMarkerExposedProbes: Int
    /// Matching physical UDP packets captured after the primary marker from
    /// probes started at or before it; nil when no marker.
    public let lateUDPEmissions: Int?
    /// The per-probe packet time buffer filled: late counts are partial.
    public let packetTimesPartial: Bool
    /// TCP questions carry no time: late TCP emissions are never placed.
    public let lateTCPTimingUnavailable: Bool
    /// First and last observed matching UDP packet times relative to the add
    /// returning; they do not bound any publication window.
    public let firstObservedExposure: Int64?
    public let lastObservedExposure: Int64?
    /// A probe's child interval spanned the add.
    public let addSpanned: Bool

    /// `udpTimes[i]` holds probe i's matching physical UDP packet times (case clock).
    public static func compute(_ facts: NetworkSpikeMarkerFacts, addBeganMicroseconds: Int64?, udpTimes: [[Int64]], timesPartial: Bool,
                               tcpMatched: Bool) -> Self {
        let marker = facts.primaryMarker
        let pre: [Int] = facts.probes.indices.filter { index in
            guard let marker else { return true }
            return facts.probes[index].startMicroseconds <= marker
        }
        var late: Int?
        if let marker {
            late = pre.reduce(0) { total, index in total + (index < udpTimes.count ? udpTimes[index].filter { $0 > marker }.count : 0) }
        }
        let all = udpTimes.flatMap { $0 }
        // A probe spans the add only with a measured child interval covering it.
        let spanned = addBeganMicroseconds.flatMap { began in
            facts.addReturnedMicroseconds.map { returned in
                facts.probes.contains { probe in
                    guard let end = probe.endMicroseconds else { return false }
                    return probe.startMicroseconds < began && end > returned
                }
            }
        } ?? false
        // Offsets relative to the add are unavailable without its return time.
        let reference = facts.addReturnedMicroseconds
        return .init(preMarkerExposedProbes: pre.filter { facts.probes[$0].exposed }.count, lateUDPEmissions: late,
                     packetTimesPartial: timesPartial, lateTCPTimingUnavailable: tcpMatched,
                     firstObservedExposure: reference.flatMap { r in all.min().map { $0 - r } },
                     lastObservedExposure: reference.flatMap { r in all.max().map { $0 - r } },
                     addSpanned: spanned)
    }
}

import Foundation

/// Measurement 18: maps capture timestamps (wall time) onto the lane's
/// monotonic clock through clock samples read throughout the capture, and
/// refuses any mapping it cannot bound. Pure; every reading is passed in.
///
/// The case assumes the wall clock moves with the monotonic clock. The track
/// checks that assumption between every two consecutive samples instead of
/// trusting it: a step, reversal or slew above `maximumStep`, or a gap above
/// `maximumGap`, makes the whole track unusable, and so does a sample whose
/// own read took longer than `maximumBound`.
public struct NetworkSpikeClockTrack: Equatable, Sendable {
    /// One wall-clock read bracketed by two monotonic reads, in microseconds.
    public struct Sample: Equatable, Sendable {
        public let monotonicBefore: Int64
        public let wall: Int64
        public let monotonicAfter: Int64
        public init(monotonicBefore: Int64, wall: Int64, monotonicAfter: Int64) {
            self.monotonicBefore = monotonicBefore; self.wall = wall; self.monotonicAfter = monotonicAfter
        }

        /// Nil when the read is backwards or the arithmetic would overflow.
        var width: Int64? {
            guard monotonicAfter >= monotonicBefore else { return nil }
            return checked(monotonicAfter, minus: monotonicBefore)
        }
        /// Wall minus the monotonic midpoint of the read; nil on overflow.
        var offset: Int64? {
            guard let width else { return nil }
            let (midpoint, overflow) = monotonicBefore.addingReportingOverflow(width / 2)
            return overflow ? nil : checked(wall, minus: midpoint)
        }
    }

    public enum Problem: String, Error, Equatable, Sendable {
        /// Fewer than two samples: nothing spans a packet.
        case tooFewSamples
        /// A sample read backwards on either clock, or overlaps the previous one.
        case notIncreasing
        /// Consecutive samples further apart than `maximumGap`.
        case gap
        /// The wall-minus-monotonic offset moved more than `maximumStep`
        /// between consecutive samples (a step, reversal or slew).
        case step
        /// A sample's own read was wider than `maximumBound`.
        case wideSample
        /// The wall time lies before the first sample or after the last.
        case outsideSpan
        /// This stamp's mapping bound is above `maximumBound`.
        case unbounded
        /// A reading so far out of range that the arithmetic would overflow.
        case overflow
    }

    /// Sampling interval the lane uses; `maximumGap` allows for scheduling.
    public static let interval: Int64 = 100_000
    public static let maximumGap: Int64 = 250_000
    public static let maximumStep: Int64 = 1_000
    public static let maximumBound: Int64 = 1_000

    public let samples: [Sample]
    /// Nil when every check passed.
    public let problem: Problem?

    public init(samples: [Sample]) {
        self.samples = samples
        problem = Self.check(samples)
    }

    static func check(_ samples: [Sample]) -> Problem? {
        guard samples.count >= 2 else { return .tooFewSamples }
        for sample in samples {
            guard sample.monotonicBefore <= sample.monotonicAfter else { return .notIncreasing }
            guard let width = sample.width, sample.offset != nil else { return .overflow }
            guard width <= maximumBound else { return .wideSample }
        }
        for (previous, next) in zip(samples, samples.dropFirst()) {
            guard next.monotonicBefore >= previous.monotonicAfter, next.wall > previous.wall else { return .notIncreasing }
            guard let gap = checked(next.monotonicBefore, minus: previous.monotonicAfter),
                  let change = distance(next.offset, previous.offset) else { return .overflow }
            guard gap <= maximumGap else { return .gap }
            guard change <= maximumStep else { return .step }
        }
        return nil
    }

    /// The monotonic interval a wall timestamp maps to: the estimate through
    /// the sample at or before it, widened on both sides by the wider of the
    /// two neighbouring reads plus the offset change between them. A bound
    /// above `maximumBound` is refused.
    public func monotonic(ofWall wall: Int64) -> Result<ClosedRange<Int64>, Problem> {
        if let problem { return .failure(problem) }
        guard let first = samples.first, let last = samples.last, wall >= first.wall, wall <= last.wall else {
            return .failure(.outsideSpan)
        }
        // The last sample at or before the stamp, and the one after it (the
        // same sample when the stamp falls on the last one).
        var low = 0, high = samples.count - 1
        while low < high {
            let middle = (low + high + 1) / 2
            if samples[middle].wall <= wall { low = middle } else { high = middle - 1 }
        }
        let before = samples[low], after = samples[min(low + 1, samples.count - 1)]
        // The track's own check proved every width, offset and change below
        // is representable and small; overflow is still refused, not trapped.
        guard let beforeWidth = before.width, let afterWidth = after.width, let beforeOffset = before.offset,
              let change = distance(after.offset, beforeOffset) else { return .failure(.overflow) }
        let bound = max(beforeWidth, afterWidth) + change
        guard bound <= Self.maximumBound else { return .failure(.unbounded) }
        guard let estimate = checked(wall, minus: beforeOffset), let low = checked(estimate, minus: bound),
              case (let high, false) = estimate.addingReportingOverflow(bound) else { return .failure(.overflow) }
        return .success(low...high)
    }
}

private func checked(_ value: Int64, minus other: Int64) -> Int64? {
    let (result, overflow) = value.subtractingReportingOverflow(other)
    return overflow ? nil : result
}

/// |a - b|, nil when either is nil or the difference overflows.
private func distance(_ a: Int64?, _ b: Int64?) -> Int64? {
    guard let a, let b, let difference = checked(a, minus: b), difference != .min else { return nil }
    return difference < 0 ? -difference : difference
}

import Foundation

/// The DNS configured checkpoint's reasons, mirrored for transport: the
/// protocol package cannot see the helper's checkpoint type.
public struct NetworkSpikeBoundaryReasons: OptionSet, Codable, Hashable, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }
    public static let keyMissing = Self(rawValue: 1 << 0)
    public static let keyChanged = Self(rawValue: 1 << 1)
    public static let notRendered = Self(rawValue: 1 << 2)
    public static let serverRouteElsewhere = Self(rawValue: 1 << 3)
    public static let guardMissing = Self(rawValue: 1 << 4)
    public static let guardChanged = Self(rawValue: 1 << 5)
    public static let unreadable = Self(rawValue: 1 << 6)
    public static let all: Self = [.keyMissing, .keyChanged, .notRendered, .serverRouteElsewhere, .guardMissing, .guardChanged, .unreadable]
}

/// One evaluation of the offline checkpoint, timed on the case clock.
public struct NetworkSpikeBoundaryPoll: Codable, Equatable, Sendable {
    public enum Outcome: Codable, Equatable, Sendable {
        case configured
        case notConfigured(NetworkSpikeBoundaryReasons)
        /// The worker could not gather the evidence (a read failed or timed out).
        case failed
    }
    public let startMicroseconds: Int64
    public let endMicroseconds: Int64
    public let outcome: Outcome

    public init(startMicroseconds: Int64, endMicroseconds: Int64, outcome: Outcome) throws {
        if case .notConfigured(let reasons) = outcome, reasons.isEmpty || !NetworkSpikeBoundaryReasons.all.isSuperset(of: reasons) {
            throw NetworkSpikeValidationError.count
        }
        guard startMicroseconds <= endMicroseconds, NetworkSpikeMarkerLimits.nonnegative(startMicroseconds),
              NetworkSpikeMarkerLimits.nonnegative(endMicroseconds) else { throw NetworkSpikeValidationError.count }
        self.startMicroseconds = startMicroseconds; self.endMicroseconds = endMicroseconds; self.outcome = outcome
    }

    private enum CodingKeys: String, CodingKey { case startMicroseconds, endMicroseconds, outcome }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(startMicroseconds: c.decode(Int64.self, forKey: .startMicroseconds), endMicroseconds: c.decode(Int64.self, forKey: .endMicroseconds),
                      outcome: c.decode(Outcome.self, forKey: .outcome))
    }

    public var configured: Bool { outcome == .configured }
}

/// Measurement 16 (the DNS configured checkpoint as the readiness boundary),
/// pure grading. Probes are measurement 14's record; polls are the
/// checkpoint's evaluations in start order. Times are microseconds from the
/// case origin.
public struct NetworkSpikeBoundaryFacts: Codable, Equatable, Sendable {
    public let captureValid: Bool
    public let controlsValid: Bool
    public let cleanupClean: Bool
    public let addBeganMicroseconds: Int64?
    public let addReturnedMicroseconds: Int64?
    /// Measurement 15's own verification (exact key, rendering and guard),
    /// made independently of the checkpoint; it gates measurement 15's
    /// first-answer marker, reported for comparison only.
    public let keyVerifiedMicroseconds: Int64?
    /// When probing stopped (no probe starts after it).
    public let probingEndedMicroseconds: Int64?
    /// In the order the worker made them.
    public let polls: [NetworkSpikeBoundaryPoll]
    public let probes: [NetworkSpikeReplacementProbe]

    public init(captureValid: Bool, controlsValid: Bool, cleanupClean: Bool, addBeganMicroseconds: Int64?, addReturnedMicroseconds: Int64?,
                keyVerifiedMicroseconds: Int64? = nil, probingEndedMicroseconds: Int64?, polls: [NetworkSpikeBoundaryPoll],
                probes: [NetworkSpikeReplacementProbe]) throws {
        // Every time within measurement 15's bounds, so grading and report arithmetic cannot overflow.
        let times = [addBeganMicroseconds, addReturnedMicroseconds, keyVerifiedMicroseconds, probingEndedMicroseconds]
            + probes.flatMap { [$0.startMicroseconds, $0.endMicroseconds, $0.latestStartMicroseconds] }
        guard times.allSatisfy(NetworkSpikeMarkerLimits.nonnegative), probes.allSatisfy(\.wellFormed) else {
            throw NetworkSpikeValidationError.count
        }
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.cleanupClean = cleanupClean
        self.addBeganMicroseconds = addBeganMicroseconds; self.addReturnedMicroseconds = addReturnedMicroseconds
        self.keyVerifiedMicroseconds = keyVerifiedMicroseconds
        self.probingEndedMicroseconds = probingEndedMicroseconds; self.polls = polls; self.probes = probes
    }

    private enum CodingKeys: String, CodingKey {
        case captureValid, controlsValid, cleanupClean, addBeganMicroseconds, addReturnedMicroseconds, keyVerifiedMicroseconds,
             probingEndedMicroseconds, polls, probes
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(captureValid: c.decode(Bool.self, forKey: .captureValid), controlsValid: c.decode(Bool.self, forKey: .controlsValid),
                      cleanupClean: c.decode(Bool.self, forKey: .cleanupClean),
                      addBeganMicroseconds: c.decodeIfPresent(Int64.self, forKey: .addBeganMicroseconds),
                      addReturnedMicroseconds: c.decodeIfPresent(Int64.self, forKey: .addReturnedMicroseconds),
                      keyVerifiedMicroseconds: c.decodeIfPresent(Int64.self, forKey: .keyVerifiedMicroseconds),
                      probingEndedMicroseconds: c.decodeIfPresent(Int64.self, forKey: .probingEndedMicroseconds),
                      polls: c.decode([NetworkSpikeBoundaryPoll].self, forKey: .polls),
                      probes: c.decode([NetworkSpikeReplacementProbe].self, forKey: .probes))
    }

    /// One poll in flight: each poll starts at or after the previous one ended.
    public var sequential: Bool {
        zip(polls.dropFirst(), polls).allSatisfy { $0.startMicroseconds >= $1.endMicroseconds }
    }

    /// Polls that started after the add returned, in the order made.
    var afterAdd: [NetworkSpikeBoundaryPoll] {
        guard let added = addReturnedMicroseconds else { return [] }
        return polls.filter { $0.startMicroseconds >= added }
    }

    /// The primary boundary: the end of the first configured poll after the add.
    public var primaryBoundary: Int64? { afterAdd.first(where: \.configured)?.endMicroseconds }

    /// The secondary boundary: the end of the second of the first two
    /// consecutive configured polls after the add.
    public var secondaryBoundary: Int64? {
        let polls = afterAdd
        guard polls.count >= 2 else { return nil }
        return (1..<polls.count).first { polls[$0 - 1].configured && polls[$0].configured }.map { polls[$0].endMicroseconds }
    }

    /// Measurement 17's separated two-pass rule over the polls after the add.
    /// A run starts at a configured poll (its anchor) and breaks at a poll
    /// that is not configured (not configured or failed), or at a gap
    /// between consecutive poll starts above `NetworkSpikeBoundary.runGapTolerance`;
    /// a configured poll that breaks a run on a gap anchors the next one.
    /// Readiness is the end of the first configured poll in an unbroken run
    /// that starts at least `NetworkSpikeBoundary.separation` after the
    /// anchor ended, and only within `NetworkSpikeBoundary.deadline` of the
    /// add: no poll ending later counts, so a late confirmation is no readiness.
    public var readiness: NetworkSpikeReadiness {
        var anchor: NetworkSpikeBoundaryPoll?, previous: NetworkSpikeBoundaryPoll?, resets = 0
        for poll in afterAdd {
            defer { previous = poll }
            // `afterAdd` is empty without the add's return.
            if let added = addReturnedMicroseconds, poll.endMicroseconds - added > NetworkSpikeBoundary.deadline { break }
            if anchor != nil, !poll.configured
                || previous.map({ poll.startMicroseconds - $0.startMicroseconds > NetworkSpikeBoundary.runGapTolerance }) ?? false {
                anchor = nil; resets += 1
            }
            guard poll.configured else { continue }
            guard let first = anchor else { anchor = poll; continue }
            if poll.startMicroseconds - first.endMicroseconds >= NetworkSpikeBoundary.separation {
                return .init(anchor: first.endMicroseconds, boundary: poll.endMicroseconds, resets: resets)
            }
        }
        return .init(anchor: anchor?.endMicroseconds, boundary: nil, resets: resets)
    }

    /// The probe evidence in measurement 15's form, for its window rules.
    var probeFacts: NetworkSpikeMarkerFacts {
        .init(captureValid: captureValid, controlsValid: controlsValid, cleanupClean: cleanupClean, addReturnedMicroseconds: addReturnedMicroseconds,
              keyVerifiedMicroseconds: nil, probingEndedMicroseconds: probingEndedMicroseconds, probes: probes)
    }

    public func withCleanup(_ verified: Bool) -> Self {
        // The times were validated when these facts were made.
        try! .init(captureValid: captureValid, controlsValid: controlsValid, cleanupClean: cleanupClean && verified,
              addBeganMicroseconds: addBeganMicroseconds, addReturnedMicroseconds: addReturnedMicroseconds,
              keyVerifiedMicroseconds: keyVerifiedMicroseconds, probingEndedMicroseconds: probingEndedMicroseconds, polls: polls, probes: probes)
    }
}

/// Measurement 17's readiness state over a poll trace.
public struct NetworkSpikeReadiness: Codable, Equatable, Sendable {
    /// The end of the current run's anchor, or of the confirmed run's; nil outside a run.
    public let anchor: Int64?
    /// The confirming poll's end; nil until a run is confirmed.
    public let boundary: Int64?
    /// Runs broken before readiness.
    public let resets: Int
}

/// How a case's graded boundaries are chosen.
public enum NetworkSpikeBoundaryRule: Equatable, Sendable {
    /// Measurement 16: the first configured poll, and the second of the first two consecutive configured polls.
    case consecutive
    /// Measurement 17: the first configured poll, and the separated two-pass readiness rule.
    case separated
}

/// One probe's matching physical questions by destination: one of the
/// fixture's server addresses, or any other address (not necessarily the
/// system resolver; the address itself is never reported).
public struct NetworkSpikeBoundaryDestinations: Codable, Equatable, Sendable {
    public let udpFixture: UInt32
    public let udpOther: UInt32
    public let tcpFixture: UInt32
    public let tcpOther: UInt32
    public init(udpFixture: UInt32 = 0, udpOther: UInt32 = 0, tcpFixture: UInt32 = 0, tcpOther: UInt32 = 0) {
        self.udpFixture = udpFixture; self.udpOther = udpOther; self.tcpFixture = tcpFixture; self.tcpOther = tcpOther
    }
}

/// Destination totals over a group of probes. At most `NetworkSpikeBoundaryLimits.probes`
/// rows of `UInt32` counts, so `Int` sums cannot overflow.
public struct NetworkSpikeBoundaryDestinationTotals: Codable, Equatable, Sendable {
    public let probes: Int
    public let udpFixture: Int
    public let udpOther: Int
    public let tcpFixture: Int
    public let tcpOther: Int

    static func sum(_ rows: [NetworkSpikeBoundaryDestinations]) -> Self {
        .init(probes: rows.count, udpFixture: rows.reduce(0) { $0 + Int($1.udpFixture) }, udpOther: rows.reduce(0) { $0 + Int($1.udpOther) },
              tcpFixture: rows.reduce(0) { $0 + Int($1.tcpFixture) }, tcpOther: rows.reduce(0) { $0 + Int($1.tcpOther) })
    }
}

/// Follow-up polls across one boundary's window.
public struct NetworkSpikeBoundaryHold: Codable, Equatable, Sendable {
    /// Polls started in (boundary, boundary + window], plus the first one at or after the window's end.
    public let followUps: Int
    /// Follow-ups that were not configured (not configured or failed).
    public let lapses: Int
    /// A configured poll started at or after the window's end.
    public let endChecked: Bool
    /// The largest gap between consecutive poll starts from the boundary
    /// poll through the end check, or the end check's own duration if
    /// larger; nil without an end check.
    public let maximumGapMicroseconds: Int64?
    /// The trace had one poll in flight, in order.
    public let sequential: Bool

    /// The checkpoint held across the window.
    public var held: Bool {
        sequential && lapses == 0 && endChecked && (maximumGapMicroseconds.map { $0 <= NetworkSpikeBoundary.maximumPollGap } ?? false)
    }
}

/// One boundary's window evidence: measurement 15's probe coverage plus the checkpoint hold.
public struct NetworkSpikeBoundaryWindow: Codable, Equatable, Sendable {
    public let probes: NetworkSpikeMarkerWindow
    public let hold: NetworkSpikeBoundaryHold
}

public enum NetworkSpikeBoundary {
    /// The checkpoint must first pass within this time after the add returns.
    public static let deadline: Int64 = 10_000_000
    /// The fixed observation window after a boundary.
    public static let window: Int64 = 10_000_000
    /// Poll starts are at least this far apart before the primary boundary, and `followUpSpacing` after it.
    public static let pollSpacing: Int64 = 50_000
    public static let followUpSpacing: Int64 = 250_000
    /// A larger gap between follow-up poll starts leaves the window unobserved: no quiet result.
    public static let maximumPollGap: Int64 = 1_000_000
    /// Measurement 17: the confirming poll starts at least this long after its run's anchor ended.
    public static let separation: Int64 = 100_000
    /// Measurement 17: a larger gap between consecutive poll starts breaks a run.
    public static let runGapTolerance: Int64 = 250_000

    public static func hold(after boundary: Int64?, facts: NetworkSpikeBoundaryFacts) -> NetworkSpikeBoundaryHold {
        let sequential = facts.sequential
        guard let boundary, sequential else {
            return .init(followUps: 0, lapses: 0, endChecked: false, maximumGapMicroseconds: nil, sequential: sequential)
        }
        let end = boundary + window
        let polls = facts.afterAdd
        // The boundary poll is the one that ends at the boundary; follow-ups start after it.
        guard let anchor = polls.lastIndex(where: { $0.endMicroseconds <= boundary }) else {
            return .init(followUps: 0, lapses: 0, endChecked: false, maximumGapMicroseconds: nil, sequential: true)
        }
        let later = polls[(anchor + 1)...]
        let inside = later.filter { $0.startMicroseconds <= end }
        let closing = later.first { $0.startMicroseconds >= end }
        let followUps = inside + (closing.map { closing in inside.contains(closing) ? [] : [closing] } ?? [])
        let starts = [polls[anchor].startMicroseconds] + followUps.map(\.startMicroseconds)
        // A stalled end check is caught only by its own duration: no poll follows it.
        let gaps = zip(starts.dropFirst(), starts).map { $0 - $1 } + (closing.map { [$0.endMicroseconds - $0.startMicroseconds] } ?? [])
        return .init(followUps: followUps.count, lapses: followUps.filter { !$0.configured }.count,
                     endChecked: closing?.configured ?? false, maximumGapMicroseconds: closing == nil ? nil : gaps.max(), sequential: true)
    }

    /// Measurement 17's readiness result: `grade` on the readiness boundary,
    /// and quiet also needs a measured probe start between the passes and
    /// one just after readiness. Exposure stands without them.
    public static func gradeReadiness(_ facts: NetworkSpikeBoundaryFacts, report: NetworkSpikeReadinessReport)
        -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        let graded = grade(facts, boundary: facts.readiness.boundary)
        return graded.0 == .configuredQuiet && !report.earlyCovered ? (.configuredInconclusive, .inconclusive) : graded
    }

    public static func window(after boundary: Int64?, facts: NetworkSpikeBoundaryFacts) -> NetworkSpikeBoundaryWindow {
        .init(probes: NetworkSpikeMarker.window(after: boundary, facts: facts.probeFacts), hold: hold(after: boundary, facts: facts))
    }

    /// One boundary's result. On valid capture an exposed probe started in
    /// the window is exposure, whatever the checkpoint did. A quiet result
    /// needs the boundary within the deadline, measurement 15's probe
    /// coverage, the checkpoint held across the window, no exposed probe of
    /// unknown placement that may lie in it, and valid capture, controls and cleanup.
    public static func grade(_ facts: NetworkSpikeBoundaryFacts, boundary: Int64?) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        let evidence = window(after: boundary, facts: facts)
        if facts.captureValid, evidence.probes.exposedProbes > 0 { return (.configuredExposed, .observed) }
        guard facts.captureValid, facts.controlsValid, facts.cleanupClean, let boundary, let added = facts.addReturnedMicroseconds,
              boundary - added <= deadline, evidence.probes.windowCovered, evidence.probes.successfulProbes >= NetworkSpikeMarker.minimumProbes,
              evidence.probes.thirdsCovered == 3, evidence.probes.unplacedExposedProbes == 0, evidence.hold.held
        else { return (.configuredInconclusive, .inconclusive) }
        return (.configuredQuiet, .observed)
    }
}

/// Measurement 16's separately reported, never graded, observations.
public struct NetworkSpikeBoundaryReport: Codable, Equatable, Sendable {
    /// Primary boundary minus the add's return.
    public let addToBoundary: Int64?
    /// Polls after the add up to and including the boundary poll (all of them without a boundary).
    public let pollsToBoundary: Int
    /// Every reason seen before the boundary; failed polls counted apart.
    public let reasonsBeforeBoundary: NetworkSpikeBoundaryReasons
    public let failedPollsBeforeBoundary: Int
    /// Gaps between consecutive poll starts, before and after the primary boundary.
    public let gapsBefore: NetworkSpikeMarkerGaps
    public let gapsAfter: NetworkSpikeMarkerGaps
    /// A probe's measured child interval bracketed the add: start <= add
    /// began <= add returned < end. Otherwise the add transition is unsampled.
    public let addSampled: Bool
    /// The bracketing probe had a matching physical question.
    public let addSampleExposed: Bool
    /// Measurement 15's own primary marker (gated by its own verification)
    /// minus the boundary; negative when that answer came first. Nil without
    /// that verification, the marker or the boundary.
    public let boundaryToFirstAnswer: Int64?
    /// Pre-boundary exposure, late emissions and observed exposure times,
    /// computed as measurement 15's report with the boundary as its marker.
    public let exposure: NetworkSpikeMarkerReport

    public static func compute(_ facts: NetworkSpikeBoundaryFacts, udpTimes: [[Int64]], lastUDPTimes: [Int64?] = [], timesPartial: Bool,
                               tcpMatched: Bool) -> Self {
        let boundary = facts.primaryBoundary
        let polls = facts.afterAdd
        let upTo = boundary.map { boundary in polls.filter { $0.endMicroseconds <= boundary } } ?? polls
        let before = upTo.filter { !$0.configured }
        let reasons = before.reduce(into: NetworkSpikeBoundaryReasons()) { total, poll in
            if case .notConfigured(let reasons) = poll.outcome { total.formUnion(reasons) }
        }
        let starts: ([NetworkSpikeBoundaryPoll]) -> [NetworkSpikeReplacementProbe] = { polls in
            polls.map { .init(startMicroseconds: $0.startMicroseconds, endMicroseconds: nil, succeeded: false, answeredBy: nil, exposed: false) }
        }
        let bracket = facts.addBeganMicroseconds.flatMap { began in
            facts.addReturnedMicroseconds.flatMap { returned in
                facts.probes.first { probe in
                    guard probe.startMeasured, let end = probe.endMicroseconds else { return false }
                    return probe.startMicroseconds <= began && began <= returned && returned < end
                }
            }
        }
        let markerFacts = NetworkSpikeMarkerFacts(
            captureValid: facts.captureValid, controlsValid: facts.controlsValid, cleanupClean: facts.cleanupClean,
            addReturnedMicroseconds: facts.addReturnedMicroseconds, keyVerifiedMicroseconds: facts.keyVerifiedMicroseconds,
            probingEndedMicroseconds: facts.probingEndedMicroseconds, probes: facts.probes)
        return .init(addToBoundary: boundary.flatMap { b in facts.addReturnedMicroseconds.map { b - $0 } },
                     pollsToBoundary: upTo.count, reasonsBeforeBoundary: reasons,
                     failedPollsBeforeBoundary: before.filter { $0.outcome == .failed }.count,
                     gapsBefore: .compute(starts(upTo)), gapsAfter: .compute(starts(Array(polls.dropFirst(upTo.count)))),
                     addSampled: bracket != nil, addSampleExposed: bracket?.exposed ?? false,
                     boundaryToFirstAnswer: boundary.flatMap { b in markerFacts.primaryMarker.map { $0 - b } },
                     exposure: .compute(facts.probeFacts, marker: boundary, addBeganMicroseconds: facts.addBeganMicroseconds, udpTimes: udpTimes,
                                        lastUDPTimes: lastUDPTimes, timesPartial: timesPartial, tcpMatched: tcpMatched))
    }
}

/// Measurement 17's separately reported, never graded, observations around readiness.
public struct NetworkSpikeReadinessReport: Codable, Equatable, Sendable {
    /// The confirmed run's anchor end, the readiness boundary and the runs broken before it.
    public let readiness: NetworkSpikeReadiness
    /// Readiness minus the add's return, the anchor and the primary boundary.
    public let addToReadiness: Int64?
    public let anchorToReadiness: Int64?
    public let primaryToReadiness: Int64?
    /// Lookups that certainly began in (anchor, readiness], and how many of them were exposed.
    public let probesBetween: Int
    public let exposedBetween: Int
    /// Lookups that certainly began in (readiness, readiness + `NetworkSpikeBoundary.followUpSpacing`], and how many were exposed.
    public let probesJustAfter: Int
    public let exposedJustAfter: Int
    /// Both intervals had such a lookup; without it a quiet readiness verdict is inconclusive.
    public let earlyCovered: Bool
    /// Matching physical questions by destination, over probes whose start
    /// certainly lies at or before the primary boundary, in (primary,
    /// readiness], and after readiness; probes whose possible start straddles a boundary, or is unbounded, are
    /// totalled apart. Without a boundary its later groups are empty.
    public let destinationsBeforePrimary: NetworkSpikeBoundaryDestinationTotals
    public let destinationsPrimaryToReadiness: NetworkSpikeBoundaryDestinationTotals
    public let destinationsAfterReadiness: NetworkSpikeBoundaryDestinationTotals
    public let destinationsUnplaced: NetworkSpikeBoundaryDestinationTotals
    /// Measurement 15's exposure report with readiness as its marker: late
    /// UDP packets from probes started at or before readiness, apart from
    /// exposure on probes started after it, and observed exposure times.
    public let exposure: NetworkSpikeMarkerReport

    public static func compute(_ facts: NetworkSpikeBoundaryFacts, destinations: [NetworkSpikeBoundaryDestinations], udpTimes: [[Int64]],
                               lastUDPTimes: [Int64?] = [], timesPartial: Bool, tcpMatched: Bool) -> Self {
        let readiness = facts.readiness
        let ready = readiness.boundary, primary = facts.primaryBoundary
        // A lookup certainly began in the interval: a measured start, or a bounded,
        // receipt-backed answer. A child bounded only by its stop may never have looked up.
        func starts(after lower: Int64?, through upper: Int64?) -> [NetworkSpikeReplacementProbe] {
            guard let lower, let upper else { return [] }
            return facts.probes.filter { ($0.startMeasured || $0.boundedAnswer != nil) && $0.started(after: lower, through: upper) }
        }
        let between = starts(after: readiness.anchor, through: ready)
        let justAfter = starts(after: ready, through: ready.map { $0 + NetworkSpikeBoundary.followUpSpacing })
        var before: [NetworkSpikeBoundaryDestinations] = [], middle: [NetworkSpikeBoundaryDestinations] = []
        var after: [NetworkSpikeBoundaryDestinations] = [], unplaced: [NetworkSpikeBoundaryDestinations] = []
        for (probe, row) in zip(facts.probes, destinations) {
            // A start's latest possible time: itself when measured, else its observed bound.
            let start = probe.startMicroseconds
            guard let latest = probe.startMeasured ? start : probe.latestStartMicroseconds else { unplaced.append(row); continue }
            if primary.map({ latest <= $0 }) ?? true { before.append(row) }
            else if primary.map({ start <= $0 }) ?? true { unplaced.append(row) }
            else if ready.map({ latest <= $0 }) ?? true { middle.append(row) }
            else if ready.map({ start <= $0 }) ?? true { unplaced.append(row) }
            else { after.append(row) }
        }
        let added = facts.addReturnedMicroseconds
        return .init(readiness: readiness, addToReadiness: ready.flatMap { r in added.map { r - $0 } },
                     anchorToReadiness: ready.flatMap { r in readiness.anchor.map { r - $0 } },
                     primaryToReadiness: ready.flatMap { r in primary.map { r - $0 } },
                     probesBetween: between.count, exposedBetween: between.filter(\.exposed).count,
                     probesJustAfter: justAfter.count, exposedJustAfter: justAfter.filter(\.exposed).count,
                     earlyCovered: !between.isEmpty && !justAfter.isEmpty,
                     destinationsBeforePrimary: .sum(before), destinationsPrimaryToReadiness: .sum(middle),
                     destinationsAfterReadiness: .sum(after), destinationsUnplaced: .sum(unplaced),
                     exposure: .compute(facts.probeFacts, marker: ready, addBeganMicroseconds: facts.addBeganMicroseconds, udpTimes: udpTimes,
                                        lastUDPTimes: lastUDPTimes, timesPartial: timesPartial, tcpMatched: tcpMatched))
    }
}

/// Measurement 16's bounds: measurement 15's probe, responder and capture
/// bounds, plus the poll trace. Before the boundary at most one poll per
/// 50 ms for 10 s (200); after it one per 250 ms through the secondary
/// window and its end check, with headroom.
public enum NetworkSpikeBoundaryLimits {
    public static let probes = NetworkSpikeMarkerLimits.probes
    public static let polls = 320
}

/// Chunk 0's header: the facts without polls or probes, and how many of
/// each follow across the chunks.
public struct NetworkSpikeBoundaryContextHeader: Codable, Equatable, Sendable {
    public let facts: NetworkSpikeBoundaryFacts
    /// Some probe had more matching UDP packets than its row holds.
    public let timesPartial: Bool
    /// A TCP question matched a probe name (never placed in time).
    public let tcpMatched: Bool
    public let probeCount: Int
    public let pollCount: Int

    public init(facts: NetworkSpikeBoundaryFacts, timesPartial: Bool, tcpMatched: Bool, probeCount: Int, pollCount: Int) throws {
        guard facts.polls.isEmpty, facts.probes.isEmpty, (0...NetworkSpikeBoundaryLimits.probes).contains(probeCount),
              (0...NetworkSpikeBoundaryLimits.polls).contains(pollCount) else { throw NetworkSpikeValidationError.count }
        self.facts = facts; self.timesPartial = timesPartial; self.tcpMatched = tcpMatched; self.probeCount = probeCount; self.pollCount = pollCount
    }

    private enum CodingKeys: String, CodingKey { case facts, timesPartial, tcpMatched, probeCount, pollCount }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(facts: c.decode(NetworkSpikeBoundaryFacts.self, forKey: .facts), timesPartial: c.decode(Bool.self, forKey: .timesPartial),
                      tcpMatched: c.decode(Bool.self, forKey: .tcpMatched), probeCount: c.decode(Int.self, forKey: .probeCount),
                      pollCount: c.decode(Int.self, forKey: .pollCount))
    }
}

/// One frame-sized chunk of a boundary case's context. Probe-row chunks
/// come first, then poll chunks; each holds one kind only, every chunk of a
/// kind but its last is full, and the header rides on chunk 0. Each probe
/// row has its destination counts beside it, in the same order.
public struct NetworkSpikeBoundaryContext: Codable, Equatable, Sendable {
    /// Fewer rows than measurement 15's chunks: each carries its destination counts too.
    public static let maximumRows = 20
    public static let maximumPolls = 64
    public let chunk: Int
    public let chunks: Int
    public let rows: [NetworkSpikeMarkerProbeRow]
    public let destinations: [NetworkSpikeBoundaryDestinations]
    public let polls: [NetworkSpikeBoundaryPoll]
    public let header: NetworkSpikeBoundaryContextHeader?

    static func rowChunks(_ probes: Int) -> Int { (probes + maximumRows - 1) / maximumRows }
    static func pollChunks(_ polls: Int) -> Int { (polls + maximumPolls - 1) / maximumPolls }
    public static func chunkCount(probes: Int, polls: Int) -> Int { max(1, rowChunks(probes) + pollChunks(polls)) }

    public init(chunk: Int, chunks: Int, rows: [NetworkSpikeMarkerProbeRow], destinations: [NetworkSpikeBoundaryDestinations],
                polls: [NetworkSpikeBoundaryPoll], header: NetworkSpikeBoundaryContextHeader?) throws {
        let limit = Self.chunkCount(probes: NetworkSpikeBoundaryLimits.probes, polls: NetworkSpikeBoundaryLimits.polls)
        guard (1...limit).contains(chunks), (0..<chunks).contains(chunk), rows.count <= Self.maximumRows, polls.count <= Self.maximumPolls,
              destinations.count == rows.count, rows.isEmpty || polls.isEmpty, (header != nil) == (chunk == 0) else {
            throw NetworkSpikeValidationError.count
        }
        self.chunk = chunk; self.chunks = chunks; self.rows = rows; self.destinations = destinations; self.polls = polls; self.header = header
    }

    private enum CodingKeys: String, CodingKey { case chunk, chunks, rows, destinations, polls, header }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(chunk: c.decode(Int.self, forKey: .chunk), chunks: c.decode(Int.self, forKey: .chunks),
                      rows: c.decode([NetworkSpikeMarkerProbeRow].self, forKey: .rows),
                      destinations: c.decode([NetworkSpikeBoundaryDestinations].self, forKey: .destinations),
                      polls: c.decode([NetworkSpikeBoundaryPoll].self, forKey: .polls),
                      header: c.decodeIfPresent(NetworkSpikeBoundaryContextHeader.self, forKey: .header))
    }

    /// Splits a case's facts, per-probe times and destinations, and poll trace into chunks.
    /// `udpTimes[i]` and `destinations[i]` belong to probe i; a probe with more than
    /// `NetworkSpikeMarkerProbeRow.maximumTimes` keeps its earliest and its
    /// latest, and marks the context partial.
    public static func chunked(_ facts: NetworkSpikeBoundaryFacts, udpTimes: [[Int64]], destinations: [NetworkSpikeBoundaryDestinations],
                               timesPartial: Bool, tcpMatched: Bool) throws -> [Self] {
        guard udpTimes.count == facts.probes.count, destinations.count == facts.probes.count else { throw NetworkSpikeValidationError.count }
        var partial = timesPartial
        let rows = try zip(facts.probes, udpTimes).map { probe, times in
            let sorted = times.sorted()
            if sorted.count > NetworkSpikeMarkerProbeRow.maximumTimes { partial = true }
            return try NetworkSpikeMarkerProbeRow(probe: probe, udpTimes: Array(sorted.prefix(NetworkSpikeMarkerProbeRow.maximumTimes)),
                                                  lastUDPTime: sorted.last)
        }
        let bare = try NetworkSpikeBoundaryFacts(captureValid: facts.captureValid, controlsValid: facts.controlsValid, cleanupClean: facts.cleanupClean,
            addBeganMicroseconds: facts.addBeganMicroseconds, addReturnedMicroseconds: facts.addReturnedMicroseconds,
            keyVerifiedMicroseconds: facts.keyVerifiedMicroseconds, probingEndedMicroseconds: facts.probingEndedMicroseconds, polls: [], probes: [])
        let header = try NetworkSpikeBoundaryContextHeader(facts: bare, timesPartial: partial, tcpMatched: tcpMatched, probeCount: rows.count,
                                                           pollCount: facts.polls.count)
        let rowChunks = rowChunks(rows.count), count = chunkCount(probes: rows.count, polls: facts.polls.count)
        return try (0..<count).map { index in
            let range = index < rowChunks ? (index * maximumRows)..<min((index + 1) * maximumRows, rows.count) : 0..<0
            let p = index - rowChunks
            let pollSlice = p >= 0 && p * maximumPolls < facts.polls.count
                ? Array(facts.polls[(p * maximumPolls)..<min((p + 1) * maximumPolls, facts.polls.count)]) : []
            return try .init(chunk: index, chunks: count, rows: Array(rows[range]), destinations: Array(destinations[range]), polls: pollSlice,
                             header: index == 0 ? header : nil)
        }
    }
}

/// The supervisor's reassembly of one case's boundary chunks: once each, in
/// order, with exactly the kinds and counts the header implies; anything
/// else is refused and the case's context stays unavailable.
public struct NetworkSpikeBoundaryAssembly: Equatable, Sendable {
    public struct Result: Equatable, Sendable {
        public let facts: NetworkSpikeBoundaryFacts
        public let udpTimes: [[Int64]]
        public let lastUDPTimes: [Int64?]
        public let destinations: [NetworkSpikeBoundaryDestinations]
        public let timesPartial: Bool
        public let tcpMatched: Bool
    }
    private var header: NetworkSpikeBoundaryContextHeader?
    private var rows: [NetworkSpikeMarkerProbeRow] = []
    private var destinations: [NetworkSpikeBoundaryDestinations] = []
    private var polls: [NetworkSpikeBoundaryPoll] = []
    private var next = 0
    public private(set) var result: Result?

    public init() {}

    public mutating func accept(_ context: NetworkSpikeBoundaryContext) throws {
        guard result == nil, context.chunk == next else { throw NetworkSpikeValidationError.count }
        if context.chunk == 0 { header = context.header }
        guard let header, context.chunks == NetworkSpikeBoundaryContext.chunkCount(probes: header.probeCount, polls: header.pollCount)
        else { throw NetworkSpikeValidationError.count }
        let rowChunks = NetworkSpikeBoundaryContext.rowChunks(header.probeCount)
        let expectedRows = context.chunk < rowChunks ? min(NetworkSpikeBoundaryContext.maximumRows, header.probeCount - rows.count) : 0
        let expectedPolls = context.chunk < rowChunks ? 0 : min(NetworkSpikeBoundaryContext.maximumPolls, header.pollCount - polls.count)
        guard context.rows.count == expectedRows, context.polls.count == expectedPolls else { throw NetworkSpikeValidationError.count }
        rows += context.rows
        destinations += context.destinations
        polls += context.polls
        next += 1
        guard next == context.chunks else { return }
        let f = header.facts
        result = .init(facts: try .init(captureValid: f.captureValid, controlsValid: f.controlsValid, cleanupClean: f.cleanupClean,
                                        addBeganMicroseconds: f.addBeganMicroseconds, addReturnedMicroseconds: f.addReturnedMicroseconds,
                                        keyVerifiedMicroseconds: f.keyVerifiedMicroseconds, probingEndedMicroseconds: f.probingEndedMicroseconds,
                                        polls: polls, probes: rows.map(\.probe)),
                       udpTimes: rows.map(\.udpTimes), lastUDPTimes: rows.map(\.lastUDPTime), destinations: destinations,
                       timesPartial: header.timesPartial,
                       tcpMatched: header.tcpMatched)
    }
}

/// One case's graded results, with the ungraded reports, computed only
/// after supervisor cleanup's outcome is known: the primary boundary always,
/// then measurement 16's secondary or measurement 17's readiness boundary.
public struct NetworkSpikeBoundarySummary: Codable, Equatable, Sendable {
    public struct Graded: Codable, Equatable, Sendable {
        public let observation: NetworkSpikeObservation
        public let disposition: NetworkSpikeDisposition
        public let boundaryMicroseconds: Int64?
        public let window: NetworkSpikeBoundaryWindow
    }
    public let primary: Graded
    public let secondary: Graded?
    public let readiness: Graded?
    public let report: NetworkSpikeBoundaryReport
    public let readinessReport: NetworkSpikeReadinessReport?
    public let probeGaps: NetworkSpikeMarkerGaps
    public let probeCount: Int
    public let pollCount: Int

    public static func compute(_ result: NetworkSpikeBoundaryAssembly.Result, cleanupVerified: Bool, rule: NetworkSpikeBoundaryRule) -> Self {
        let facts = result.facts.withCleanup(cleanupVerified)
        func graded(_ boundary: Int64?) -> Graded {
            let (observation, disposition) = NetworkSpikeBoundary.grade(facts, boundary: boundary)
            return .init(observation: observation, disposition: disposition, boundaryMicroseconds: boundary,
                         window: NetworkSpikeBoundary.window(after: boundary, facts: facts))
        }
        let report = NetworkSpikeBoundaryReport.compute(facts, udpTimes: result.udpTimes, lastUDPTimes: result.lastUDPTimes,
                                                        timesPartial: result.timesPartial, tcpMatched: result.tcpMatched)
        let separated = rule == .separated
        let readinessReport = separated ? NetworkSpikeReadinessReport.compute(facts, destinations: result.destinations, udpTimes: result.udpTimes,
                                                                              lastUDPTimes: result.lastUDPTimes, timesPartial: result.timesPartial,
                                                                              tcpMatched: result.tcpMatched) : nil
        let readiness = readinessReport.map { report -> Graded in
            let boundary = facts.readiness.boundary
            let (observation, disposition) = NetworkSpikeBoundary.gradeReadiness(facts, report: report)
            return .init(observation: observation, disposition: disposition, boundaryMicroseconds: boundary,
                         window: NetworkSpikeBoundary.window(after: boundary, facts: facts))
        }
        return .init(primary: graded(facts.primaryBoundary), secondary: separated ? nil : graded(facts.secondaryBoundary),
                     readiness: readiness, report: report, readinessReport: readinessReport,
                     probeGaps: .compute(facts.probes), probeCount: facts.probes.count, pollCount: facts.polls.count)
    }
}

public struct NetworkSpikeBoundaryContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "boundaryContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeBoundaryContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeBoundaryContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

public struct NetworkSpikeBoundarySummaryRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "boundarySummary"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let cleanupVerified: Bool
    public let summary: NetworkSpikeBoundarySummary
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, cleanupVerified: Bool, summary: NetworkSpikeBoundarySummary) {
        self.caseID = caseID; self.method = method; self.cleanupVerified = cleanupVerified; self.summary = summary
    }
}

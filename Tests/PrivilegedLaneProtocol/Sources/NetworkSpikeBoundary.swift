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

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
    public let probes: [NetworkSpikeReplacementProbe]

    public init(captureValid: Bool, controlsValid: Bool, cleanupClean: Bool, addReturnedMicroseconds: Int64?, keyVerifiedMicroseconds: Int64?,
                probingEndedMicroseconds: Int64?, probes: [NetworkSpikeReplacementProbe]) {
        self.captureValid = captureValid; self.controlsValid = controlsValid; self.cleanupClean = cleanupClean
        self.addReturnedMicroseconds = addReturnedMicroseconds; self.keyVerifiedMicroseconds = keyVerifiedMicroseconds
        self.probingEndedMicroseconds = probingEndedMicroseconds; self.probes = probes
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

    /// Probes that started, or may have started, after the gate, with their
    /// terminal time: the child's end, or for one without an end its
    /// confirmed stop (nil when unknown), in terminal order.
    var terminals: [(probe: NetworkSpikeReplacementProbe, at: Int64?)] {
        guard let gate else { return [] }
        return probes.filter { probe in
            probe.startMeasured ? probe.startMicroseconds > gate : (probe.latestStartMicroseconds ?? .max) > gate
        }
            .map { probe in (probe, probe.endMicroseconds ?? probe.latestStartMicroseconds) }
            .sorted { ($0.at ?? .max, $0.probe.startMicroseconds) < ($1.at ?? .max, $1.probe.startMicroseconds) }
    }

    /// The probe definitely started at or before `time`: a measured start,
    /// or an unmeasured one whose observed upper bound is not after it.
    func startedBy(_ probe: NetworkSpikeReplacementProbe, _ time: Int64) -> Bool {
        probe.startMeasured ? probe.startMicroseconds <= time : (probe.latestStartMicroseconds.map { $0 <= time } ?? false)
    }

    /// The primary marker: the child completion of the first qualifying answer.
    public var primaryMarker: Int64? {
        terminals.first { $0.probe.endMicroseconds != nil && qualifies($0.probe) }?.probe.endMicroseconds
    }

    /// The secondary marker: the completion of the second of the first two
    /// consecutive qualifying answers in terminal order; any nonqualifying
    /// result in between, a timeout included, breaks the sequence. A probe
    /// without an end or a confirmed stop has no terminal time, so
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
    /// Exposed probes placed in the window: a measured start inside it, or a
    /// scheduler lower bound whose whole possible start range lies inside it.
    public let exposedProbes: Int
    /// Exposed probes whose start is only bounded and may, but need not, lie
    /// in the window: timing unknown, which prevents a quiet result.
    public let unplacedExposedProbes: Int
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
            return .init(markerMicroseconds: nil, windowCovered: false, successfulProbes: 0, thirdsCovered: 0, exposedProbes: 0,
                         unplacedExposedProbes: 0)
        }
        let end = marker + window
        let inside = facts.probes.filter { $0.startMeasured && $0.startMicroseconds > marker && $0.startMicroseconds <= end }
        // An unmeasured start lies between the scheduler's start and the child's confirmed
        // stop or completion; without that observation it is unbounded above.
        var placed = 0, unplaced = 0
        for probe in facts.probes where !probe.startMeasured && probe.exposed {
            let lower = probe.startMicroseconds
            let upper = probe.latestStartMicroseconds
            if lower > marker, let upper, upper <= end { placed += 1 } else if lower <= end && (upper ?? .max) > marker { unplaced += 1 }
        }
        // Only receipt-backed answers from the first server count in this
        // first-server-only case; an unmeasured start counts only where its
        // whole bounded range lies in the window, or in the third.
        let successful = facts.probes.filter { probe in
            (probe.startMeasured ? probe.answer : probe.boundedAnswer) == .first && probe.started(after: marker, through: end)
        }
        let third = window / 3
        let thirds = (0..<3).filter { k in
            let low = marker + Int64(k) * third, high = k == 2 ? end : marker + Int64(k + 1) * third
            return successful.contains { $0.started(after: low, through: high) }
        }.count
        let covered = (facts.probingEndedMicroseconds ?? .min) >= end
        return .init(markerMicroseconds: marker, windowCovered: covered, successfulProbes: successful.count, thirdsCovered: thirds,
                     exposedProbes: inside.filter(\.exposed).count + placed, unplacedExposedProbes: unplaced)
    }

    /// One marker's result. An exposed post-marker probe on valid capture is
    /// exposure whether or not it answered; a quiet result needs the marker
    /// within the deadline, a covered window, six successful probes with one
    /// in each third, no exposed probe of unknown placement that may lie in
    /// the window, and valid capture, controls and cleanup.
    public static func grade(_ facts: NetworkSpikeMarkerFacts, marker: Int64?) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        let evidence = window(after: marker, facts: facts)
        if facts.captureValid, evidence.exposedProbes > 0 { return (.markerExposed, .observed) }
        guard facts.captureValid, facts.controlsValid, facts.cleanupClean, let marker, let added = facts.addReturnedMicroseconds,
              marker - added <= deadline, evidence.windowCovered, evidence.successfulProbes >= minimumProbes, evidence.thirdsCovered == 3,
              evidence.unplacedExposedProbes == 0
        else { return (.markerInconclusive, .inconclusive) }
        return (.markerQuiet, .observed)
    }
}

/// Measurement 15's separately reported, never graded, observations.
public struct NetworkSpikeMarkerReport: Codable, Equatable, Sendable {
    /// Probes definitely started at or before the primary marker with a
    /// matching physical question.
    public let preMarkerExposedProbes: Int
    /// Exposed probes with an unmeasured start that may lie on either side
    /// of the primary marker: neither pre-marker nor fresh.
    public let unplacedExposedProbes: Int
    /// Matching physical UDP packets captured after the primary marker from
    /// probes definitely started at or before it; nil when no marker.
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

    /// `udpTimes[i]` holds probe i's matching physical UDP packet times (case
    /// clock), possibly only its earliest; `lastUDPTimes[i]`, when given, is
    /// probe i's latest observed packet time, kept even when `udpTimes` is partial.
    public static func compute(_ facts: NetworkSpikeMarkerFacts, addBeganMicroseconds: Int64?, udpTimes: [[Int64]], lastUDPTimes: [Int64?] = [],
                               timesPartial: Bool, tcpMatched: Bool) -> Self {
        compute(facts, marker: facts.primaryMarker, addBeganMicroseconds: addBeganMicroseconds, udpTimes: udpTimes, lastUDPTimes: lastUDPTimes,
                timesPartial: timesPartial, tcpMatched: tcpMatched)
    }

    /// The same report around any marker, such as measurement 16's checkpoint boundary.
    public static func compute(_ facts: NetworkSpikeMarkerFacts, marker: Int64?, addBeganMicroseconds: Int64?, udpTimes: [[Int64]],
                               lastUDPTimes: [Int64?] = [], timesPartial: Bool, tcpMatched: Bool) -> Self {
        let pre: [Int] = facts.probes.indices.filter { index in
            guard let marker else { return true }
            return facts.startedBy(facts.probes[index], marker)
        }
        // Unmeasured starts whose range straddles the marker: placed on neither side.
        let unplaced = marker.map { marker in
            facts.probes.filter { probe in
                probe.exposed && !probe.startMeasured && probe.startMicroseconds <= marker && !facts.startedBy(probe, marker)
            }.count
        } ?? 0
        var late: Int?
        if let marker {
            late = pre.reduce(0) { total, index in total + (index < udpTimes.count ? udpTimes[index].filter { $0 > marker }.count : 0) }
        }
        let all = udpTimes.flatMap { $0 }
        let latest = (all + lastUDPTimes.compactMap { $0 }).max()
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
        return .init(preMarkerExposedProbes: pre.filter { facts.probes[$0].exposed }.count, unplacedExposedProbes: unplaced,
                     lateUDPEmissions: late,
                     packetTimesPartial: timesPartial, lateTCPTimingUnavailable: tcpMatched,
                     firstObservedExposure: reference.flatMap { r in all.min().map { $0 - r } },
                     lastObservedExposure: reference.flatMap { r in latest.map { $0 - r } },
                     addSpanned: spanned)
    }
}

/// Measurement 15's bounds, larger than measurement 14's defaults so the
/// marker deadline, window and lookup tail fit: about 100 probes at the
/// 250 ms cadence, each armed at the responder and tracked by the capture,
/// plus readiness and control names.
public enum NetworkSpikeMarkerLimits {
    public static let probes = 100
    public static let armed = 128
    public static let trackedNonces = 160
    /// Every transported time lies within ±this (about 11.6 days), so sums
    /// and differences used in grading cannot overflow.
    public static let maximumMicroseconds: Int64 = 1_000_000_000_000

    static func nonnegative(_ time: Int64?) -> Bool { time.map { (0...maximumMicroseconds).contains($0) } ?? true }
    static func bounded(_ time: Int64) -> Bool { (-maximumMicroseconds...maximumMicroseconds).contains(time) }
}

/// One probe for transport, with its earliest matching physical UDP packet
/// times on the case clock (at most `maximumTimes`; more set the context's
/// partial flag) and its latest observed one, kept even when the earliest
/// are partial. Every time is bounded by `NetworkSpikeMarkerLimits`.
public struct NetworkSpikeMarkerProbeRow: Codable, Equatable, Sendable {
    public static let maximumTimes = 4
    public let probe: NetworkSpikeReplacementProbe
    public let udpTimes: [Int64]
    /// Present exactly when `udpTimes` is not empty, and not before any of them.
    public let lastUDPTime: Int64?

    public init(probe: NetworkSpikeReplacementProbe, udpTimes: [Int64], lastUDPTime: Int64?) throws {
        guard udpTimes.count <= Self.maximumTimes, probe.wellFormed, NetworkSpikeMarkerLimits.nonnegative(probe.startMicroseconds),
              NetworkSpikeMarkerLimits.nonnegative(probe.endMicroseconds), NetworkSpikeMarkerLimits.nonnegative(probe.latestStartMicroseconds),
              udpTimes.allSatisfy(NetworkSpikeMarkerLimits.bounded),
              (lastUDPTime == nil) == udpTimes.isEmpty,
              lastUDPTime.map({ last in NetworkSpikeMarkerLimits.bounded(last) && udpTimes.allSatisfy { $0 <= last } }) ?? true else {
            throw NetworkSpikeValidationError.count
        }
        self.probe = probe; self.udpTimes = udpTimes; self.lastUDPTime = lastUDPTime
    }

    private enum CodingKeys: String, CodingKey { case probe, udpTimes, lastUDPTime }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(probe: c.decode(NetworkSpikeReplacementProbe.self, forKey: .probe), udpTimes: c.decode([Int64].self, forKey: .udpTimes),
                      lastUDPTime: c.decodeIfPresent(Int64.self, forKey: .lastUDPTime))
    }
}

/// Chunk 0's header: the facts without their probes, the add's start, and
/// how many probe rows follow across the chunks.
public struct NetworkSpikeMarkerContextHeader: Codable, Equatable, Sendable {
    public let facts: NetworkSpikeMarkerFacts
    public let addBeganMicroseconds: Int64?
    /// Some probe had more matching UDP packets than its row holds.
    public let timesPartial: Bool
    /// A TCP question matched a probe name (never placed in time).
    public let tcpMatched: Bool
    public let probeCount: Int

    public init(facts: NetworkSpikeMarkerFacts, addBeganMicroseconds: Int64?, timesPartial: Bool, tcpMatched: Bool, probeCount: Int) throws {
        let times = [facts.addReturnedMicroseconds, facts.keyVerifiedMicroseconds, facts.probingEndedMicroseconds, addBeganMicroseconds]
        guard facts.probes.isEmpty, (0...NetworkSpikeMarkerLimits.probes).contains(probeCount), times.allSatisfy(NetworkSpikeMarkerLimits.nonnegative) else {
            throw NetworkSpikeValidationError.count
        }
        self.facts = facts; self.addBeganMicroseconds = addBeganMicroseconds
        self.timesPartial = timesPartial; self.tcpMatched = tcpMatched; self.probeCount = probeCount
    }

    private enum CodingKeys: String, CodingKey { case facts, addBeganMicroseconds, timesPartial, tcpMatched, probeCount }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(facts: c.decode(NetworkSpikeMarkerFacts.self, forKey: .facts),
                      addBeganMicroseconds: c.decodeIfPresent(Int64.self, forKey: .addBeganMicroseconds),
                      timesPartial: c.decode(Bool.self, forKey: .timesPartial), tcpMatched: c.decode(Bool.self, forKey: .tcpMatched),
                      probeCount: c.decode(Int.self, forKey: .probeCount))
    }
}

/// One frame-sized chunk of a marker case's context; the header rides on
/// chunk 0. Rows are contiguous: chunk k holds rows from `offset`, and every
/// chunk but the last is full.
public struct NetworkSpikeMarkerContext: Codable, Equatable, Sendable {
    public static let maximumRows = 24
    public let chunk: Int
    public let chunks: Int
    public let offset: Int
    public let rows: [NetworkSpikeMarkerProbeRow]
    public let header: NetworkSpikeMarkerContextHeader?

    public static func chunkCount(probes: Int) -> Int { max(1, (probes + maximumRows - 1) / maximumRows) }

    public init(chunk: Int, chunks: Int, offset: Int, rows: [NetworkSpikeMarkerProbeRow], header: NetworkSpikeMarkerContextHeader?) throws {
        let limit = Self.chunkCount(probes: NetworkSpikeMarkerLimits.probes)
        guard (1...limit).contains(chunks), (0..<chunks).contains(chunk), rows.count <= Self.maximumRows,
              offset == chunk * Self.maximumRows, (header != nil) == (chunk == 0) else {
            throw NetworkSpikeValidationError.count
        }
        self.chunk = chunk; self.chunks = chunks; self.offset = offset; self.rows = rows; self.header = header
    }

    private enum CodingKeys: String, CodingKey { case chunk, chunks, offset, rows, header }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(chunk: c.decode(Int.self, forKey: .chunk), chunks: c.decode(Int.self, forKey: .chunks),
                      offset: c.decode(Int.self, forKey: .offset), rows: c.decode([NetworkSpikeMarkerProbeRow].self, forKey: .rows),
                      header: c.decodeIfPresent(NetworkSpikeMarkerContextHeader.self, forKey: .header))
    }

    /// Splits a case's facts and per-probe times into chunks. `udpTimes[i]`
    /// holds probe i's times; a probe with more than `maximumTimes` keeps
    /// its earliest and its latest, and marks the context partial.
    public static func chunked(_ facts: NetworkSpikeMarkerFacts, addBeganMicroseconds: Int64?, udpTimes: [[Int64]], timesPartial: Bool,
                               tcpMatched: Bool) throws -> [Self] {
        guard udpTimes.count == facts.probes.count else { throw NetworkSpikeValidationError.count }
        var partial = timesPartial
        let rows = try zip(facts.probes, udpTimes).map { probe, times in
            let sorted = times.sorted()
            if sorted.count > NetworkSpikeMarkerProbeRow.maximumTimes { partial = true }
            return try NetworkSpikeMarkerProbeRow(probe: probe, udpTimes: Array(sorted.prefix(NetworkSpikeMarkerProbeRow.maximumTimes)),
                                                  lastUDPTime: sorted.last)
        }
        let bare = NetworkSpikeMarkerFacts(captureValid: facts.captureValid, controlsValid: facts.controlsValid, cleanupClean: facts.cleanupClean,
            addReturnedMicroseconds: facts.addReturnedMicroseconds, keyVerifiedMicroseconds: facts.keyVerifiedMicroseconds,
            probingEndedMicroseconds: facts.probingEndedMicroseconds, probes: [])
        let header = try NetworkSpikeMarkerContextHeader(facts: bare, addBeganMicroseconds: addBeganMicroseconds, timesPartial: partial,
                                                         tcpMatched: tcpMatched, probeCount: rows.count)
        let count = chunkCount(probes: rows.count)
        return try (0..<count).map { index in
            let low = index * maximumRows
            return try .init(chunk: index, chunks: count, offset: low, rows: Array(rows[low..<min(low + maximumRows, rows.count)]),
                             header: index == 0 ? header : nil)
        }
    }
}

/// The supervisor's reassembly of one case's marker chunks. Chunks must
/// arrive once each, in order, with the counts the header implies; anything
/// else is refused and the case's context stays unavailable.
public struct NetworkSpikeMarkerAssembly: Equatable, Sendable {
    public struct Result: Equatable, Sendable {
        public let facts: NetworkSpikeMarkerFacts
        public let addBeganMicroseconds: Int64?
        public let udpTimes: [[Int64]]
        public let lastUDPTimes: [Int64?]
        public let timesPartial: Bool
        public let tcpMatched: Bool
    }
    private var header: NetworkSpikeMarkerContextHeader?
    private var rows: [NetworkSpikeMarkerProbeRow] = []
    private var next = 0
    public private(set) var result: Result?

    public init() {}

    public mutating func accept(_ context: NetworkSpikeMarkerContext) throws {
        guard result == nil, context.chunk == next else { throw NetworkSpikeValidationError.count }
        if context.chunk == 0 { header = context.header }
        guard let header, context.chunks == NetworkSpikeMarkerContext.chunkCount(probes: header.probeCount),
              context.offset == rows.count,
              context.rows.count == min(NetworkSpikeMarkerContext.maximumRows, header.probeCount - rows.count) else {
            throw NetworkSpikeValidationError.count
        }
        rows += context.rows
        next += 1
        guard next == context.chunks else { return }
        let f = header.facts
        result = .init(facts: .init(captureValid: f.captureValid, controlsValid: f.controlsValid, cleanupClean: f.cleanupClean,
                                    addReturnedMicroseconds: f.addReturnedMicroseconds, keyVerifiedMicroseconds: f.keyVerifiedMicroseconds,
                                    probingEndedMicroseconds: f.probingEndedMicroseconds,
                                    probes: rows.map(\.probe)),
                       addBeganMicroseconds: header.addBeganMicroseconds, udpTimes: rows.map(\.udpTimes), lastUDPTimes: rows.map(\.lastUDPTime),
                       timesPartial: header.timesPartial, tcpMatched: header.tcpMatched)
    }
}

extension NetworkSpikeMarkerFacts {
    /// The facts with cleanup also requiring supervisor cleanup's verification.
    public func withCleanup(_ verified: Bool) -> Self {
        .init(captureValid: captureValid, controlsValid: controlsValid, cleanupClean: cleanupClean && verified,
              addReturnedMicroseconds: addReturnedMicroseconds, keyVerifiedMicroseconds: keyVerifiedMicroseconds,
              probingEndedMicroseconds: probingEndedMicroseconds, probes: probes)
    }
}

/// The actual gaps between consecutive probe starts, reported, never graded.
public struct NetworkSpikeMarkerGaps: Codable, Equatable, Sendable {
    public let count: Int
    public let minimum: Int64?
    public let median: Int64?
    public let maximum: Int64?

    public static func compute(_ probes: [NetworkSpikeReplacementProbe]) -> Self {
        let starts = probes.map(\.startMicroseconds).sorted()
        let gaps = zip(starts.dropFirst(), starts).map { $0 - $1 }.sorted()
        return .init(count: gaps.count, minimum: gaps.first, median: gaps.isEmpty ? nil : gaps[gaps.count / 2], maximum: gaps.last)
    }
}

/// One case's graded result for both markers, with the ungraded report,
/// computed only after supervisor cleanup's outcome is known.
public struct NetworkSpikeMarkerSummary: Codable, Equatable, Sendable {
    public struct Graded: Codable, Equatable, Sendable {
        public let observation: NetworkSpikeObservation
        public let disposition: NetworkSpikeDisposition
        public let window: NetworkSpikeMarkerWindow
    }
    public let primary: Graded
    public let secondary: Graded
    public let report: NetworkSpikeMarkerReport
    public let gaps: NetworkSpikeMarkerGaps
    public let probeCount: Int

    public static func compute(_ result: NetworkSpikeMarkerAssembly.Result, cleanupVerified: Bool) -> Self {
        let facts = result.facts.withCleanup(cleanupVerified)
        func graded(_ marker: Int64?) -> Graded {
            let (observation, disposition) = NetworkSpikeMarker.grade(facts, marker: marker)
            return .init(observation: observation, disposition: disposition, window: NetworkSpikeMarker.window(after: marker, facts: facts))
        }
        let report = NetworkSpikeMarkerReport.compute(facts, addBeganMicroseconds: result.addBeganMicroseconds, udpTimes: result.udpTimes,
                                                      lastUDPTimes: result.lastUDPTimes, timesPartial: result.timesPartial,
                                                      tcpMatched: result.tcpMatched)
        return .init(primary: graded(facts.primaryMarker), secondary: graded(facts.secondaryMarker), report: report,
                     gaps: .compute(facts.probes), probeCount: facts.probes.count)
    }
}

public struct NetworkSpikeMarkerContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "markerContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeMarkerContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeMarkerContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

public struct NetworkSpikeMarkerSummaryRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "markerSummary"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let cleanupVerified: Bool
    public let summary: NetworkSpikeMarkerSummary
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, cleanupVerified: Bool, summary: NetworkSpikeMarkerSummary) {
        self.caseID = caseID; self.method = method; self.cleanupVerified = cleanupVerified; self.summary = summary
    }
}

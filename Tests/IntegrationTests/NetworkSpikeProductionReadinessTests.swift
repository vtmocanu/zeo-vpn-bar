import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 18's grade over synthetic facts. Microseconds throughout.
private typealias Grade = NetworkSpikeProductionReadiness

private let added: Int64 = 1_000_000
/// Samples every 10 ms, each 8 ms long; configured from the one that starts
/// 180 ms after the add, so C is its end.
private let boundary: Int64 = 1_188_000

/// Through the whole window after C.
private func samples(configuredFrom start: Int64 = 1_180_000, until end: Int64 = 1_188_000 + 10_010_000) -> [Grade.StatusSample] {
    stride(from: added, to: end, by: 10_000).map { Grade.StatusSample(start: $0, end: $0 + 8_000, configured: $0 >= start) }
}

/// One successful, receipt-backed probe every 200 ms from 100 ms after C to
/// the end of the window: 50 placed probes across all three thirds.
private func quietProbes() -> [Grade.Probe] {
    stride(from: boundary + 100_000, to: boundary + Grade.window - 50_000, by: 200_000).map {
        Grade.Probe(start: $0...($0 + 1_000), succeeded: true, receipt: true, packets: [])
    }
}

private func facts(samples: [Grade.StatusSample] = samples(), probes: [Grade.Probe] = quietProbes(), unmatched: Bool = true,
                   unpublished: Bool = true, egress: Bool = true, clock: Bool = true, cleanup: Bool = true,
                   until: Int64 = boundary + Grade.window) -> Grade.Facts {
    .init(added: added, samples: samples, probes: probes, unmatchedControlSeen: unmatched, unpublishedControlSeen: unpublished,
          egressCovered: egress, clockVerified: clock, cleanupClean: cleanup, observedUntil: until)
}

private func probe(at start: Int64, width: Int64 = 1_000, packets: [Grade.Packet] = []) -> Grade.Probe {
    .init(start: start...(start + width), succeeded: true, receipt: true, packets: packets)
}

struct NetworkSpikeProductionReadinessTests {
    @Test("a covered, controlled case with no matching packet at or after C is quiet; C and L come from the samples")
    func quiet() {
        let report = Grade.grade(facts())
        #expect(report.verdict == .quiet && report.shortfalls.isEmpty)
        #expect(report.configuredAt == boundary && report.lastNotConfigured == boundary - 18_000 && report.addToConfigured == 188_000)
        #expect(report.placedProbes == 50 && report.thirdsCovered == [true, true, true])
    }

    @Test("an unobserved add only leaves the informational interval empty")
    func addUnobserved() {
        let base = facts()
        let report = Grade.grade(.init(added: nil, samples: base.samples, probes: base.probes, unmatchedControlSeen: true,
            unpublishedControlSeen: true, egressCovered: true, clockVerified: true, cleanupClean: true, observedUntil: base.observedUntil))
        #expect(report.verdict == .quiet && report.addToConfigured == nil && report.configuredAt == boundary)
    }

    @Test("lookups and packets wholly before C are unassigned and grade neither way")
    func unassigned() {
        let early = probe(at: added + 20_000, packets: [.init(time: (added + 30_000)...(added + 30_400), destination: .other)])
        let report = Grade.grade(facts(probes: [early] + quietProbes()))
        #expect(report.verdict == .quiet && report.unassignedLookups == 1 && report.unassignedPackets == 1)
    }

    @Test("a fresh post-readiness lookup with any matching question is exposed, timed or not")
    func freshExposure() {
        let leaked = probe(at: boundary + 300_000, packets: [.init(time: nil, destination: .other)])
        let report = Grade.grade(facts(probes: quietProbes() + [leaked]))
        #expect(report.verdict == .exposed && report.freshExposed == 1)
        // Exposure stands even when other evidence is missing.
        #expect(Grade.grade(facts(probes: [leaked], egress: false, clock: false)).verdict == .exposed)
    }

    @Test("without a verified clock a packet time places nothing: no packet-only exposure, and the case is inconclusive")
    func unverifiedClock() {
        let straddler = probe(at: boundary - 5_000, width: 10_000,
                              packets: [.init(time: (boundary + 2_000)...(boundary + 2_400), destination: .other)])
        let report = Grade.grade(facts(probes: quietProbes() + [straddler], clock: false))
        #expect(report.verdict == .inconclusive && report.packetsAfterBoundary == 0)
        #expect(report.shortfalls == [.clock, .untimedPacket, .unplacedExposure])
    }

    @Test("readiness must stay observed: a later drop or a hole in the status samples keeps the case from quiet")
    func readinessHeld() {
        let dropped = samples().map { Grade.StatusSample(start: $0.start, end: $0.end, configured: $0.configured && $0.start != 5_000_000) }
        #expect(Grade.grade(facts(samples: dropped)).shortfalls == [.readinessLost])
        let holed = samples().filter { !(3_000_000..<3_100_000).contains($0.start) }
        #expect(Grade.grade(facts(samples: holed)).shortfalls == [.statusGap])
        let short = samples(until: boundary + 5_000_000)
        #expect(Grade.grade(facts(samples: short)).shortfalls == [.statusGap])
    }

    @Test("the window's end may fall in an ordinary pause: the first sample past it closes the window under the same limit")
    func closingEdge() {
        let end = boundary + Grade.window
        /// C at `boundary`, then a sample every 10 ms, the last one ending
        /// 5 ms before the window does; then one starting `pause` later.
        func closed(pause: Int64?, configured: Bool = true) -> Grade.Report {
            var all = [Grade.StatusSample(start: boundary - 8_000, end: boundary, configured: true)]
            all += stride(from: boundary + 7_000, to: end - 5_000, by: 10_000).map { .init(start: $0, end: $0 + 8_000, configured: true) }
            #expect(all.last?.end == end - 5_000)
            if let pause { all.append(.init(start: end - 5_000 + pause, end: end - 4_000 + pause, configured: configured)) }
            return Grade.grade(facts(samples: all))
        }
        let ordinary = closed(pause: 12_000)
        #expect(ordinary.verdict == .quiet && ordinary.shortfalls.isEmpty)
        #expect(ordinary.coverage?.closingOffset == 8_000 && ordinary.coverage?.pauses.overLimit == 0)
        #expect(closed(pause: Grade.maximumStatusGap).shortfalls.isEmpty)
        let late = closed(pause: Grade.maximumStatusGap + 1)
        #expect(late.shortfalls == [.statusGap] && late.coverage?.pauses == .init([
            Grade.StatusSample(start: 0, end: 0, configured: true),
            Grade.StatusSample(start: Grade.maximumStatusGap + 1, end: Grade.maximumStatusGap + 1, configured: true),
        ]))
        // No sample past the end: the tail is unobserved, however short.
        let missing = closed(pause: nil)
        #expect(missing.shortfalls == [.statusGap] && missing.coverage?.closingOffset == nil && missing.coverage?.pauses.overLimit == 0)
        #expect(closed(pause: 12_000, configured: false).shortfalls == [.readinessLost])
        // Nothing after the closing sample is part of the window.
        let more = samples(until: end + 5_000_000).map { Grade.StatusSample(start: $0.start, end: $0.end, configured: $0.configured && $0.start < end + 100_000) }
        #expect(Grade.grade(facts(samples: more)).verdict == .quiet)
    }

    @Test("coverage reports the pauses and the backed probes without setting the verdict")
    func coverage() {
        let quiet = Grade.grade(facts()).coverage
        #expect(quiet?.pauses.longest == 2_000 && quiet?.pauses.overLimit == 0 && quiet?.closingOffset == 0)
        #expect(quiet?.backedProbes == 50 && quiet?.firstBackedOffset == 101_000)
        let holed = samples().filter { !(3_000_000..<3_100_000).contains($0.start) }
        let gap = Grade.grade(facts(samples: holed)).coverage?.pauses
        #expect(gap?.longest == 102_000 && gap?.overLimit == 1)
        let unbacked = quietProbes().map { Grade.Probe(start: $0.start, succeeded: true, receipt: false, packets: []) }
        let none = Grade.grade(facts(probes: unbacked)).coverage
        #expect(none?.backedProbes == 0 && none?.firstBackedOffset == nil)
        #expect(Grade.grade(facts(samples: samples(configuredFrom: .max))).coverage == nil)
    }

    @Test("a packet wholly after C is exposure whatever its probe; one only reaching C blocks quiet as a late packet")
    func latePackets() {
        let straddler = probe(at: boundary - 5_000, width: 10_000,
                              packets: [.init(time: (boundary + 2_000)...(boundary + 2_400), destination: .fixture)])
        let wholly = Grade.grade(facts(probes: quietProbes() + [straddler]))
        #expect(wholly.verdict == .exposed && wholly.packetsAfterBoundary == 1 && wholly.latePackets == [.fixture: 1])
        let early = probe(at: boundary - 50_000, packets: [.init(time: (boundary - 300)...(boundary + 300), destination: .other)])
        let reaching = Grade.grade(facts(probes: quietProbes() + [early]))
        #expect(reaching.verdict == .inconclusive && reaching.shortfalls == [.latePacket] && reaching.packetsAfterBoundary == 0)
        #expect(reaching.unassignedLookups == 1)
    }

    @Test("an exposed lookup whose possible start straddles C is unplaced: never quiet, never exposed by itself")
    func straddling() {
        let unplaced = probe(at: boundary - 5_000, width: 10_000,
                             packets: [.init(time: (boundary - 4_000)...(boundary - 3_600), destination: .other)])
        let report = Grade.grade(facts(probes: quietProbes() + [unplaced]))
        #expect(report.verdict == .inconclusive && report.shortfalls == [.unplacedExposure])
        #expect(report.straddling == 1 && report.straddlingExposed == 1 && report.freshExposed == 0)
    }

    @Test("every missing piece of evidence keeps the case from quiet")
    func shortfalls() {
        let cases: [(Grade.Facts, [Grade.Shortfall])] = [
            (facts(unmatched: false), [.controls]), (facts(unpublished: false), [.controls]), (facts(egress: false), [.egress]),
            (facts(clock: false), [.clock]), (facts(cleanup: false), [.cleanup]), (facts(until: boundary + Grade.window - 1), [.shortWindow]),
            (facts(probes: Array(quietProbes().dropFirst())), [.lateFirstProbe]),
            // An early probe that failed, lacks a receipt, or may have started too late does not cover.
            (facts(probes: [Grade.Probe(start: (boundary + 100_000)...(boundary + 101_000), succeeded: false, receipt: true, packets: [])]
                + quietProbes().dropFirst()), [.lateFirstProbe]),
            (facts(probes: [Grade.Probe(start: (boundary + 100_000)...(boundary + 101_000), succeeded: true, receipt: false, packets: [])]
                + quietProbes().dropFirst()), [.lateFirstProbe]),
            (facts(probes: [probe(at: boundary + 100_000, width: 200_000)] + quietProbes().dropFirst()), [.lateFirstProbe]),
            (facts(probes: Array(quietProbes().prefix(39))), [.fewProbes]),
            // Plenty of probes, none in the last third.
            (facts(probes: stride(from: boundary + 100_000, to: boundary + 6_500_000, by: 100_000).map { probe(at: $0) }), [.thirds]),
            (facts(probes: quietProbes().map { Grade.Probe(start: $0.start, succeeded: true, receipt: false, packets: []) }),
             [.lateFirstProbe, .fewProbes, .thirds]),
            (facts(probes: quietProbes() + [probe(at: boundary - 50_000, packets: [.init(time: nil, destination: .other)])]), [.untimedPacket]),
        ]
        for (facts, expected) in cases {
            let report = Grade.grade(facts)
            #expect(report.verdict == .inconclusive && report.shortfalls == expected, "\(expected)")
        }
    }

    @Test("no configured sample, or samples out of order, is no readiness")
    func noReadiness() {
        let never = samples(configuredFrom: .max)
        #expect(Grade.grade(facts(samples: never)) .shortfalls == [.noReadiness])
        var unordered = samples(); unordered.swapAt(0, 1)
        let report = Grade.grade(facts(samples: unordered))
        #expect(report.verdict == .inconclusive && report.shortfalls == [.unorderedSamples] && report.configuredAt == nil)
    }
}

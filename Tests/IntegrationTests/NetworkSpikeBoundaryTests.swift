import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 16 boundary and grading: the first and second configured
/// polls, the checkpoint held across each window, exposure, the add bracket
/// and the separately reported counts.
struct NetworkSpikeBoundaryTests {
    private typealias Boundary = NetworkSpikeBoundary
    private let added: Int64 = 1_000_000

    private func probe(_ start: Int64, _ end: Int64?, _ server: NetworkSpikeDNSServer?, exposed: Bool = false) -> NetworkSpikeReplacementProbe {
        .init(startMicroseconds: start, endMicroseconds: end, succeeded: server != nil, answeredBy: server, exposed: exposed)
    }
    private func poll(_ start: Int64, _ outcome: NetworkSpikeBoundaryPoll.Outcome = .configured, length: Int64 = 20_000) -> NetworkSpikeBoundaryPoll {
        try! .init(startMicroseconds: start, endMicroseconds: start + length, outcome: outcome)
    }
    /// Two not-configured polls 50 ms apart from the add, then configured polls every 250 ms to `until`.
    private func polls(firstConfigured: Int64 = 1_100_000, until: Int64 = 13_000_000) -> [NetworkSpikeBoundaryPoll] {
        [poll(added, .notConfigured(.notRendered)), poll(added + 50_000, .notConfigured([.notRendered, .keyMissing]))]
            + stride(from: firstConfigured, through: until, by: 250_000).map { poll($0) }
    }
    /// Probes every 1 s from 1.5 s, answered by the first server.
    private func steady(from start: Int64 = 1_500_000, count: Int = 22) -> [NetworkSpikeReplacementProbe] {
        (0..<count).map { probe(start + Int64($0) * 1_000_000, start + Int64($0) * 1_000_000 + 10_000, .first) }
    }
    private func facts(_ probes: [NetworkSpikeReplacementProbe]? = nil, polls: [NetworkSpikeBoundaryPoll]? = nil, capture: Bool = true,
                       controls: Bool = true, cleanup: Bool = true, verified: Int64? = nil, ended: Int64? = 30_000_000) -> NetworkSpikeBoundaryFacts {
        try! .init(captureValid: capture, controlsValid: controls, cleanupClean: cleanup, addBeganMicroseconds: added - 5_000,
              addReturnedMicroseconds: added, keyVerifiedMicroseconds: verified, probingEndedMicroseconds: ended, polls: polls ?? self.polls(),
              probes: probes ?? steady())
    }

    @Test("the primary boundary is the end of the first configured poll after the add; the secondary needs two in a row")
    func boundaries() {
        let f = facts()
        #expect(f.primaryBoundary == 1_120_000)
        #expect(f.secondaryBoundary == 1_370_000)
        // A configured poll before the add never counts, and a lapse breaks the run.
        let broken = [poll(500_000), poll(added, .configured), poll(added + 250_000, .failed), poll(added + 500_000), poll(added + 750_000)]
        let b = facts(polls: broken)
        #expect(b.primaryBoundary == added + 20_000)
        #expect(b.secondaryBoundary == added + 770_000)
        #expect(facts(polls: [poll(added, .notConfigured(.unreadable))]).primaryBoundary == nil)
    }

    @Test("quiet needs the boundary within 10 s, probe coverage, the checkpoint held through the window, and valid evidence")
    func quiet() {
        let f = facts()
        #expect(Boundary.grade(f, boundary: f.primaryBoundary) == (.configuredQuiet, .observed))
        #expect(Boundary.grade(f, boundary: f.secondaryBoundary) == (.configuredQuiet, .observed))
        // Boundary after the deadline.
        let late = facts(steady(from: 12_000_000), polls: polls(firstConfigured: 11_500_000, until: 23_000_000))
        #expect(Boundary.grade(late, boundary: late.primaryBoundary) == (.configuredInconclusive, .inconclusive))
        for bad in [facts(capture: false), facts(controls: false), facts(cleanup: false), facts(ended: 5_000_000),
                    facts(steady(count: 4))] {
            #expect(Boundary.grade(bad, boundary: bad.primaryBoundary) == (.configuredInconclusive, .inconclusive))
        }
    }

    @Test("a lapse, a missing end check or a stalled gap in follow-up polls prevents quiet")
    func hold() {
        let base = polls()
        let boundary: Int64 = 1_120_000
        #expect(Boundary.hold(after: boundary, facts: facts()).held)
        // A not-configured or failed follow-up inside the window.
        for outcome in [NetworkSpikeBoundaryPoll.Outcome.notConfigured(.guardMissing), .failed] {
            let lapsed = base.map { $0.startMicroseconds == 5_100_000 ? poll(5_100_000, outcome) : $0 }
            let f = facts(polls: lapsed)
            #expect(Boundary.hold(after: boundary, facts: f).lapses == 1)
            #expect(Boundary.grade(f, boundary: boundary) == (.configuredInconclusive, .inconclusive))
        }
        // No poll at or after the window's end, or a failed end check.
        let short = facts(polls: polls(until: 10_850_000))
        #expect(!Boundary.hold(after: boundary, facts: short).endChecked)
        #expect(Boundary.grade(short, boundary: boundary) == (.configuredInconclusive, .inconclusive))
        let failedEnd = facts(polls: polls(until: 10_850_000) + [poll(11_200_000, .failed)])
        #expect(!Boundary.hold(after: boundary, facts: failedEnd).endChecked)
        // A gap above one second between follow-up starts.
        let stalled = facts(polls: base.filter { !(3_000_000...4_200_000).contains($0.startMicroseconds) })
        #expect(Boundary.hold(after: boundary, facts: stalled).maximumGapMicroseconds! > Boundary.maximumPollGap)
        #expect(Boundary.grade(stalled, boundary: boundary) == (.configuredInconclusive, .inconclusive))
        // An end check that starts on time but finishes late leaves the window's end unobserved.
        let slow = facts(polls: polls(until: 11_100_000) + [poll(11_350_000, length: 1_500_000)])
        #expect(Boundary.hold(after: boundary, facts: slow).endChecked)
        #expect(!Boundary.hold(after: boundary, facts: slow).held)
        #expect(Boundary.grade(slow, boundary: boundary) == (.configuredInconclusive, .inconclusive))
        // Overlapping or reordered polls are not one poll in flight.
        let overlapping = facts(polls: base.map { $0.startMicroseconds == 5_100_000 ? poll(5_100_000, length: 300_000) : $0 })
        var reordered = base; reordered.swapAt(10, 11)
        for f in [overlapping, facts(polls: reordered)] {
            #expect(!f.sequential)
            #expect(!Boundary.hold(after: boundary, facts: f).held)
            #expect(Boundary.grade(f, boundary: f.primaryBoundary) == (.configuredInconclusive, .inconclusive))
        }
        // A lapse after the end check does not matter.
        let after = facts(polls: base + [poll(13_500_000, .failed)])
        #expect(Boundary.grade(after, boundary: boundary) == (.configuredQuiet, .observed))
    }

    @Test("an exposed probe started in the window is exposure even when the checkpoint lapsed; one before the boundary is not")
    func exposure() {
        var probes = steady()
        probes[3] = probe(probes[3].startMicroseconds, probes[3].endMicroseconds, .first, exposed: true)
        let lapsed = polls().map { $0.startMicroseconds == 5_100_000 ? poll(5_100_000, .failed) : $0 }
        let f = facts(probes, polls: lapsed)
        #expect(Boundary.grade(f, boundary: f.primaryBoundary) == (.configuredExposed, .observed))
        #expect(Boundary.grade(facts(probes, capture: false), boundary: f.primaryBoundary) == (.configuredInconclusive, .inconclusive))
        // Exposed before the boundary: reported, not graded.
        let early = [probe(1_050_000, 1_090_000, nil, exposed: true)] + steady()
        let e = facts(early)
        #expect(Boundary.grade(e, boundary: e.primaryBoundary) == (.configuredQuiet, .observed))
        let report = NetworkSpikeBoundaryReport.compute(e, udpTimes: early.map { _ in [] }, timesPartial: false, tcpMatched: false)
        #expect(report.exposure.preMarkerExposedProbes == 1)
        // A probe whose unmeasured start may lie in the window prevents quiet.
        let unplaced = [NetworkSpikeReplacementProbe(startMicroseconds: 1_100_000, endMicroseconds: nil, succeeded: false, answeredBy: nil,
                                                     exposed: true, startMeasured: false, latestStartMicroseconds: 2_000_000)] + steady()
        let u = facts(unplaced)
        #expect(Boundary.grade(u, boundary: u.primaryBoundary) == (.configuredInconclusive, .inconclusive))
    }

    @Test("the report gives the add-to-boundary time, reasons before it, poll gaps, the add bracket and the first-answer delta")
    func report() {
        let bracket = probe(added - 10_000, added + 30_000, nil, exposed: true)
        let f = facts([bracket] + steady(), verified: 1_200_000)
        let r = NetworkSpikeBoundaryReport.compute(f, udpTimes: f.probes.map { _ in [] }, timesPartial: false, tcpMatched: false)
        #expect(r.addToBoundary == 120_000)
        #expect(r.pollsToBoundary == 3)
        #expect(r.reasonsBeforeBoundary == [.notRendered, .keyMissing])
        #expect(r.failedPollsBeforeBoundary == 0)
        #expect(r.gapsBefore.minimum == 50_000 && r.gapsAfter.minimum == 250_000)
        #expect(r.addSampled && r.addSampleExposed)
        #expect(r.boundaryToFirstAnswer == Int64(1_510_000 - 1_120_000))
        // Measurement 15's marker is computed on its own verification: an answer before the boundary gives a negative delta.
        let early = facts([probe(1_040_000, 1_080_000, .first)] + steady(), verified: 1_030_000)
        let e = NetworkSpikeBoundaryReport.compute(early, udpTimes: early.probes.map { _ in [] }, timesPartial: false, tcpMatched: false)
        #expect(e.boundaryToFirstAnswer == Int64(-40_000))
        // Without that verification there is no comparison.
        #expect(NetworkSpikeBoundaryReport.compute(facts(), udpTimes: steady().map { _ in [] }, timesPartial: false, tcpMatched: false)
            .boundaryToFirstAnswer == nil)
        // A probe ending before the add returned, or without a measured start, does not bracket it.
        for other in [probe(added - 10_000, added - 1, .first),
                      NetworkSpikeReplacementProbe(startMicroseconds: added - 10_000, endMicroseconds: added + 30_000, succeeded: false,
                                                   answeredBy: nil, exposed: false, startMeasured: false, latestStartMicroseconds: added)] {
            let g = facts([other] + steady())
            #expect(!NetworkSpikeBoundaryReport.compute(g, udpTimes: g.probes.map { _ in [] }, timesPartial: false, tcpMatched: false).addSampled)
        }
        let none = facts(polls: [poll(added, .failed)])
        let n = NetworkSpikeBoundaryReport.compute(none, udpTimes: none.probes.map { _ in [] }, timesPartial: false, tcpMatched: false)
        #expect(n.addToBoundary == nil && n.boundaryToFirstAnswer == nil && n.failedPollsBeforeBoundary == 1 && n.pollsToBoundary == 1)
    }

    @Test("a poll is ordered in time and carries known, nonempty reasons; decoding validates the same")
    func pollValidation() throws {
        #expect(throws: NetworkSpikeValidationError.self) { try NetworkSpikeBoundaryPoll(startMicroseconds: 2, endMicroseconds: 1, outcome: .configured) }
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeBoundaryPoll(startMicroseconds: 1, endMicroseconds: 2, outcome: .notConfigured([]))
        }
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeBoundaryPoll(startMicroseconds: 1, endMicroseconds: 2, outcome: .notConfigured(.init(rawValue: 1 << 7)))
        }
        let valid = poll(1, .notConfigured([.guardChanged, .serverRouteElsewhere]))
        #expect(try JSONDecoder().decode(NetworkSpikeBoundaryPoll.self, from: JSONEncoder().encode(valid)) == valid)
        let reversed = #"{"startMicroseconds":2,"endMicroseconds":1,"outcome":{"configured":{}}}"#
        let unbounded = #"{"startMicroseconds":1,"endMicroseconds":9223372036854775807,"outcome":{"configured":{}}}"#
        for text in [reversed, unbounded] {
            #expect(throws: NetworkSpikeValidationError.self) { try JSONDecoder().decode(NetworkSpikeBoundaryPoll.self, from: Data(text.utf8)) }
        }
        #expect(throws: NetworkSpikeValidationError.self) { try NetworkSpikeBoundaryPoll(startMicroseconds: -1, endMicroseconds: 1, outcome: .configured) }
        // Facts with an out-of-range time are refused on construction and decoding, so neither
        // grading nor the report ever computes with them.
        for (returned, ended, start) in [(Int64.min, Int64(1), Int64(1)), (added, .max, 1), (added, 1, -1)] {
            #expect(throws: NetworkSpikeValidationError.self) {
                try NetworkSpikeBoundaryFacts(captureValid: true, controlsValid: true, cleanupClean: true, addBeganMicroseconds: 0,
                                              addReturnedMicroseconds: returned, probingEndedMicroseconds: ended, polls: polls(),
                                              probes: [probe(start, nil, nil)])
            }
        }
        var json = String(decoding: try JSONEncoder().encode(facts()), as: UTF8.self)
        json = json.replacingOccurrences(of: #""addReturnedMicroseconds":1000000"#, with: #""addReturnedMicroseconds":-9223372036854775808"#)
        #expect(json.contains("-9223372036854775808"))
        #expect(throws: NetworkSpikeValidationError.self) { try JSONDecoder().decode(NetworkSpikeBoundaryFacts.self, from: Data(json.utf8)) }
        let sound = facts()
        #expect(try JSONDecoder().decode(NetworkSpikeBoundaryFacts.self, from: JSONEncoder().encode(sound)) == sound)
    }

    /// The widest encodings: every time at the bound, every probe exposed and timed, every poll not configured with all reasons.
    private func widest(probes count: Int, polls pollCount: Int) throws -> (NetworkSpikeBoundaryFacts, [[Int64]]) {
        let big: Int64 = 999_999_999_999
        let probes = (0..<count).map { _ in
            NetworkSpikeReplacementProbe(startMicroseconds: big, endMicroseconds: big, succeeded: true, answeredBy: .second, exposed: true,
                                         startMeasured: false, latestStartMicroseconds: big)
        }
        let polls = try (0..<pollCount).map { _ in
            try NetworkSpikeBoundaryPoll(startMicroseconds: big, endMicroseconds: big, outcome: .notConfigured(.all))
        }
        let facts = try NetworkSpikeBoundaryFacts(captureValid: true, controlsValid: true, cleanupClean: true, addBeganMicroseconds: big,
                                                  addReturnedMicroseconds: big, keyVerifiedMicroseconds: big, probingEndedMicroseconds: big,
                                                  polls: polls, probes: probes)
        return (facts, Array(repeating: Array(repeating: big, count: NetworkSpikeMarkerProbeRow.maximumTimes), count: count))
    }

    private func assemble(_ chunks: [NetworkSpikeBoundaryContext]) throws -> NetworkSpikeBoundaryAssembly.Result? {
        var assembly = NetworkSpikeBoundaryAssembly()
        for chunk in chunks { try assembly.accept(chunk) }
        return assembly.result
    }

    @Test("the context at both bounds splits into probe then poll chunks that each fit one worker frame and reassemble exactly")
    func frameBound() throws {
        let (facts, times) = try widest(probes: NetworkSpikeBoundaryLimits.probes, polls: NetworkSpikeBoundaryLimits.polls)
        let chunks = try NetworkSpikeBoundaryContext.chunked(facts, udpTimes: times, timesPartial: true, tcpMatched: true)
        #expect(chunks.map(\.rows.count) == [24, 24, 24, 24, 4, 0, 0, 0, 0, 0])
        #expect(chunks.map(\.polls.count) == [0, 0, 0, 0, 0, 64, 64, 64, 64, 64])
        var assembly = NetworkSpikeBoundaryAssembly()
        for chunk in chunks {
            let message = NetworkSpikeWorkerMessage.boundaryContext(chunk)
            #expect(try JSONEncoder().encode(message).count <= LaneMessageKind.setup.maximumBytes)
            guard case .boundaryContext(let decoded) = try NetworkSpikeWorkerMessage.decode(message.frame()) else {
                Issue.record("not a boundary context"); return
            }
            try assembly.accept(decoded)
        }
        let result = try #require(assembly.result)
        #expect(result.facts == facts && result.udpTimes == times && result.timesPartial && result.tcpMatched)
        // More probes or polls than the bounds cannot be sent.
        for (probes, polls) in [(NetworkSpikeBoundaryLimits.probes + 1, 0), (0, NetworkSpikeBoundaryLimits.polls + 1)] {
            let (over, overTimes) = try widest(probes: probes, polls: polls)
            #expect(throws: NetworkSpikeValidationError.self) {
                try NetworkSpikeBoundaryContext.chunked(over, udpTimes: overTimes, timesPartial: false, tcpMatched: false)
            }
        }
    }

    @Test("reassembly refuses a skipped, repeated or reordered chunk, a mixed chunk, and short or long counts")
    func assemblyRefusals() throws {
        let f = facts()
        let chunks = try NetworkSpikeBoundaryContext.chunked(f, udpTimes: f.probes.map { _ in [] }, timesPartial: false, tcpMatched: false)
        #expect(chunks.count == 1 + 1)
        let result = try #require(try assemble(chunks))
        #expect(result.facts == f)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[1]]) }
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], chunks[0]]) }
        #expect(throws: NetworkSpikeValidationError.self) { try assemble(chunks + [chunks[1]]) }
        // A poll chunk carrying a row, or with one poll missing, does not match the header.
        let short = try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: [], polls: Array(chunks[1].polls.dropLast()), header: nil)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], short]) }
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: chunks[0].rows.prefix(1).map { $0 }, polls: chunks[1].polls, header: nil)
        }
        let swapped = try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: chunks[0].rows.prefix(1).map { $0 }, polls: [], header: nil)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], swapped]) }
        // A header-only empty case is one chunk.
        let empty = try NetworkSpikeBoundaryFacts(captureValid: false, controlsValid: false, cleanupClean: false, addBeganMicroseconds: nil,
                                                  addReturnedMicroseconds: nil, probingEndedMicroseconds: nil, polls: [], probes: [])
        let one = try NetworkSpikeBoundaryContext.chunked(empty, udpTimes: [], timesPartial: false, tcpMatched: false)
        #expect(one.count == 1)
        #expect(try assemble(one)?.facts == empty)
    }

    @Test("the summary grades both boundaries from reassembled facts and needs supervisor cleanup for quiet")
    func summary() throws {
        var probes = steady()
        probes.insert(probe(added - 10_000, added + 30_000, nil, exposed: true), at: 0)
        let f = facts(probes, verified: 1_200_000)
        let times = probes.map { $0.exposed ? [added + 1_000, added + 2_000] : [] }
        let result = try #require(try assemble(NetworkSpikeBoundaryContext.chunked(f, udpTimes: times, timesPartial: false, tcpMatched: false)))
        let summary = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: true)
        #expect(summary.primary.observation == .configuredQuiet && summary.secondary.observation == .configuredQuiet)
        #expect(summary.primary.boundaryMicroseconds == 1_120_000 && summary.secondary.boundaryMicroseconds == 1_370_000)
        #expect(summary.report.addSampled && summary.report.exposure.preMarkerExposedProbes == 1)
        #expect(summary.probeCount == probes.count && summary.pollCount == f.polls.count)
        let failed = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: false)
        #expect(failed.primary.observation == .configuredInconclusive && failed.secondary.observation == .configuredInconclusive)
    }
}

/// The single-job slot behind measurement 16's poll and stability threads.
struct NetworkSpikePollSlotTests {
    @Test("a result that lands before the next begin is kept: no new job starts until it is taken")
    func completionBeforeBegin() {
        let slot = NetworkSpikePollSlot<Int>()
        #expect(slot.idle && slot.take() == nil)
        #expect(slot.begin() && !slot.begin())
        // The caller looked for a result and found none, then the job finished.
        #expect(slot.take() == nil)
        slot.complete(1)
        #expect(!slot.idle && !slot.begin())
        #expect(slot.take() == 1 && slot.idle)
        #expect(slot.begin())
        slot.complete(2)
        slot.complete(3)
        #expect(slot.take() == 2 && slot.take() == nil)
        // A completion without a begun job is ignored.
        slot.complete(4)
        #expect(slot.idle && slot.take() == nil)
    }

    @Test("concurrent jobs never lose or reorder a result")
    func concurrent() async {
        let slot = NetworkSpikePollSlot<Int>()
        var taken: [Int] = []
        var next = 0
        while taken.count < 200 {
            if let value = slot.take() { taken.append(value) }
            if slot.begin() {
                let value = next; next += 1
                Thread { slot.complete(value) }.start()
            }
            await Task.yield()
        }
        #expect(taken == Array(0..<200))
    }
}

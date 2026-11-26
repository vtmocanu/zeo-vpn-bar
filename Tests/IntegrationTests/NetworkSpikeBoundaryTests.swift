import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurements 16 and 17 boundary and grading: the first and second
/// configured polls, the separated readiness rule, the checkpoint held across
/// each window, exposure, the add bracket and the separately reported counts.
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

    /// The widest destination counts.
    private func wide(_ count: Int) -> [NetworkSpikeBoundaryDestinations] {
        Array(repeating: .init(udpFixture: .max, udpOther: .max, tcpFixture: .max, tcpOther: .max), count: count)
    }

    private func assemble(_ chunks: [NetworkSpikeBoundaryContext]) throws -> NetworkSpikeBoundaryAssembly.Result? {
        var assembly = NetworkSpikeBoundaryAssembly()
        for chunk in chunks { try assembly.accept(chunk) }
        return assembly.result
    }

    @Test("the context at both bounds splits into probe then poll chunks that each fit one worker frame and reassemble exactly")
    func frameBound() throws {
        let (facts, times) = try widest(probes: NetworkSpikeBoundaryLimits.probes, polls: NetworkSpikeBoundaryLimits.polls)
        let chunks = try NetworkSpikeBoundaryContext.chunked(facts, udpTimes: times, destinations: wide(facts.probes.count), timesPartial: true,
                                                              tcpMatched: true)
        #expect(chunks.map(\.rows.count) == [20, 20, 20, 20, 20, 0, 0, 0, 0, 0])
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
        #expect(result.facts == facts && result.udpTimes == times && result.destinations == wide(facts.probes.count) && result.timesPartial
                && result.tcpMatched)
        // More probes or polls than the bounds cannot be sent.
        for (probes, polls) in [(NetworkSpikeBoundaryLimits.probes + 1, 0), (0, NetworkSpikeBoundaryLimits.polls + 1)] {
            let (over, overTimes) = try widest(probes: probes, polls: polls)
            #expect(throws: NetworkSpikeValidationError.self) {
                try NetworkSpikeBoundaryContext.chunked(over, udpTimes: overTimes, destinations: wide(over.probes.count), timesPartial: false,
                                                        tcpMatched: false)
            }
        }
    }

    @Test("reassembly refuses a skipped, repeated or reordered chunk, a mixed chunk, and short or long counts")
    func assemblyRefusals() throws {
        // One full row chunk, then one poll chunk.
        let f = facts(steady(count: NetworkSpikeBoundaryContext.maximumRows))
        let chunks = try NetworkSpikeBoundaryContext.chunked(f, udpTimes: f.probes.map { _ in [] }, destinations: f.probes.map { _ in .init() },
                                                             timesPartial: false, tcpMatched: false)
        #expect(chunks.count == 1 + 1)
        let result = try #require(try assemble(chunks))
        #expect(result.facts == f)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[1]]) }
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], chunks[0]]) }
        #expect(throws: NetworkSpikeValidationError.self) { try assemble(chunks + [chunks[1]]) }
        // A poll chunk carrying a row, or with one poll missing, does not match the header.
        let short = try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: [], destinations: [], polls: Array(chunks[1].polls.dropLast()),
                                                    header: nil)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], short]) }
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: chunks[0].rows.prefix(1).map { $0 }, destinations: [.init()],
                                            polls: chunks[1].polls, header: nil)
        }
        // Destinations must pair with the rows one for one.
        for destinations in [[], [NetworkSpikeBoundaryDestinations(), .init()]] {
            #expect(throws: NetworkSpikeValidationError.self) {
                try NetworkSpikeBoundaryContext(chunk: 0, chunks: 2, rows: chunks[0].rows.prefix(1).map { $0 }, destinations: destinations,
                                                polls: [], header: chunks[0].header)
            }
        }
        let swapped = try NetworkSpikeBoundaryContext(chunk: 1, chunks: 2, rows: chunks[0].rows.prefix(1).map { $0 }, destinations: [.init()],
                                                      polls: [], header: nil)
        #expect(throws: NetworkSpikeValidationError.self) { try assemble([chunks[0], swapped]) }
        // A header-only empty case is one chunk.
        let empty = try NetworkSpikeBoundaryFacts(captureValid: false, controlsValid: false, cleanupClean: false, addBeganMicroseconds: nil,
                                                  addReturnedMicroseconds: nil, probingEndedMicroseconds: nil, polls: [], probes: [])
        let one = try NetworkSpikeBoundaryContext.chunked(empty, udpTimes: [], destinations: [], timesPartial: false, tcpMatched: false)
        #expect(one.count == 1)
        #expect(try assemble(one)?.facts == empty)
    }

    @Test("the summary grades both boundaries from reassembled facts and needs supervisor cleanup for quiet")
    func summary() throws {
        var probes = steady()
        probes.insert(probe(added - 10_000, added + 30_000, nil, exposed: true), at: 0)
        let f = facts(probes, verified: 1_200_000)
        let times = probes.map { $0.exposed ? [added + 1_000, added + 2_000] : [] }
        let result = try #require(try assemble(NetworkSpikeBoundaryContext.chunked(f, udpTimes: times, destinations: probes.map { _ in .init() },
                                                                                   timesPartial: false, tcpMatched: false)))
        let summary = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: true, rule: .consecutive)
        #expect(summary.primary.observation == .configuredQuiet && summary.secondary?.observation == .configuredQuiet)
        #expect(summary.primary.boundaryMicroseconds == 1_120_000 && summary.secondary?.boundaryMicroseconds == 1_370_000)
        #expect(summary.readiness == nil && summary.readinessReport == nil)
        #expect(summary.report.addSampled && summary.report.exposure.preMarkerExposedProbes == 1)
        #expect(summary.probeCount == probes.count && summary.pollCount == f.polls.count)
        let failed = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: false, rule: .consecutive)
        #expect(failed.primary.observation == .configuredInconclusive && failed.secondary?.observation == .configuredInconclusive)
    }

    /// Measurement 17's trace: not configured, then configured polls every 50 ms from 1.1 s to 1.3 s, then every 250 ms to `until`.
    private func separated(until: Int64 = 13_000_000) -> [NetworkSpikeBoundaryPoll] {
        [poll(added, .notConfigured(.notRendered)), poll(added + 50_000, .notConfigured(.notRendered))]
            + stride(from: Int64(1_100_000), through: 1_300_000, by: 50_000).map { poll($0) }
            + stride(from: Int64(1_550_000), through: until, by: 250_000).map { poll($0) }
    }

    @Test("readiness is the first configured poll starting 100 ms after its unbroken run's anchor ended")
    func readiness() {
        // Anchor ends at 1.12 s; 1.15 and 1.2 s start too soon; 1.25 s starts 130 ms after it.
        let f = facts(polls: separated())
        #expect(f.readiness == .init(anchor: 1_120_000, boundary: 1_270_000, resets: 0))
        // Exactly the separation qualifies.
        let exact = facts(polls: [poll(added), poll(added + 60_000), poll(added + 120_000)])
        #expect(exact.readiness.boundary == added + 140_000)
        // A poll that is not configured, or failed, breaks the run; the next configured poll anchors anew.
        for outcome in [NetworkSpikeBoundaryPoll.Outcome.notConfigured(.guardMissing), .failed] {
            let broken = facts(polls: [poll(added), poll(added + 50_000, outcome), poll(added + 100_000), poll(added + 150_000),
                                       poll(added + 200_000), poll(added + 250_000)])
            #expect(broken.readiness == .init(anchor: added + 120_000, boundary: added + 270_000, resets: 1))
        }
        // A gap above the tolerance breaks the run, and the late configured poll anchors the next one.
        let gapped = facts(polls: [poll(added), poll(added + 300_000), poll(added + 350_000), poll(added + 450_000)])
        #expect(gapped.readiness == .init(anchor: added + 320_000, boundary: added + 470_000, resets: 1))
        // A gap at the tolerance does not.
        let held = facts(polls: [poll(added), poll(added + 250_000)])
        #expect(held.readiness.boundary == added + 270_000)
        // An open run reports its anchor; polls before the add never count.
        #expect(facts(polls: [poll(500_000), poll(added), poll(added + 50_000)]).readiness == .init(anchor: added + 20_000, boundary: nil, resets: 0))
        #expect(facts(polls: [poll(added, .failed)]).readiness == .init(anchor: nil, boundary: nil, resets: 0))
        // Readiness is graded as any boundary: quiet with coverage and the checkpoint held.
        #expect(Boundary.grade(f, boundary: f.readiness.boundary) == (.configuredQuiet, .observed))
        // A confirming poll ending past the deadline is no readiness; the open anchor is still reported.
        let late = facts(polls: [poll(added + 9_850_000), poll(added + 9_970_000, length: 40_000)])
        #expect(late.readiness == .init(anchor: added + 9_870_000, boundary: nil, resets: 0))
        let onTime = facts(polls: [poll(added + 9_850_000), poll(added + 9_970_000, length: 30_000)])
        #expect(onTime.readiness.boundary == added + Boundary.deadline)
    }

    /// The separated trace with fresh probes between the passes (1.15 s) and just after readiness (1.3 s).
    private func covered(_ extra: [NetworkSpikeReplacementProbe] = []) -> [NetworkSpikeReplacementProbe] {
        [probe(1_150_000, 1_160_000, .first), probe(1_300_000, 1_310_000, .first)] + extra + steady()
    }

    @Test("a late confirmation cannot grade exposure on its window: the readiness verdict is inconclusive and the primary stands")
    func lateReadiness() throws {
        // Every gap breaks the run until a confirmation that ends past the deadline.
        let trace = [poll(added)] + stride(from: added + 300_000, through: added + 9_900_000, by: 300_000).map { poll($0) }
            + [poll(added + 10_100_000)] + stride(from: added + 10_400_000, through: 13_000_000, by: 250_000).map { poll($0) }
        // An exposed probe at 11.5 s: inside a window after the late confirmation, outside the primary's.
        let probes = steady().map { $0.startMicroseconds == 11_500_000 ? probe(11_500_000, 11_510_000, .first, exposed: true) : $0 }
        let f = facts(probes, polls: trace)
        #expect(f.readiness.boundary == nil)
        let result = try #require(try assemble(NetworkSpikeBoundaryContext.chunked(f, udpTimes: f.probes.map { _ in [] },
            destinations: f.probes.map { _ in .init() }, timesPartial: false, tcpMatched: false)))
        let summary = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: true, rule: .separated)
        #expect(summary.readiness?.observation == .configuredInconclusive && summary.readiness?.boundaryMicroseconds == nil)
        #expect(summary.primary.observation == .configuredQuiet)
    }

    @Test("a quiet readiness verdict needs a placed probe start between the passes and just after readiness; exposure stands without")
    func earlyCoverage() {
        func verdict(_ probes: [NetworkSpikeReplacementProbe]) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
            let f = facts(probes, polls: separated())
            let report = NetworkSpikeReadinessReport.compute(f, destinations: probes.map { _ in .init() }, udpTimes: probes.map { _ in [] },
                                                             timesPartial: false, tcpMatched: false)
            return Boundary.gradeReadiness(f, report: report)
        }
        #expect(verdict(covered()) == (.configuredQuiet, .observed))
        // Steady probes from 2 s leave both intervals unsampled; one interval alone is not enough.
        let later = steady(from: 2_000_000, count: 21)
        #expect(verdict(later) == (.configuredInconclusive, .inconclusive))
        #expect(verdict([probe(1_150_000, 1_160_000, .first)] + later) == (.configuredInconclusive, .inconclusive))
        #expect(verdict([probe(1_300_000, 1_310_000, .first)] + later) == (.configuredInconclusive, .inconclusive))
        // An unmeasured start covers its interval only with a receipt-backed answer whose whole bounded range lies in it.
        func unmeasured(_ lower: Int64, _ upper: Int64?, _ server: NetworkSpikeDNSServer? = .first) -> NetworkSpikeReplacementProbe {
            .init(startMicroseconds: lower, endMicroseconds: nil, succeeded: server != nil, answeredBy: server, exposed: false,
                  startMeasured: false, latestStartMicroseconds: upper)
        }
        let first = probe(1_150_000, 1_160_000, .first)
        #expect(verdict([first, unmeasured(1_300_000, 1_310_000)] + later) == (.configuredQuiet, .observed))
        // A child bounded only by its stop may never have looked up: the interval stays unsampled.
        #expect(verdict([first, unmeasured(1_300_000, 1_310_000, nil)] + later) == (.configuredInconclusive, .inconclusive))
        // Readiness is at 1.27 s and the interval ends at 1.52 s.
        for straddling in [unmeasured(1_260_000, 1_310_000), unmeasured(1_300_000, 1_530_000), unmeasured(1_300_000, nil)] {
            #expect(verdict([first, straddling] + later) == (.configuredInconclusive, .inconclusive))
        }
        // Exposure in the readiness window stands even without that coverage.
        #expect(verdict(later.map { $0.startMicroseconds == 3_000_000 ? probe(3_000_000, 3_010_000, .first, exposed: true) : $0 })
            == (.configuredExposed, .observed))
    }

    @Test("the readiness report counts fresh probes between the passes and just after, and destinations by period")
    func readinessReport() throws {
        let between = probe(1_150_000, 1_160_000, .first, exposed: true)
        let justAfter = probe(1_300_000, 1_310_000, .first)
        let unplaced = NetworkSpikeReplacementProbe(startMicroseconds: 1_200_000, endMicroseconds: nil, succeeded: false, answeredBy: nil,
                                                    exposed: true, startMeasured: false, latestStartMicroseconds: 1_400_000)
        let before = probe(900_000, 950_000, nil, exposed: true)
        let probes = [before, between, unplaced, justAfter] + steady()
        let destinations = probes.map { probe -> NetworkSpikeBoundaryDestinations in
            switch probe.startMicroseconds {
            case 900_000: .init(udpOther: 2)
            case 1_150_000: .init(udpFixture: 1, tcpOther: 1)
            case 1_200_000: .init(udpOther: 1)
            default: .init()
            }
        }
        let f = facts(probes, polls: separated())
        let times = probes.map { $0.startMicroseconds == 1_150_000 ? [Int64(1_280_000)] : [] }
        let r = NetworkSpikeReadinessReport.compute(f, destinations: destinations, udpTimes: times, timesPartial: false, tcpMatched: true)
        #expect(r.addToReadiness == 270_000 && r.anchorToReadiness == 150_000 && r.primaryToReadiness == 150_000)
        // Just after: the 1.3 s probe and the first steady one at 1.5 s.
        #expect(r.probesBetween == 1 && r.exposedBetween == 1 && r.probesJustAfter == 2 && r.exposedJustAfter == 0)
        #expect(r.destinationsBeforePrimary == .init(probes: 1, udpFixture: 0, udpOther: 2, tcpFixture: 0, tcpOther: 0))
        #expect(r.destinationsPrimaryToReadiness == .init(probes: 1, udpFixture: 1, udpOther: 0, tcpFixture: 0, tcpOther: 1))
        #expect(r.destinationsAfterReadiness.probes == 1 + steady().count && r.destinationsAfterReadiness.udpOther == 0)
        #expect(r.destinationsUnplaced == .init(probes: 1, udpFixture: 0, udpOther: 1, tcpFixture: 0, tcpOther: 0))
        // The between probe's packet after readiness is a late emission, not exposure on a fresh probe.
        #expect(r.exposure.lateUDPEmissions == 1)
        // Without readiness its periods are empty and every placed probe after the primary falls between.
        let open = facts(probes, polls: [poll(added), poll(added + 50_000)])
        let o = NetworkSpikeReadinessReport.compute(open, destinations: destinations, udpTimes: times, timesPartial: false, tcpMatched: false)
        #expect(o.readiness.boundary == nil && o.addToReadiness == nil && o.probesBetween == 0 && o.probesJustAfter == 0)
        // The bounded probe from 1.2 s to 1.4 s now lies wholly after the primary.
        #expect(o.destinationsAfterReadiness.probes == 0 && o.destinationsPrimaryToReadiness.probes == 3 + steady().count)
        #expect(o.destinationsUnplaced.probes == 0)
    }

    @Test("bounded dscacheutil answers give readiness coverage but never a first answer; exposure they cannot place blocks quiet")
    func boundedStarts() {
        // A spawn-time lower bound and a completion-time upper bound 50 ms later.
        func bounded(_ lower: Int64, exposed: Bool = false, answered: Bool = true) -> NetworkSpikeReplacementProbe {
            .init(startMicroseconds: lower, endMicroseconds: nil, succeeded: answered, answeredBy: answered ? .first : nil, exposed: exposed,
                  startMeasured: false, latestStartMicroseconds: lower + 50_000)
        }
        func outcome(_ probes: [NetworkSpikeReplacementProbe]) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
            let f = facts(probes, polls: separated())
            let report = NetworkSpikeReadinessReport.compute(f, destinations: probes.map { _ in .init() }, udpTimes: probes.map { _ in [] },
                                                             timesPartial: false, tcpMatched: false)
            return Boundary.gradeReadiness(f, report: report)
        }
        let steadyBounded = (0..<22).map { bounded(1_500_000 + Int64($0) * 1_000_000) }
        let all = [bounded(1_150_000), bounded(1_300_000)] + steadyBounded
        #expect(outcome(all) == (.configuredQuiet, .observed))
        let f = facts(all, polls: separated())
        let window = Boundary.window(after: f.readiness.boundary, facts: f).probes
        #expect(window.successfulProbes == 11 && window.thirdsCovered == 3)
        // No bounded answer is a measured first answer.
        #expect(f.probeFacts.primaryMarker == nil)
        #expect(NetworkSpikeBoundaryReport.compute(f, udpTimes: all.map { _ in [] }, timesPartial: false, tcpMatched: false)
            .boundaryToFirstAnswer == nil)
        // Unanswered bounded probes sample exposure but are not successful.
        let unanswered = [bounded(1_150_000), bounded(1_300_000)] + steadyBounded.map { bounded($0.startMicroseconds, answered: false) }
        #expect(outcome(unanswered) == (.configuredInconclusive, .inconclusive))
        // Exposed and wholly after readiness: exposure. Exposed and straddling readiness: unplaced, so not quiet.
        #expect(outcome(all + [bounded(2_000_000, exposed: true)]) == (.configuredExposed, .observed))
        #expect(outcome(all + [bounded(1_240_000, exposed: true)]) == (.configuredInconclusive, .inconclusive))
    }

    @Test("the separated summary grades the primary and readiness boundaries, with the readiness report")
    func separatedSummary() throws {
        let f = facts(covered(), polls: separated())
        let destinations = f.probes.map { _ in NetworkSpikeBoundaryDestinations(udpOther: 1) }
        let result = try #require(try assemble(NetworkSpikeBoundaryContext.chunked(f, udpTimes: f.probes.map { _ in [] }, destinations: destinations,
                                                                                   timesPartial: false, tcpMatched: false)))
        #expect(result.destinations == destinations)
        let summary = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: true, rule: .separated)
        #expect(summary.secondary == nil)
        #expect(summary.primary.observation == .configuredQuiet && summary.readiness?.observation == .configuredQuiet)
        #expect(summary.readiness?.boundaryMicroseconds == 1_270_000 && summary.readinessReport?.addToReadiness == 270_000)
        #expect(summary.readinessReport?.earlyCovered == true)
        let failed = NetworkSpikeBoundarySummary.compute(result, cleanupVerified: false, rule: .separated)
        #expect(failed.readiness?.observation == .configuredInconclusive)
        // No readiness within the trace: its verdict is inconclusive, the primary stands.
        let open = facts(polls: [poll(added)] + stride(from: Int64(1_300_000), through: 13_000_000, by: 300_000).map { poll($0, length: 260_000) })
        let openResult = try #require(try assemble(NetworkSpikeBoundaryContext.chunked(open, udpTimes: open.probes.map { _ in [] },
            destinations: open.probes.map { _ in .init() }, timesPartial: false, tcpMatched: false)))
        let o = NetworkSpikeBoundarySummary.compute(openResult, cleanupVerified: true, rule: .separated)
        #expect(o.readiness?.boundaryMicroseconds == nil && o.readiness?.observation == .configuredInconclusive)
        #expect(o.primary.observation == .configuredQuiet)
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

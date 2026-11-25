import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 15 marker and grading: completion order, consecutive answers,
/// the marker deadline, the fixed window and its thirds, exposure, and the
/// separately reported counts.
struct NetworkSpikeMarkerTests {
    private func probe(_ start: Int64, _ end: Int64?, _ server: NetworkSpikeDNSServer?, exposed: Bool = false) -> NetworkSpikeReplacementProbe {
        .init(startMicroseconds: start, endMicroseconds: end, succeeded: server != nil, answeredBy: server, exposed: exposed)
    }
    // Add returned at 1_000, key verified at 1_200; marker probes then every 1 s.
    private func steady(from start: Int64 = 1_500_000, count: Int = 22, step: Int64 = 1_000_000) -> [NetworkSpikeReplacementProbe] {
        (0..<count).map { probe(start + Int64($0) * step, start + Int64($0) * step + 10_000, .first) }
    }
    private func facts(_ probes: [NetworkSpikeReplacementProbe], capture: Bool = true, controls: Bool = true, cleanup: Bool = true,
                       ended: Int64? = 30_000_000) -> NetworkSpikeMarkerFacts {
        .init(captureValid: capture, controlsValid: controls, cleanupClean: cleanup, addReturnedMicroseconds: 1_000,
              keyVerifiedMicroseconds: 1_200, probingEndedMicroseconds: ended, probes: probes)
    }

    @Test("the primary marker is the first qualifying answer in completion order, after the add and the verified key")
    func primaryMarker() {
        // A probe started before the gate never qualifies; overlapping lookups complete out of start order.
        let probes = [probe(500, 900, .first), probe(2_000, 9_000, .first), probe(3_000, 5_000, .first)]
        #expect(facts(probes).primaryMarker == 5_000)
        // A second-server answer or a failure does not qualify.
        #expect(facts([probe(2_000, 3_000, .second), probe(2_500, 4_000, nil), probe(3_000, 6_000, .first)]).primaryMarker == 6_000)
        #expect(facts([probe(500, 900, .first)]).primaryMarker == nil)
    }

    @Test("the secondary marker needs two consecutive qualifying completions; a nonqualifying one in between breaks the run")
    func secondaryMarker() {
        let broken = [probe(2_000, 3_000, .first), probe(2_500, 4_000, nil), probe(3_000, 5_000, .first), probe(3_500, 6_000, .first)]
        #expect(facts(broken).secondaryMarker == 6_000)
        #expect(facts([probe(2_000, 3_000, .first), probe(2_500, 4_000, .second)]).secondaryMarker == nil)
    }

    @Test("quiet needs the marker within 10 s of the add, a covered 10 s window, six successful probes and one in each third")
    func quiet() {
        let probes = steady()
        #expect(NetworkSpikeMarker.grade(facts(probes), marker: facts(probes).primaryMarker) == (.markerQuiet, .observed))
        // Marker later than the deadline.
        let late = facts(steady(from: 11_500_000))
        #expect(NetworkSpikeMarker.grade(late, marker: late.primaryMarker) == (.markerInconclusive, .inconclusive))
        // Probing stopped before the window ended.
        let short = facts(probes, ended: 5_000_000)
        #expect(!NetworkSpikeMarker.window(after: short.primaryMarker, facts: short).windowCovered)
        #expect(NetworkSpikeMarker.grade(short, marker: short.primaryMarker) == (.markerInconclusive, .inconclusive))
        // Fewer than six successful probes in the window.
        let sparse = facts(steady(count: 6, step: 2_000_000))
        #expect(NetworkSpikeMarker.window(after: sparse.primaryMarker, facts: sparse).successfulProbes < 6)
        #expect(NetworkSpikeMarker.grade(sparse, marker: sparse.primaryMarker) == (.markerInconclusive, .inconclusive))
        for f in [facts(probes, capture: false), facts(probes, controls: false), facts(probes, cleanup: false)] {
            #expect(NetworkSpikeMarker.grade(f, marker: f.primaryMarker) == (.markerInconclusive, .inconclusive))
        }
    }

    @Test("each third must hold a successful probe start; the boundaries belong to the earlier third")
    func thirds() {
        let marker: Int64 = 1_510_000, third = NetworkSpikeMarker.window / 3
        let base = probe(1_500_000, marker, .first)
        // Seven probes in the first two thirds only.
        let twoThirds = [base] + (1...7).map { probe(marker + Int64($0) * 900_000, marker + Int64($0) * 900_000 + 1_000, .first) }
        let f = facts(twoThirds)
        #expect(NetworkSpikeMarker.window(after: marker, facts: f).thirdsCovered == 2)
        #expect(NetworkSpikeMarker.grade(f, marker: marker) == (.markerInconclusive, .inconclusive))
        // A start exactly on the first boundary counts in the first third.
        let onBoundary = [base, probe(marker + third, marker + third + 1, .first)]
        #expect(NetworkSpikeMarker.window(after: marker, facts: facts(onBoundary)).thirdsCovered == 1)
    }

    @Test("an exposed post-marker probe is exposure even if it failed to answer; pre-marker exposure is not graded")
    func exposure() {
        var probes = steady()
        let marker = facts(probes).primaryMarker ?? 0
        probes.append(probe(marker + 3_000_000, nil, nil, exposed: true))
        #expect(NetworkSpikeMarker.grade(facts(probes), marker: marker) == (.markerExposed, .observed))
        #expect(NetworkSpikeMarker.grade(facts(probes, capture: false), marker: marker) == (.markerInconclusive, .inconclusive))
        var early = steady()
        early.insert(probe(1_100, 1_400_000, .first, exposed: true), at: 0)
        #expect(NetworkSpikeMarker.grade(facts(early), marker: facts(early).primaryMarker) == (.markerQuiet, .observed))
    }

    @Test("only receipt-backed first answers count toward quiet coverage; a timeout breaks consecutive answers")
    func secondAnswersAndTimeouts() {
        // Six probes answered by the second server cannot satisfy the minimum or fill thirds.
        let probes = [probe(1_500_000, 1_510_000, .first)] + (1...9).map { probe(1_510_000 + Int64($0) * 1_000_000, 1_520_000 + Int64($0) * 1_000_000, .second) }
        let f = facts(probes)
        #expect(NetworkSpikeMarker.window(after: f.primaryMarker, facts: f).successfulProbes == 0)
        #expect(NetworkSpikeMarker.grade(f, marker: f.primaryMarker) == (.markerInconclusive, .inconclusive))
        // A probe that timed out between two qualifying answers breaks the run.
        // Terminal order: 3_000 (first), 5_002_100 (timeout), 6_000_000 (first), 7_000_000 (first).
        let timedOut = [probe(2_000, 3_000, .first), probe(2_100, nil, nil), probe(5_990_000, 6_000_000, .first),
                        probe(6_990_000, 7_000_000, .first)]
        #expect(facts(timedOut).secondaryMarker == 7_000_000)
        // With an unknown deadline the timed-out probe has no terminal time: consecutiveness is unproven.
        let unknown = NetworkSpikeMarkerFacts(captureValid: true, controlsValid: true, cleanupClean: true, addReturnedMicroseconds: 1_000,
            keyVerifiedMicroseconds: 1_200, probingEndedMicroseconds: 30_000_000, lookupDeadlineMicroseconds: nil, probes: timedOut)
        #expect(unknown.secondaryMarker == nil && unknown.primaryMarker == 3_000)
    }

    @Test("an unmeasured interval never spans the add, and exposure offsets need the add's return time")
    func reportReferences() {
        let open = facts([probe(500, nil, nil)])
        #expect(!NetworkSpikeMarkerReport.compute(open, addBeganMicroseconds: 700, udpTimes: [[900]], timesPartial: false, tcpMatched: false).addSpanned)
        let noAdd = NetworkSpikeMarkerFacts(captureValid: true, controlsValid: true, cleanupClean: true, addReturnedMicroseconds: nil,
            keyVerifiedMicroseconds: nil, probingEndedMicroseconds: nil, probes: [probe(500, 900, .first)])
        let report = NetworkSpikeMarkerReport.compute(noAdd, addBeganMicroseconds: nil, udpTimes: [[800]], timesPartial: false, tcpMatched: false)
        #expect(report.firstObservedExposure == nil && report.lastObservedExposure == nil)
    }

    @Test("a secondary marker without a full window reports its coverage and stays inconclusive")
    func secondaryCoverage() {
        let f = facts(steady(), ended: 20_000_000)
        let secondary = f.secondaryMarker
        #expect(secondary != nil && secondary != f.primaryMarker)
        let evidence = NetworkSpikeMarker.window(after: secondary, facts: facts(steady(), ended: 11_000_000))
        #expect(!evidence.windowCovered)
        #expect(NetworkSpikeMarker.grade(facts(steady(), ended: 11_000_000), marker: secondary) == (.markerInconclusive, .inconclusive))
    }

    @Test("the report counts pre-marker exposure, late UDP emissions after the marker, span of the add, and partial timing")
    func report() {
        let probes = [probe(500, 2_000, .first, exposed: true), probe(1_300, 3_000, .first), probe(4_000, 5_000, .first)]
        let f = facts(probes)
        #expect(f.primaryMarker == 3_000)
        let report = NetworkSpikeMarkerReport.compute(f, addBeganMicroseconds: 700, udpTimes: [[1_500, 3_500, 4_200], [], [4_500]],
                                                      timesPartial: true, tcpMatched: true)
        #expect(report.preMarkerExposedProbes == 1 && report.lateUDPEmissions == 2 && report.packetTimesPartial)
        #expect(report.lateTCPTimingUnavailable && report.addSpanned)
        #expect(report.firstObservedExposure == 500 && report.lastObservedExposure == 3_500)
        let none = NetworkSpikeMarkerReport.compute(facts([]), addBeganMicroseconds: nil, udpTimes: [], timesPartial: false, tcpMatched: false)
        #expect(none.lateUDPEmissions == nil && !none.addSpanned && none.firstObservedExposure == nil)
    }

    // Worst-case magnitudes for every encoded field.
    private func widest(_ count: Int) -> (NetworkSpikeMarkerFacts, [[Int64]]) {
        let big: Int64 = 999_999_999_999
        let probes = (0..<count).map { _ in
            NetworkSpikeReplacementProbe(startMicroseconds: big, endMicroseconds: big, succeeded: true, answeredBy: .second, exposed: true)
        }
        let facts = NetworkSpikeMarkerFacts(captureValid: true, controlsValid: true, cleanupClean: true, addReturnedMicroseconds: big,
            keyVerifiedMicroseconds: big, probingEndedMicroseconds: big, lookupDeadlineMicroseconds: big, probes: probes)
        return (facts, Array(repeating: Array(repeating: big, count: NetworkSpikeMarkerProbeRow.maximumTimes), count: count))
    }

    @Test("the worker context at the 100-probe bound splits into chunks that each fit one worker frame and reassemble exactly")
    func frameBound() throws {
        let (facts, times) = widest(NetworkSpikeMarkerLimits.probes)
        let chunks = try NetworkSpikeMarkerContext.chunked(facts, addBeganMicroseconds: 999_999_999_999, udpTimes: times,
                                                           timesPartial: true, tcpMatched: true)
        #expect(chunks.count == 5 && chunks.map(\.rows.count) == [24, 24, 24, 24, 4])
        var assembly = NetworkSpikeMarkerAssembly()
        for chunk in chunks {
            let message = NetworkSpikeWorkerMessage.markerContext(chunk)
            #expect(try JSONEncoder().encode(message).count <= LaneMessageKind.setup.maximumBytes)
            guard case .markerContext(let decoded) = try NetworkSpikeWorkerMessage.decode(message.frame()) else {
                Issue.record("not a marker context"); return
            }
            try assembly.accept(decoded)
        }
        let result = try #require(assembly.result)
        #expect(result.facts == facts && result.udpTimes == times && result.timesPartial && result.tcpMatched)
        #expect(result.lastUDPTimes == Array(repeating: 999_999_999_999, count: NetworkSpikeMarkerLimits.probes))
        #expect(result.addBeganMicroseconds == 999_999_999_999)
        // More probes than the bound cannot be sent.
        let (over, overTimes) = widest(NetworkSpikeMarkerLimits.probes + 1)
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeMarkerContext.chunked(over, addBeganMicroseconds: nil, udpTimes: overTimes, timesPartial: false, tcpMatched: false)
        }
    }

    @Test("a probe's packet times keep the earliest four and mark the context partial; an empty case is one chunk")
    func timesAndEmpty() throws {
        let f = facts([probe(2_000, 3_000, .first)])
        let chunks = try NetworkSpikeMarkerContext.chunked(f, addBeganMicroseconds: 900, udpTimes: [[60, 10, 50, 20, 40, 30]],
                                                           timesPartial: false, tcpMatched: false)
        #expect(chunks.count == 1 && chunks[0].rows[0].udpTimes == [10, 20, 30, 40] && chunks[0].header?.timesPartial == true)
        // The latest observed packet survives truncation and is the reported last exposure.
        #expect(chunks[0].rows[0].lastUDPTime == 60)
        var single = NetworkSpikeMarkerAssembly()
        try single.accept(chunks[0])
        let r = try #require(single.result)
        let report = NetworkSpikeMarkerReport.compute(r.facts, addBeganMicroseconds: r.addBeganMicroseconds, udpTimes: r.udpTimes,
                                                      lastUDPTimes: r.lastUDPTimes, timesPartial: r.timesPartial, tcpMatched: r.tcpMatched)
        #expect(report.firstObservedExposure == 10 - 1_000 && report.lastObservedExposure == 60 - 1_000 && report.packetTimesPartial)
        #expect(throws: NetworkSpikeValidationError.self) {
            try NetworkSpikeMarkerContext.chunked(f, addBeganMicroseconds: nil, udpTimes: [], timesPartial: false, tcpMatched: false)
        }
        var assembly = NetworkSpikeMarkerAssembly()
        try assembly.accept(NetworkSpikeMarkerContext.chunked(facts([]), addBeganMicroseconds: nil, udpTimes: [], timesPartial: false,
                                                               tcpMatched: false)[0])
        #expect(assembly.result?.facts == facts([]) && assembly.result?.udpTimes == [])
    }

    @Test("reassembly refuses missing, repeated, reordered or miscounted chunks and anything after completion")
    func assemblyRefusals() throws {
        let (f, times) = widest(30)
        let chunks = try NetworkSpikeMarkerContext.chunked(f, addBeganMicroseconds: nil, udpTimes: times, timesPartial: false, tcpMatched: false)
        #expect(chunks.count == 2)
        var skipped = NetworkSpikeMarkerAssembly()
        #expect(throws: NetworkSpikeValidationError.self) { try skipped.accept(chunks[1]) }
        var repeated = NetworkSpikeMarkerAssembly()
        try repeated.accept(chunks[0])
        #expect(throws: NetworkSpikeValidationError.self) { try repeated.accept(chunks[0]) }
        #expect(repeated.result == nil)
        // A chunk whose row count disagrees with the header.
        let short = try NetworkSpikeMarkerContext(chunk: 1, chunks: 2, offset: 24, rows: Array(chunks[1].rows.prefix(1)), header: nil)
        var miscounted = NetworkSpikeMarkerAssembly()
        try miscounted.accept(chunks[0])
        #expect(throws: NetworkSpikeValidationError.self) { try miscounted.accept(short) }
        // A chunk count other than the header implies.
        let header = try #require(chunks[0].header)
        let wrongTotal = try NetworkSpikeMarkerContext(chunk: 0, chunks: 3, offset: 0, rows: chunks[0].rows, header: header)
        var total = NetworkSpikeMarkerAssembly()
        #expect(throws: NetworkSpikeValidationError.self) { try total.accept(wrongTotal) }
        var complete = NetworkSpikeMarkerAssembly()
        for chunk in chunks { try complete.accept(chunk) }
        #expect(complete.result != nil)
        #expect(throws: NetworkSpikeValidationError.self) { try complete.accept(chunks[1]) }
    }

    @Test("decoding validates rows, headers and chunk placement like the initializers")
    func decodeValidates() throws {
        let decoder = JSONDecoder()
        let probe = #"{"startMicroseconds":1,"succeeded":false,"exposed":false}"#
        let max = "9223372036854775807", min = "-9223372036854775808"
        let badRows = [
            #"{"probe":\#(probe),"udpTimes":[1,2,3,4,5],"lastUDPTime":5}"#,
            // Extreme times would overflow window, deadline and offset arithmetic.
            #"{"probe":{"startMicroseconds":\#(max),"succeeded":false,"exposed":false},"udpTimes":[]}"#,
            #"{"probe":{"startMicroseconds":1,"endMicroseconds":\#(max),"succeeded":true,"exposed":false},"udpTimes":[]}"#,
            #"{"probe":\#(probe),"udpTimes":[\#(min)],"lastUDPTime":0}"#,
            #"{"probe":\#(probe),"udpTimes":[1],"lastUDPTime":\#(max)}"#,
            // The latest time is present exactly with packet times, and not before them.
            #"{"probe":\#(probe),"udpTimes":[1]}"#, #"{"probe":\#(probe),"udpTimes":[],"lastUDPTime":1}"#,
            #"{"probe":\#(probe),"udpTimes":[5],"lastUDPTime":4}"#,
        ]
        for row in badRows {
            #expect(throws: NetworkSpikeValidationError.self) { try decoder.decode(NetworkSpikeMarkerProbeRow.self, from: Data(row.utf8)) }
        }
        #expect(try decoder.decode(NetworkSpikeMarkerProbeRow.self, from: Data(#"{"probe":\#(probe),"udpTimes":[-5,1],"lastUDPTime":9}"#.utf8))
                .lastUDPTime == 9)
        let chunk = try NetworkSpikeMarkerContext.chunked(facts([]), addBeganMicroseconds: nil, udpTimes: [], timesPartial: false,
                                                          tcpMatched: false)[0]
        let encoded = try #require(String(data: JSONEncoder().encode(chunk), encoding: .utf8))
        for (from, to) in [(#""probeCount":0"#, #""probeCount":101"#), (#""offset":0"#, #""offset":24"#), (#""chunks":1"#, #""chunks":6"#),
                           (#""addReturnedMicroseconds":1000"#, #""addReturnedMicroseconds":9223372036854775807"#),
                           (#""probingEndedMicroseconds":30000000"#, #""probingEndedMicroseconds":-1"#),
                           (#""lookupDeadlineMicroseconds":5000000"#, #""lookupDeadlineMicroseconds":9223372036854775807"#),
                           (#""lookupDeadlineMicroseconds":5000000"#, #""lookupDeadlineMicroseconds":0"#)] {
            #expect(encoded.contains(from))
            #expect(throws: NetworkSpikeValidationError.self) {
                try decoder.decode(NetworkSpikeMarkerContext.self, from: Data(encoded.replacingOccurrences(of: from, with: to).utf8))
            }
        }
        #expect(try decoder.decode(NetworkSpikeMarkerContext.self, from: Data(encoded.utf8)) == chunk)
    }
}

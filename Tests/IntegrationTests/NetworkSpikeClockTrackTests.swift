import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 18: capture wall time mapped onto the monotonic clock only
/// within a checked bound.
private func sample(_ monotonic: Int64, offset: Int64 = 1_000_000_000, width: Int64 = 20) -> NetworkSpikeClockTrack.Sample {
    .init(monotonicBefore: monotonic, wall: monotonic + width / 2 + offset, monotonicAfter: monotonic + width)
}

private func steady(_ count: Int = 5, offset: Int64 = 1_000_000_000) -> [NetworkSpikeClockTrack.Sample] {
    (0..<count).map { sample(Int64($0) * NetworkSpikeClockTrack.interval, offset: offset) }
}

struct NetworkSpikeClockTrackTests {
    @Test("a steady track maps a stamp to its monotonic time within the widest read plus the offset change")
    func steadyMapping() throws {
        let track = NetworkSpikeClockTrack(samples: steady())
        #expect(track.problem == nil)
        let stamp: Int64 = 1_000_000_000 + 150_010
        let range = try track.monotonic(ofWall: stamp).get()
        #expect(range.contains(150_000) && range.upperBound - range.lowerBound == 40)
        // A stamp on a sample's wall reading maps through that sample.
        #expect(try track.monotonic(ofWall: 1_000_000_000 + 10).get().contains(0))
        #expect(try track.monotonic(ofWall: 1_000_000_000 + 400_010).get().contains(400_000))
    }

    @Test("a slow drift within 1 ms per pair widens the bound by the change")
    func drift() throws {
        let samples = (0..<4).map { sample(Int64($0) * 100_000, offset: 1_000_000_000 + Int64($0) * 300) }
        let track = NetworkSpikeClockTrack(samples: samples)
        #expect(track.problem == nil)
        let range = try track.monotonic(ofWall: 1_000_000_000 + 50_010).get()
        #expect(range.upperBound - range.lowerBound == 2 * (20 + 300))
    }

    @Test("a step, a reversal, a slew above 1 ms, a gap, a wide read or a backwards read makes the track unusable")
    func unusable() {
        var stepped = steady(); stepped[3] = sample(300_000, offset: 1_000_000_000 + 1_001)
        var reversed = steady(); reversed[2] = sample(200_000, offset: 1_000_000_000 - 1_500)
        let gapped = [sample(0), sample(400_000)]
        var wide = steady(); wide[1] = sample(100_000, width: 1_001)
        let backwards = [sample(100_000), sample(0)]
        let cases: [([NetworkSpikeClockTrack.Sample], NetworkSpikeClockTrack.Problem)] = [
            ([], .tooFewSamples), ([sample(0)], .tooFewSamples), (stepped, .step), (reversed, .step), (gapped, .gap),
            (wide, .wideSample), (backwards, .notIncreasing),
            ([NetworkSpikeClockTrack.Sample(monotonicBefore: 10, wall: 5, monotonicAfter: 0), sample(100_000)], .notIncreasing),
        ]
        for (samples, problem) in cases {
            let track = NetworkSpikeClockTrack(samples: samples)
            #expect(track.problem == problem)
            #expect(track.monotonic(ofWall: 1_000_000_000 + 50_000) == .failure(problem))
        }
        // A wall clock that steps back by the sampling interval while the
        // offset change stays small cannot pass either: the wall must advance.
        let stalled = [sample(0), NetworkSpikeClockTrack.Sample(monotonicBefore: 100_000, wall: 1_000_000_000, monotonicAfter: 100_020)]
        #expect(NetworkSpikeClockTrack(samples: stalled).problem != nil)
    }

    @Test("a stamp outside the sampled span, or whose bound exceeds 1 ms, is refused")
    func refusals() {
        let track = NetworkSpikeClockTrack(samples: steady())
        #expect(track.monotonic(ofWall: 1_000_000_000 - 1) == .failure(.outsideSpan))
        #expect(track.monotonic(ofWall: 1_000_000_000 + 400_011) == .failure(.outsideSpan))
        // Within the per-pair limits, but read width plus offset change above 1 ms.
        let loose = [sample(0, width: 600), sample(100_000, offset: 1_000_000_000 + 500, width: 600)]
        let looseTrack = NetworkSpikeClockTrack(samples: loose)
        #expect(looseTrack.problem == nil)
        #expect(looseTrack.monotonic(ofWall: 1_000_000_000 + 50_000) == .failure(.unbounded))
    }

    @Test("readings at the edges of the integer range are refused as overflow, never trapped")
    func overflow() {
        let extreme = NetworkSpikeClockTrack.Sample(monotonicBefore: .min, wall: .max, monotonicAfter: .min + 10)
        #expect(NetworkSpikeClockTrack(samples: [extreme, sample(0)]).problem == .overflow)
        let far = [NetworkSpikeClockTrack.Sample(monotonicBefore: 0, wall: .min + 5, monotonicAfter: 10),
                   NetworkSpikeClockTrack.Sample(monotonicBefore: 100_000, wall: .max, monotonicAfter: 100_010)]
        #expect(NetworkSpikeClockTrack(samples: far).problem == .overflow)
    }
}

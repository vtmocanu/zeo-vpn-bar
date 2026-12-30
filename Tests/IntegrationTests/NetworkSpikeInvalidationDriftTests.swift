import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 18c's latency bracket and packet placement over synthetic samples.
struct NetworkSpikeInvalidationDriftTests {
    typealias Drift = NetworkSpikeInvalidationDrift
    typealias Sample = NetworkSpikeProductionReadiness.StatusSample
    typealias Packet = NetworkSpikeProductionReadiness.Packet

    /// Samples every 10 ms (2 ms each) from 0, configured before `change`.
    static func samples(until end: Int64, change: Int64?) -> [Sample] {
        stride(from: Int64(0), to: end, by: 10_000).map { start in
            Sample(start: start, end: start + 2_000, configured: change.map { start < $0 } ?? true)
        }
    }
    static let fault: ClosedRange<Int64> = 1_000_000...1_001_000

    @Test("The bracket runs from the last configured sample's start to the first non-configured one's end")
    func bracket() {
        let result = Drift.latency(samples: Self.samples(until: 3_000_000, change: 2_000_000), fault: Self.fault)
        // Last configured sample 1_990_000...1_992_000; first non-configured 2_000_000...2_002_000.
        #expect(result.latency == .bracket(989_000...1_002_000))
        #expect(result.end == 2_002_000)
    }

    @Test("A change in a sample overlapping the fault is reported as such")
    func overlap() {
        let samples = [Sample(start: 980_000, end: 990_000, configured: true), Sample(start: 1_000_500, end: 1_002_000, configured: false)]
        #expect(Drift.latency(samples: samples, fault: Self.fault).latency == .overlapsFault)
    }

    @Test("No configured state before the fault, a hole, no change, or disorder never yields a bracket")
    func unknowns() {
        #expect(Drift.latency(samples: Self.samples(until: 3_000_000, change: 500_000), fault: Self.fault).latency
                == .unknown(.notConfiguredBeforeFault))
        #expect(Drift.latency(samples: [], fault: Self.fault).latency == .unknown(.notConfiguredBeforeFault))
        var holed = Self.samples(until: 3_000_000, change: 2_000_000)
        holed.removeSubrange(150...160)
        #expect(Drift.latency(samples: holed, fault: Self.fault).latency == .unknown(.statusGap))
        // No change is unobserved only with samples through the cutoff.
        let cutoff = Self.fault.lowerBound + Drift.deadline
        #expect(Drift.latency(samples: Self.samples(until: cutoff, change: nil), fault: Self.fault).latency == .unobserved)
        #expect(Drift.latency(samples: Self.samples(until: 3_000_000, change: nil), fault: Self.fault).latency == .unknown(.notCovered))
        // A change in a reply completed after the cutoff does not count.
        let late = Self.samples(until: cutoff + 1_000_000, change: cutoff - 1_000)
        #expect(Drift.latency(samples: late, fault: Self.fault).latency == .unobserved)
        let inTime = Self.samples(until: cutoff + 1_000_000, change: cutoff - 20_000)
        #expect(Drift.latency(samples: inTime, fault: Self.fault).changed?.end ?? .max <= cutoff)
        var unchangedHoled = Self.samples(until: cutoff, change: nil)
        unchangedHoled.removeSubrange(150...160)
        #expect(Drift.latency(samples: unchangedHoled, fault: Self.fault).latency == .unknown(.statusGap))
        let reversed = Self.samples(until: 3_000_000, change: 2_000_000).reversed()
        #expect(Drift.latency(samples: Array(reversed), fault: Self.fault).latency == .unknown(.unordered))
    }

    @Test("Packets fall inside, across a boundary, after, before or untimed")
    func placement() {
        let samples = Self.samples(until: 3_000_000, change: 2_000_000)
        func packet(_ time: ClosedRange<Int64>?) -> Packet { .init(time: time, destination: .other) }
        // A packet without a time stands for its group; `untimed` is the real count.
        let probes: [Drift.Probe] = [.init(packets: [packet(1_100_000...1_100_100), packet(2_001_000...2_003_000)], untimed: 0),
                                     .init(packets: [], untimed: 0),
                                     .init(packets: [packet(2_500_000...2_500_100), packet(900_000...900_100),
                                                     packet(990_000...1_000_100), packet(nil)], untimed: 1)]
        let observed = Drift.observe(samples: samples, fault: Self.fault, probes: probes, clockVerified: true)
        #expect(observed.interval == 1_000_000...2_002_000)
        #expect(observed.changed == Sample(start: 2_000_000, end: 2_002_000, configured: false))
        #expect(observed.packets.inside == 1)
        #expect(observed.packets.crossing == 2)
        #expect(observed.packets.after == 1)
        #expect(observed.packets.before == 1)
        #expect(observed.packets.untimed == 1)
        #expect(observed.packets.total == 6)
        #expect(observed.exposedProbes == 2)
        // Without a verified clock every packet is untimed.
        let unverified = Drift.observe(samples: samples, fault: Self.fault, probes: probes, clockVerified: false)
        #expect(unverified.packets.untimed == 6)
        // Unobserved: the interval runs to the deadline.
        let cutoff = Self.fault.lowerBound + Drift.deadline
        let unchanged = Drift.observe(samples: Self.samples(until: cutoff, change: nil), fault: Self.fault, probes: [], clockVerified: true)
        #expect(unchanged.interval == 1_000_000...cutoff)
        // Grouped untimed questions keep their actual count.
        let grouped = Drift.observe(samples: samples, fault: Self.fault,
                                    probes: [.init(packets: [packet(nil), packet(nil)], untimed: 7)], clockVerified: true)
        #expect(grouped.packets.untimed == 7 && grouped.packets.total == 7 && grouped.exposedProbes == 1)
        // A status refusal leaves timing unknown and keeps every match.
        let refused = Drift.observe(samples: nil, fault: Self.fault, probes: probes, clockVerified: true)
        #expect(refused.latency == .unknown(.statusRefused) && refused.interval == nil)
        #expect(refused.packets.untimed == 6 && refused.packets.total == 6 && refused.exposedProbes == 2)
        // A latency the samples cannot place gives no interval either.
        let uncovered = Drift.observe(samples: Self.samples(until: 3_000_000, change: nil), fault: Self.fault, probes: probes,
                                      clockVerified: true)
        #expect(uncovered.interval == nil && uncovered.packets.untimed == 6)
    }
}

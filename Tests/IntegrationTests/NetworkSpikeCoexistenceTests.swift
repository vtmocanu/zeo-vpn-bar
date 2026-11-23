import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 13 stage 1 outcome rules. Nothing here needs root.
struct NetworkSpikeCoexistenceTests {
    private func phase(_ kind: NetworkSpikeCoexistencePhaseKind = .scopedWithGuard, preflight: Bool? = true,
                       writes: [NetworkSpikeCoexistenceWrite]? = nil, coexistence: Bool? = nil, noCoexistenceRead: Bool = false,
                       udp: NetworkSpikeCoexistenceEvidence = .passed, tcp: NetworkSpikeCoexistenceEvidence = .passed,
                       path: NetworkSpikeCoexistenceEvidence = .passed, covered: Bool = true) -> NetworkSpikeCoexistencePhase {
        let n = NetworkSpikeCoexistencePhase.expectedWrites(kind)
        return .init(kind: kind, preflightClear: preflight, writes: writes ?? Array(repeating: .accepted, count: n),
                     coexistenceVerified: noCoexistenceRead ? nil : coexistence ?? (kind == .scopedWithGuard ? true : nil),
                     udpSeed: udp, tcpSeed: tcp, tunnelPath: path, captureCovered: covered)
    }

    @Test("A phase is admitted only with clear preflight, every expected write exact, coexistence, both seeds and a tunnel path")
    func admitted() {
        for kind in NetworkSpikeCoexistencePhaseKind.allCases { #expect(phase(kind).outcome == .admitted) }
        #expect(NetworkSpikeCoexistencePhase.expectedWrites(.unscopedBaseline) == 1 && NetworkSpikeCoexistencePhase.expectedWrites(.scopedWithGuard) == 2)
    }

    @Test("A foreign row is blocked, never a shape result")
    func blocked() {
        #expect(phase(preflight: false).outcome == .blocked)
        #expect(phase(writes: [.accepted, .foreign]).outcome == .blocked)
        #expect(phase(.scopedOnly, writes: [.foreign]).outcome == .blocked)
    }

    @Test("Harness failures, unavailable evidence and unexpected readback are inconclusive, not evidence against the shape")
    func inconclusive() {
        #expect(phase(preflight: nil).outcome == .inconclusive)
        #expect(phase(covered: false).outcome == .inconclusive)
        #expect(phase(writes: [.accepted, .failed]).outcome == .inconclusive)
        #expect(phase(writes: [.unexpectedReadback, .accepted]).outcome == .inconclusive)
        #expect(phase(writes: [.accepted]).outcome == .inconclusive)
        #expect(phase(writes: [.accepted, .accepted, .accepted]).outcome == .inconclusive)
        #expect(phase(noCoexistenceRead: true).outcome == .inconclusive)
        // A harness failure outranks a seed result.
        #expect(phase(writes: [.accepted, .failed], udp: .failed).outcome == .inconclusive)
    }

    @Test("An actual refusal, missing coexistence, or a failed seed or path is not admitted under the tested conditions")
    func notAdmitted() {
        #expect(phase(writes: [.accepted, .refused(17)]).outcome == .notAdmitted)
        #expect(phase(.scopedOnly, writes: [.refused(22)]).outcome == .notAdmitted)
        #expect(phase(coexistence: false).outcome == .notAdmitted)
        #expect(phase(udp: .failed).outcome == .notAdmitted)
        #expect(phase(tcp: .failed).outcome == .notAdmitted)
        #expect(phase(path: .failed).outcome == .notAdmitted)
    }

    @Test("Missing seed or path evidence is inconclusive, distinct from a completed negative result")
    func missingEvidence() {
        #expect(phase(udp: .unavailable).outcome == .inconclusive && phase(udp: .failed).outcome == .notAdmitted)
        #expect(phase(tcp: .unavailable).outcome == .inconclusive && phase(tcp: .failed).outcome == .notAdmitted)
        #expect(phase(path: .unavailable).outcome == .inconclusive && phase(path: .failed).outcome == .notAdmitted)
        // Unavailable outranks a measured failure elsewhere in the phase.
        #expect(phase(udp: .failed, path: .unavailable).outcome == .inconclusive)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: phase(.unscopedBaseline), candidate: phase(tcp: .unavailable)) == .inconclusive)
    }

    @Test("The candidate counts only beside an admitted baseline; blocked and inconclusive candidates stay as they are")
    func candidate() {
        let baseline = phase(.unscopedBaseline)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: baseline, candidate: phase()) == .admitted)
        #expect(NetworkSpikeInterpretation.coexistence(baseline: baseline, candidate: phase(udp: .failed)) == .notAdmitted)
        for failed in [phase(.unscopedBaseline, udp: .failed), phase(.unscopedBaseline, preflight: nil), phase(.unscopedBaseline, preflight: false)] {
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase()) == .fixtureFailure)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(udp: .failed)) == .fixtureFailure)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(preflight: false)) == .blocked)
            #expect(NetworkSpikeInterpretation.coexistence(baseline: failed, candidate: phase(covered: false)) == .inconclusive)
        }
    }
}

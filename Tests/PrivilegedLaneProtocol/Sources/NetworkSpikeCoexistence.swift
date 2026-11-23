import Foundation

/// Measurement 13, stage 1: whether the host guard and a tunnel-scoped host
/// route for the same server can coexist, with a healthy DNS-only path.
/// Admission is coexistence plus healthy packet paths only: it establishes
/// neither guard selection after a failure nor confinement.
public enum NetworkSpikeCoexistencePhaseKind: String, Codable, CaseIterable, Sendable {
    /// Unscoped tunnel route, no guard: the fixture baseline.
    case unscopedBaseline
    /// Tunnel-scoped host route, no guard.
    case scopedOnly
    /// Host guard, then the tunnel-scoped host route: the candidate.
    case scopedWithGuard
}

public enum NetworkSpikeCoexistenceOutcome: String, Codable, Sendable {
    /// Every write accepted with exact readback, both rows verified where
    /// relevant, healthy UDP and TCP seeds through the tunnel, no physical path.
    case admitted
    /// An actual kernel refusal, or a failed seed or physical path, under the
    /// tested conditions. Not a general statement about scoped routing.
    case notAdmitted
    /// A foreign row in a key the phase needs. Never replaced or adopted.
    case blocked
    /// Missing or incomplete evidence, a failed grant, an unavailable read, an
    /// unexpected readback, or any other harness failure.
    case inconclusive
    /// The candidate phase ran but the fixture baseline was not admitted for
    /// this API, so its result cannot be attributed to the candidate.
    case fixtureFailure
}

/// One measured item of evidence: a completed positive or negative result, or
/// evidence that could not be obtained, which is never a negative result.
public enum NetworkSpikeCoexistenceEvidence: String, Codable, Sendable { case passed, failed, unavailable }

/// One write of a phase, as attempted.
public enum NetworkSpikeCoexistenceWrite: Equatable, Sendable {
    /// Accepted by the kernel and read back exactly.
    case accepted
    /// The kernel refused the write; its errno is kept.
    case refused(Int32)
    /// Accepted, but the readback did not match the frozen expectation. The
    /// entry is preserved as uncertain ownership.
    case unexpectedReadback
    /// A row already in the key before the write.
    case foreign
    /// The write could not be attempted or confirmed (grant, read, harness).
    case failed
}

/// The evidence one phase gathered for one API.
public struct NetworkSpikeCoexistencePhase: Equatable, Sendable {
    public let kind: NetworkSpikeCoexistencePhaseKind
    /// Preflight saw no foreign row for the keys this phase needs; nil when
    /// the preflight read was unavailable or incomplete.
    public let preflightClear: Bool?
    public let writes: [NetworkSpikeCoexistenceWrite]
    /// For the candidate: both exact rows read back together after both writes.
    /// Nil for phases with one row.
    public let coexistenceVerified: Bool?
    /// A UDP answer and a TCP-grade answer from the server through the tunnel.
    public let udpSeed: NetworkSpikeCoexistenceEvidence
    public let tcpSeed: NetworkSpikeCoexistenceEvidence
    /// The capture saw the seeds' queries on the tunnel and none matched on the
    /// physical path.
    public let tunnelPath: NetworkSpikeCoexistenceEvidence
    public let captureCovered: Bool

    public init(kind: NetworkSpikeCoexistencePhaseKind, preflightClear: Bool?, writes: [NetworkSpikeCoexistenceWrite],
                coexistenceVerified: Bool?, udpSeed: NetworkSpikeCoexistenceEvidence, tcpSeed: NetworkSpikeCoexistenceEvidence,
                tunnelPath: NetworkSpikeCoexistenceEvidence, captureCovered: Bool) {
        self.kind = kind; self.preflightClear = preflightClear; self.writes = writes; self.coexistenceVerified = coexistenceVerified
        self.udpSeed = udpSeed; self.tcpSeed = tcpSeed; self.tunnelPath = tunnelPath; self.captureCovered = captureCovered
    }

    /// The writes each phase must make, in order.
    public static func expectedWrites(_ kind: NetworkSpikeCoexistencePhaseKind) -> Int { kind == .scopedWithGuard ? 2 : 1 }

    /// This phase's own outcome, before any baseline dependency.
    public var outcome: NetworkSpikeCoexistenceOutcome {
        if preflightClear == false || writes.contains(.foreign) { return .blocked }
        guard preflightClear == true, captureCovered else { return .inconclusive }
        if writes.contains(.failed) || writes.contains(.unexpectedReadback) { return .inconclusive }
        if writes.contains(where: { if case .refused = $0 { return true }; return false }) { return .notAdmitted }
        guard writes.count == Self.expectedWrites(kind), writes.allSatisfy({ $0 == .accepted }) else { return .inconclusive }
        if kind == .scopedWithGuard {
            guard let coexistenceVerified else { return .inconclusive }
            if !coexistenceVerified { return .notAdmitted }
        }
        let evidence = [udpSeed, tcpSeed, tunnelPath]
        if evidence.contains(.unavailable) { return .inconclusive }
        return evidence.allSatisfy { $0 == .passed } ? .admitted : .notAdmitted
    }
}

extension NetworkSpikeInterpretation {
    /// The candidate's outcome for one API. Each phase is recorded on its own;
    /// the scoped-only phase does not predict the candidate. The candidate
    /// counts only beside an admitted fixture baseline; a blocked or
    /// inconclusive candidate stays as it is.
    public static func coexistence(baseline: NetworkSpikeCoexistencePhase,
                                   candidate: NetworkSpikeCoexistencePhase) -> NetworkSpikeCoexistenceOutcome {
        let own = candidate.outcome
        guard own == .admitted || own == .notAdmitted else { return own }
        return baseline.outcome == .admitted ? own : .fixtureFailure
    }
}

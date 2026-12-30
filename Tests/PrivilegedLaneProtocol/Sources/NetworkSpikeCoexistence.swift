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
    /// The write could not be attempted (grant, identity, harness).
    case failed
    /// The write may or may not have happened: sent without a matching reply,
    /// or acknowledged but not read back. The intent is kept for guarded cleanup.
    case uncertain
}

/// Where a native guard or scoped route write stopped (the native
/// ZEOVPN_LANE_WRITE_STAGE values).
public enum NetworkSpikeWriteStage: Int32, Codable, Sendable {
    case precheck = 1, send, reply, kernel, done
}

extension NetworkSpikeCoexistenceWrite {
    /// One write's evidence from its native stage, errno and a fresh readback
    /// of its key. Only the kernel's own refusal with the key read back absent
    /// is a refusal; a lost acknowledgement is never one.
    public static func classify(stage: NetworkSpikeWriteStage, errno code: Int32, readback: NetworkSpikeResourceState) -> Self {
        switch stage {
        case .done:
            switch readback {
            case .matches: return .accepted
            case .changed: return .unexpectedReadback
            case .absent, .unavailable: return .uncertain
            }
        case .precheck: return code == EEXIST ? .foreign : .failed
        case .send, .reply: return .uncertain
        case .kernel:
            if code == EEXIST { return .foreign }
            return readback == .absent ? .refused(code) : .uncertain
        }
    }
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
    /// The published entry rendered in the resolver configuration before the
    /// seeds. Nil when the phase never published.
    public let publicationRendered: Bool?
    /// A UDP answer and a TCP-grade answer from the server through the tunnel.
    public let udpSeed: NetworkSpikeCoexistenceEvidence
    public let tcpSeed: NetworkSpikeCoexistenceEvidence
    /// The capture saw the seeds' queries on the tunnel and none matched on the
    /// physical path.
    public let tunnelPath: NetworkSpikeCoexistenceEvidence
    public let captureCovered: Bool

    public init(kind: NetworkSpikeCoexistencePhaseKind, preflightClear: Bool?, writes: [NetworkSpikeCoexistenceWrite],
                coexistenceVerified: Bool?, publicationRendered: Bool?, udpSeed: NetworkSpikeCoexistenceEvidence,
                tcpSeed: NetworkSpikeCoexistenceEvidence, tunnelPath: NetworkSpikeCoexistenceEvidence, captureCovered: Bool) {
        self.kind = kind; self.preflightClear = preflightClear; self.writes = writes; self.coexistenceVerified = coexistenceVerified
        self.publicationRendered = publicationRendered
        self.udpSeed = udpSeed; self.tcpSeed = tcpSeed; self.tunnelPath = tunnelPath; self.captureCovered = captureCovered
    }

    /// The writes each phase must make, in order.
    public static func expectedWrites(_ kind: NetworkSpikeCoexistencePhaseKind) -> Int { kind == .scopedWithGuard ? 2 : 1 }

    /// This phase's own outcome, before any baseline dependency.
    public var outcome: NetworkSpikeCoexistenceOutcome {
        if preflightClear == false || writes.contains(.foreign) { return .blocked }
        guard preflightClear == true, captureCovered else { return .inconclusive }
        if writes.contains(.failed) || writes.contains(.unexpectedReadback) || writes.contains(.uncertain) { return .inconclusive }
        if writes.contains(where: { if case .refused = $0 { return true }; return false }) { return .notAdmitted }
        guard writes.count == Self.expectedWrites(kind), writes.allSatisfy({ $0 == .accepted }) else { return .inconclusive }
        if kind == .scopedWithGuard {
            guard let coexistenceVerified else { return .inconclusive }
            if !coexistenceVerified { return .notAdmitted }
        }
        // Without the intended DNS configuration rendered, no seed or path
        // result can be attributed to the shape.
        guard publicationRendered == true else { return .inconclusive }
        // Measured physical exposure is a result on its own; otherwise missing
        // evidence is never read as a negative one.
        if tunnelPath == .failed { return .notAdmitted }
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

extension NetworkSpikeCoexistencePhaseKind {
    /// The record variant for every record of this phase.
    public var variant: NetworkSpikeVariant {
        switch self {
        case .unscopedBaseline: .coexistenceUnscoped
        case .scopedOnly: .coexistenceScopedOnly
        case .scopedWithGuard: .coexistenceGuarded
        }
    }
}

extension NetworkSpikeCoexistenceOutcome {
    /// The record observation for this outcome.
    public var observation: NetworkSpikeObservation {
        switch self {
        case .admitted: .coexistenceAdmitted
        case .notAdmitted: .coexistenceNotAdmitted
        case .blocked: .coexistenceBlocked
        case .inconclusive: .coexistenceInconclusive
        case .fixtureFailure: .coexistenceFixtureFailure
        }
    }
    /// Only admitted and not admitted are observations of the shape.
    public var disposition: NetworkSpikeDisposition { self == .admitted || self == .notAdmitted ? .observed : .inconclusive }
}

extension NetworkSpikeCoexistenceEvidence {
    /// A seed's evidence from its lookup: unavailable when the lookup's own
    /// prerequisites (capture, fixture, coverage) did not hold.
    public static func seed(valid: Bool, answered: Bool) -> Self { valid ? (answered ? .passed : .failed) : .unavailable }
    /// The packet path from a seed's capture. Capture integrity is judged
    /// apart from the traffic it saw: with an intact capture, any physical
    /// exposure (a matched UDP query, a physical SYN or TCP stream evidence)
    /// is a measured failure; a clean path also needs fixture receipts.
    public static func path(capture: NetworkSpikeCaptureCounts?, receipts: Bool) -> Self {
        guard let capture, capture.integrityIntact else { return .unavailable }
        if capture.physicalExposure { return .failed }
        return receipts ? .passed : .unavailable
    }
}

extension NetworkSpikeCaptureCounts {
    /// Nothing dropped or uninspectable, no interface change and a clean TCP
    /// reduction. Unlike `invalidatesCase`, observed physical traffic does not
    /// count against integrity.
    public var integrityIntact: Bool {
        droppedPackets == 0 && uninspectablePackets == 0 && !interfaceSetChanged && tcp?.invalidatesCase != true
    }
    /// Physical evidence of the lookup: a matched UDP query, a physical SYN, or
    /// any server, other, control or matched TCP stream evidence.
    public var physicalExposure: Bool {
        matchedPhysicalUDPQueries > 0 || physicalTCPSYNs > 0
            || (tcp.map { [$0.serverTCPSYNs, $0.otherTCPSYNs, $0.serverTCPDataSegments, $0.otherTCPDataSegments,
                           $0.controlTCPSegments, $0.matchedPhysicalTCPQueries].contains { $0 > 0 } } ?? false)
    }
}

/// Every exact host row for the second server in one complete route dump, by
/// scope and whatever its flags, with the host guard's and the scoped route's
/// states from the same dump.
public struct NetworkSpikeHostKeys: Equatable, Sendable {
    public let complete: Bool
    public let unscoped: UInt32
    public let tunnelScoped: UInt32
    public let otherScoped: UInt32
    public let clonesElsewhere: UInt32
    public let guardState: NetworkSpikeResourceState
    public let routeState: NetworkSpikeResourceState

    public init(complete: Bool, unscoped: UInt32, tunnelScoped: UInt32, otherScoped: UInt32, clonesElsewhere: UInt32,
                guardState: Int32, routeState: Int32) {
        func state(_ value: Int32) -> NetworkSpikeResourceState {
            switch value { case 0: .absent; case 1: .matches; case 2: .changed; default: .unavailable }
        }
        self.complete = complete; self.unscoped = unscoped; self.tunnelScoped = tunnelScoped; self.otherScoped = otherScoped
        self.clonesElsewhere = clonesElsewhere; self.guardState = state(guardState); self.routeState = state(routeState)
    }

    /// Before any write: no host row for the server in any scope, usable or
    /// not. A foreign row scoped elsewhere is another kernel key but can still
    /// change the path under test. The one explicit exception is a kernel host
    /// clone scoped to another interface, a cache the spike never creates or
    /// removes. Nil when the dump was not complete.
    public var preflightClear: Bool? { complete ? unscoped == 0 && tunnelScoped == 0 && otherScoped == 0 : nil }
    /// After the candidate's writes, in one snapshot: exactly the host guard in
    /// the unscoped key, exactly the scoped route in the tunnel's key, and no
    /// foreign host row in another scope (clones excepted, as at preflight).
    /// Nil when the dump was not complete or a state could not be read.
    public var coexistence: Bool? {
        guard complete, guardState != .unavailable, routeState != .unavailable else { return nil }
        return unscoped == 1 && tunnelScoped == 1 && otherScoped == 0 && guardState == .matches && routeState == .matches
    }
}

extension NetworkSpikeCoexistencePhase {
    /// A phase publishes its DNS entry only after its rows are verified: the
    /// candidate only after verified coexistence in one complete snapshot.
    public static func mayPublish(_ kind: NetworkSpikeCoexistencePhaseKind, coexistence: Bool?) -> Bool {
        kind != .scopedWithGuard || coexistence == true
    }
}

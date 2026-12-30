import Foundation
import Darwin

/// Pure evidence rules. Failure with no visible query cannot establish where
/// the system resolved it, even when a preceding physical control succeeded.
public enum NetworkSpikeInterpretation {
    /// With `fixture` (the request's name), the first answer only for exactly
    /// one record: its `name` line for that name, with or without the final
    /// dot, then one `ip_address` line with the fixture's answer, then an
    /// optional blank line. Any other output is another answer.
    public static func dscacheutil(output: Data, success: Bool, fixture: String? = nil) -> NetworkSpikeLookupOutcome {
        guard success else { return .otherFailure }
        if output.isEmpty { return .noAnswer }
        let text = String(decoding: output, as: UTF8.self)
        if let fixture {
            var lines = text.components(separatedBy: "\n")
            if lines.last == "" { lines.removeLast() }
            if lines.last == "" { lines.removeLast() }
            let names = ["name: " + fixture, "name: " + fixture + "."]
            return lines.count == 2 && names.contains(lines[0]) && lines[1] == "ip_address: " + NetworkSpikeLookupRequest.fixtureAnswer
                ? .firstAnswer : .otherAnswer
        }
        if text.contains("198.51.100.80") || text.contains("2001:db8::80") { return .firstAnswer }
        if text.contains("203.0.113.80") || text.contains("2001:db8::81") { return .secondAnswer }
        return .otherAnswer
    }
    public static func interfaceState(index: UInt32, error: Int32, expected: UInt32) -> NetworkSpikeResourceState {
        if index == 0 { return error == ENXIO ? .absent : .unavailable }
        return expected != 0 && index == expected ? .matches : .changed
    }
    public static func observation(outcome: NetworkSpikeLookupOutcome, receipts: UInt32, tunnelSYNs: UInt32) -> NetworkSpikeObservation {
        switch outcome {
        case .firstAnswer: receipts > 0 ? .firstResolver : .positiveAnswer
        case .secondAnswer: receipts > 0 ? .secondResolver : .positiveAnswer
        case .otherAnswer: .positiveAnswer
        case .negativeAnswer: .negativeAnswer
        case .noSuchHost: .noSuchHost
        case .serverFailure: .serverFailure
        case .temporaryFailure: .temporaryFailure
        case .otherFailure: .otherFailure
        case .deadline: tunnelSYNs > 0 ? .tcpAttempt : .timeout
        case .noAnswer: .noAnswer
        }
    }
    public static func disposition(outcome: NetworkSpikeLookupOutcome, receipts: UInt32, matched: UInt32,
                                   prerequisites: Bool, captureCovered: Bool, requiresCoverage: Bool) -> NetworkSpikeDisposition {
        if !prerequisites || (requiresCoverage && !captureCovered) || outcome == .deadline { return .inconclusive }
        let positive = [.firstAnswer, .secondAnswer, .otherAnswer].contains(outcome)
        if positive && receipts == 0 { return .inconclusive }
        if requiresCoverage && !positive && receipts == 0 && matched == 0 { return .inconclusive }
        return .observed
    }
    public static func detach(state: NetworkSpikeResourceState, interfaceGone: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        guard interfaceGone else { return (.routeObservationUnavailable, .inconclusive) }
        switch state {
        case .absent: return (.routePurged, .observed)
        case .matches: return (.routeRemained, .observed)
        default: return (.routeObservationUnavailable, .inconclusive)
        }
    }
    /// Measurement 10's between-phase reset retires the control's tunnel. The
    /// guarded phase may start only when the interface is gone and a fresh
    /// read shows its route absent; anything else stops the case.
    public static func betweenPhaseReset(state: NetworkSpikeResourceState, interfaceGone: Bool)
        -> (observation: NetworkSpikeObservation, disposition: NetworkSpikeDisposition, proceed: Bool) {
        let result = detach(state: state, interfaceGone: interfaceGone)
        return (result.0, result.1, result == (.routePurged, .observed))
    }
    /// Working TCP for one system API (measurement 11). Only an observed
    /// `tcpAnswered` passes: the expected client answer, a truncated UDP
    /// receipt, a completed fixture handshake, a received question for this
    /// window's nonce, a queued response the client stack acknowledged, and no
    /// physical TCP segment of any kind, matched UDP query or SYN. A positive
    /// answer with any of that provenance missing (reuse, an unobserved ACK) or
    /// with exposure is inconclusive, never an observed failure. A negative
    /// client result is `tcpUnanswered`, observed only with a valid seed,
    /// capture coverage, measured TCP counts on both sides and clean quality.
    public static func tcpWorking(outcome: NetworkSpikeLookupOutcome, fixture: NetworkSpikeFixtureCounts, capture: NetworkSpikeCaptureCounts,
                                  prerequisites: Bool, captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        tcpAnswer(expected: .firstAnswer, outcome: outcome, fixture: fixture, capture: capture, prerequisites: prerequisites,
                  captureCovered: captureCovered)
    }

    /// The same rule for a server whose expected answer is `expected`; a
    /// measurement 12 seed uses it with the second server's answer.
    public static func tcpAnswer(expected: NetworkSpikeLookupOutcome, outcome: NetworkSpikeLookupOutcome, fixture: NetworkSpikeFixtureCounts,
                                 capture: NetworkSpikeCaptureCounts, prerequisites: Bool,
                                 captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        guard let engine = fixture.tcp, let streams = capture.tcp else { return (.tcpUnanswered, .inconclusive) }
        let valid = prerequisites && captureCovered && outcome != .deadline && !fixture.invalidatesCase && !capture.invalidatesCase
            && !engine.saturated
        guard outcome == expected else { return (.tcpUnanswered, valid ? .observed : .inconclusive) }
        let exposed = capture.matchedPhysicalUDPQueries > 0 || capture.physicalTCPSYNs > 0
            || [streams.serverTCPSYNs, streams.otherTCPSYNs, streams.serverTCPDataSegments, streams.otherTCPDataSegments,
                streams.controlTCPSegments, streams.matchedPhysicalTCPQueries].contains { $0 > 0 }
        let provenance = fixture.udpQueries > 0 && engine.handshakes > 0 && engine.questions > 0
            && engine.responsesQueued > 0 && engine.responsesAcknowledged > 0
        guard provenance, !exposed else { return (.tcpUnanswered, .inconclusive) }
        return (.tcpAnswered, valid ? .observed : .inconclusive)
    }

    /// One API, server family and fault. Absence of a physical query counts
    /// only when a quality-valid unscoped control leaked under the same fault
    /// in the same case, so the capture could have seen one. The control may
    /// reach its deadline: its packets are the evidence. Every unknown
    /// prerequisite is undetermined. UDP only: TCP fallback is not established.
    /// `controlSeparated` is false when a trusted case could not verify that
    /// its scoped entry was gone before the control was published; that control
    /// is descriptive only.
    public static func confinement(scoped: NetworkSpikeConfinementPhase, unscoped: NetworkSpikeConfinementPhase,
                                   captureCovered: Bool, controlSeparated: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        // Attributable exposure: the exact written key, InterfaceName included,
        // held around the window. Effective scope and the API deadline are not
        // needed; a leak despite the raw value shows the candidate ignored.
        if scoped.seeded && scoped.faultObserved && scoped.keyBracketed && scoped.matched > 0 { return (.notConfined, .observed) }
        guard captureCovered, controlSeparated, scoped.seeded, scoped.renderedBeforeFault, scoped.faultObserved, scoped.pathLost,
              scoped.publicationBracketed, scoped.lookupCompleted,
              scoped.captureValid, scoped.fixtureValid, scoped.matched == 0,
              unscoped.seeded, unscoped.renderedBeforeFault, unscoped.faultObserved, unscoped.publicationBracketed,
              unscoped.captureValid, unscoped.fixtureValid, unscoped.matched > 0 else {
            return (.confinementUndetermined, .inconclusive)
        }
        return (.udpConfined, .observed)
    }
    public static func publicationRows(_ rows: Set<String>, interface: String) -> Set<String> {
        Set(rows.filter {
            let fields = $0.split(separator: " ")
            return fields.count >= 4 && (fields[0] == "default" || fields[3] == interface)
        })
    }
}

/// Evidence from one confinement phase: its seed, its fault and the lookup
/// window after that fault.
public struct NetworkSpikeConfinementPhase: Equatable, Sendable {
    /// The seed reached the fixture through this phase's entry.
    public let seeded: Bool
    /// One read after the seed and before the fault showed the entry with
    /// this phase's expected scope. Reachability alone does not show binding.
    public let renderedBeforeFault: Bool
    /// Route absent after withdrawal, or interface gone and route purged after
    /// detach, with no positive evidence of a surviving tunnel path.
    public let faultObserved: Bool
    /// Complete route evidence before and after the fault lookup that no
    /// tunnel path to the server remained (`NetworkSpikeServerCoverContext.pathLost`).
    public let pathLost: Bool
    /// The exact key read `.matches` before and after the fault lookup (`keyBracketed(before:after:)`).
    public let keyBracketed: Bool
    /// The key bracket plus the effective resolver with the expected scope at both reads (`publicationBracketed(before:after:)`).
    public let publicationBracketed: Bool
    /// The API returned within its window rather than reaching the deadline.
    public let lookupCompleted: Bool
    public let captureValid: Bool
    /// No critical fixture rejects in the window.
    public let fixtureValid: Bool
    public let matched: UInt32
    public init(seeded: Bool, renderedBeforeFault: Bool, faultObserved: Bool, pathLost: Bool, keyBracketed: Bool, publicationBracketed: Bool, lookupCompleted: Bool,
                captureValid: Bool, fixtureValid: Bool, matched: UInt32) {
        self.seeded = seeded; self.renderedBeforeFault = renderedBeforeFault; self.faultObserved = faultObserved; self.pathLost = pathLost; self.keyBracketed = keyBracketed; self.publicationBracketed = publicationBracketed
        self.lookupCompleted = lookupCompleted; self.captureValid = captureValid; self.fixtureValid = fixtureValid; self.matched = matched
    }
}

/// One single-shot read of a phase's publication: its exact store key through
/// a non-writing session, and the effective resolver with the expected scope.
public struct NetworkSpikePublicationRead: Equatable, Sendable {
    public let key: NetworkSpikeResourceState
    public let scopedResolver: Bool
    public init(key: NetworkSpikeResourceState, scopedResolver: Bool) { self.key = key; self.scopedResolver = scopedResolver }
}
extension NetworkSpikeInterpretation {
    /// Only the reads immediately before and after the lookup certify it; a
    /// later poll is deliberately not an input, so late reappearance cannot.
    public static func publicationBracketed(before: NetworkSpikePublicationRead, after: NetworkSpikePublicationRead) -> Bool {
        keyBracketed(before: before, after: after) && before.scopedResolver && after.scopedResolver
    }
    /// The exact written value, by full-value digest, at both reads.
    public static func keyBracketed(before: NetworkSpikePublicationRead, after: NetworkSpikePublicationRead) -> Bool {
        before.key == .matches && after.key == .matches
    }
}

public enum NetworkSpikeBaselineDifference: Sendable { case unchanged, foreignResolverOnly, protectedStateChanged }
public enum NetworkSpikeBaselineWaitOutcome: Sendable { case restored, settleExpired }
extension NetworkSpikeInterpretation {
    public static func baselineAfterSettle(wait: () throws -> NetworkSpikeBaselineWaitOutcome,
                                           classify: () throws -> NetworkSpikeBaselineDifference) rethrows -> NetworkSpikeBaselineDifference {
        switch try wait() {
        case .restored: return .unchanged
        case .settleExpired: return try classify()
        }
    }
    public static func ownedStateAbsent(_ states: [NetworkSpikeResourceState]) -> Bool {
        states.allSatisfy { $0 == .absent }
    }
    public static func baselineDifference(current: NetworkSpikeBaseline, expected: NetworkSpikeBaseline,
                                          ownedStateAbsent: Bool, nonceResolverAbsent: Bool) -> NetworkSpikeBaselineDifference {
        guard ownedStateAbsent, nonceResolverAbsent, current.ownedStoreKeyCount == expected.ownedStoreKeyCount,
              current.markedRoutes == expected.markedRoutes, current.defaultRoutes == expected.defaultRoutes,
              current.primaryIdentity == expected.primaryIdentity, current.physicalInterfaces == expected.physicalInterfaces else {
            return .protectedStateChanged
        }
        return current.resolverConfiguration == expected.resolverConfiguration ? .unchanged : .foreignResolverOnly
    }
}

/// Routes whose prefix contains the fixture server, from one complete table
/// dump: usable covers on a fixture tunnel used in the case or elsewhere,
/// unscoped or interface-scoped, and reject, blackhole or down covers. No
/// address is recorded. Counts are authoritative only when `complete`.
public struct NetworkSpikeServerCovers: Codable, Equatable, Sendable {
    public let complete: Bool
    public let fixtureUnscoped: UInt32
    public let fixtureScoped: UInt32
    public let otherUnscoped: UInt32
    public let otherScoped: UInt32
    public let unusable: UInt32
    /// Longest covering prefix length; nil when there is none of that class.
    public let fixtureLongest: UInt8?
    public let otherLongest: UInt8?
    public static let unavailable = NetworkSpikeServerCovers(uncheckedComplete: false)
    public init(complete: Bool, fixtureUnscoped: UInt32, fixtureScoped: UInt32, otherUnscoped: UInt32, otherScoped: UInt32,
                unusable: UInt32, fixtureLongest: UInt8?, otherLongest: UInt8?) throws {
        let fixture = UInt64(fixtureUnscoped) + UInt64(fixtureScoped), other = UInt64(otherUnscoped) + UInt64(otherScoped)
        guard [fixtureUnscoped, fixtureScoped, otherUnscoped, otherScoped, unusable].allSatisfy({ $0 <= NetworkSpikeCaptureCounts.maximumCount }),
              [fixtureLongest, otherLongest].allSatisfy({ ($0 ?? 0) <= 128 }),
              (fixture == 0) == (fixtureLongest == nil), (other == 0) == (otherLongest == nil),
              complete || (fixture == 0 && other == 0 && unusable == 0) else { throw NetworkSpikeValidationError.count }
        self.complete = complete; self.fixtureUnscoped = fixtureUnscoped; self.fixtureScoped = fixtureScoped
        self.otherUnscoped = otherUnscoped; self.otherScoped = otherScoped; self.unusable = unusable
        self.fixtureLongest = fixtureLongest; self.otherLongest = otherLongest
    }
    private init(uncheckedComplete complete: Bool) {
        self.complete = complete; fixtureUnscoped = 0; fixtureScoped = 0; otherUnscoped = 0; otherScoped = 0; unusable = 0
        fixtureLongest = nil; otherLongest = nil
    }
    private enum CodingKeys: String, CodingKey {
        case complete, fixtureUnscoped, fixtureScoped, otherUnscoped, otherScoped, unusable, fixtureLongest, otherLongest
    }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(complete: c.decode(Bool.self, forKey: .complete), fixtureUnscoped: c.decode(UInt32.self, forKey: .fixtureUnscoped),
                      fixtureScoped: c.decode(UInt32.self, forKey: .fixtureScoped), otherUnscoped: c.decode(UInt32.self, forKey: .otherUnscoped),
                      otherScoped: c.decode(UInt32.self, forKey: .otherScoped), unusable: c.decode(UInt32.self, forKey: .unusable),
                      fixtureLongest: c.decodeIfPresent(UInt8.self, forKey: .fixtureLongest), otherLongest: c.decodeIfPresent(UInt8.self, forKey: .otherLongest))
    }
}

/// What one route lookup for the fixture server selected. `unavailable` is a
/// failed lookup, distinct from the kernel's authoritative no-route reply.
public enum NetworkSpikeServerRoute: String, Codable, Sendable { case fixtureTunnel, otherInterface, noRoute, unavailable }

/// One server-path snapshot: the covering rows and the unscoped lookup, plus a
/// lookup scoped to the fixture tunnel while that tunnel exists (nil after it
/// is gone).
public struct NetworkSpikeServerCoverContext: Codable, Equatable, Sendable {
    public enum Point: String, Codable, Sendable { case beforePublication, afterSeed, beforeLookup, afterLookup, afterFault, afterWindow }
    public let variant: NetworkSpikeVariant
    public let point: Point
    public let covers: NetworkSpikeServerCovers
    public let unscoped: NetworkSpikeServerRoute
    public let scoped: NetworkSpikeServerRoute?
    public init(variant: NetworkSpikeVariant, point: Point, covers: NetworkSpikeServerCovers, unscoped: NetworkSpikeServerRoute,
                scoped: NetworkSpikeServerRoute?) {
        self.variant = variant; self.point = point; self.covers = covers; self.unscoped = unscoped; self.scoped = scoped
    }
    /// The tunnel path is gone only on complete evidence: no usable cover on
    /// any fixture tunnel, neither lookup on the fixture tunnel, and no failed
    /// lookup. Anything unknown is not path loss.
    public var pathLost: Bool {
        covers.complete && covers.fixtureUnscoped == 0 && covers.fixtureScoped == 0
            && [unscoped, scoped ?? .noRoute].allSatisfy { $0 == .noRoute || $0 == .otherInterface }
    }
    /// Positive evidence that a tunnel path survives, which refutes the fault.
    public var tunnelPathSurvives: Bool {
        covers.fixtureUnscoped > 0 || covers.fixtureScoped > 0 || unscoped == .fixtureTunnel || scoped == .fixtureTunnel
    }
}

/// The parent's stdout form of a server cover context.
public struct NetworkSpikeServerCoverContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "serverCoverContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeServerCoverContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeServerCoverContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

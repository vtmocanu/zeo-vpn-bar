import Foundation
import Darwin

/// Pure evidence rules. Failure with no visible query cannot establish where
/// the system resolved it, even when a preceding physical control succeeded.
public enum NetworkSpikeInterpretation {
    public static func dscacheutil(output: Data, success: Bool) -> NetworkSpikeLookupOutcome {
        guard success else { return .otherFailure }
        if output.isEmpty { return .noAnswer }
        let text = String(decoding: output, as: UTF8.self)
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
    /// One API, server family and fault. Absence of a physical query counts
    /// only when a quality-valid unscoped control leaked under the same fault
    /// in the same case, so the capture could have seen one. The control may
    /// reach its deadline: its packets are the evidence. Every unknown
    /// prerequisite is undetermined. UDP only: TCP fallback is not established.
    public static func confinement(scoped: NetworkSpikeConfinementPhase, unscoped: NetworkSpikeConfinementPhase,
                                   captureCovered: Bool) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
        // Attributable exposure: the exact written key, InterfaceName included,
        // held around the window. Effective scope and the API deadline are not
        // needed; a leak despite the raw value shows the candidate ignored.
        if scoped.seeded && scoped.faultObserved && scoped.keyBracketed && scoped.matched > 0 { return (.notConfined, .observed) }
        guard captureCovered, scoped.seeded, scoped.faultObserved, scoped.publicationBracketed, scoped.lookupCompleted,
              scoped.captureValid, scoped.fixtureValid, scoped.matched == 0,
              unscoped.seeded, unscoped.faultObserved, unscoped.publicationBracketed,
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
    /// Route absent after withdrawal, or interface gone and route purged after detach.
    public let faultObserved: Bool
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
    public init(seeded: Bool, faultObserved: Bool, keyBracketed: Bool, publicationBracketed: Bool, lookupCompleted: Bool,
                captureValid: Bool, fixtureValid: Bool, matched: UInt32) {
        self.seeded = seeded; self.faultObserved = faultObserved; self.keyBracketed = keyBracketed; self.publicationBracketed = publicationBracketed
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

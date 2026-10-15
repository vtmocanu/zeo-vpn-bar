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
    public static func publicationRows(_ rows: Set<String>, interface: String) -> Set<String> {
        Set(rows.filter {
            let fields = $0.split(separator: " ")
            return fields.count >= 4 && (fields[0] == "default" || fields[3] == interface)
        })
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

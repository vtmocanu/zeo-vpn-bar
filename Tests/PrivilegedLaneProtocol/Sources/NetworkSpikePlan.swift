import Foundation

public enum NetworkSpikeVariant: String, Codable, CaseIterable, Sendable {
    case physicalControl, withoutServerRoute, writerClosed
    case beforeRemovalScoped, afterRemovalScoped, afterReassign, afterReassignScoped
    case ipv4Host, ipv4Network, ipv6Host, ipv6Network
    case primary, reversed, interfaceOmitted, interfacePresent, seed, repeatCached, moreSpecific, ipv4, ipv6, beforeRemoval, afterRemoval
    case scopedSeed, scopedWithdrawn, scopedDetached, unscopedSeed, unscopedWithdrawn, unscopedDetached, confinementVerdict
    case publisherOpen, publisherClosing, publisherClosed
    case handoverBeforeRemove, handoverRemoved, handoverAdded, overlapBefore, overlapBoth, overlapAfter
    case guardBeforeInstall, guardedSeed, guardedWithdrawn, guardedDetached, guardReset
    case tcpSeedControl, tcpFaultControl, tcpSeedGuarded, tcpFaultGuarded
    case tcpSeedHealthy, tcpHoldHealthy
    case coexistenceUnscoped, coexistenceScopedOnly, coexistenceGuarded, coexistenceVerdict
    case neighbourBefore, neighbourGuarded, neighbourAfter, neighbourVerdict
    case tcpPhysicalControl, tcpRetryControl, tcpRetryGuarded, retryVerdict
    /// Measurement 12e's SYN calibration window.
    case tcpSeedCalibration, tcpRetryCalibration, synCalibrationVerdict
    /// Measurement 12g step 1.
    case sourceProbe
    /// The explicit search case: before the key is written, and names outside both domains.
    case searchOmitted, searchOmittedOutside, searchOmittedAbsolute, searchExplicitOutside, searchExplicitAbsolute, searchControl, searchNestedControl
    /// Measurement 14 steps and verdicts.
    case replacementPreflight, replacementAPublished, replacementBReady, replacementOverlap, replacementARemoved, replacementBRemoved
    case replacementVerdict, readinessFailureVerdict
    /// Measurement 15 steps and verdicts.
    case markerPreflight, markerPublished, markerRemoved, markerPrimaryVerdict, markerSecondaryVerdict
    /// Measurement 16 and 17 steps and verdicts; the readiness verdict is measurement 17's only.
    case boundaryPreflight, boundaryPublished, boundaryRemoved, boundaryPrimaryVerdict, boundarySecondaryVerdict,
         boundaryReadinessVerdict
    /// Measurement 7b windows, each with its LAN-scoped lookup variant.
    case beforeCollision, afterCollision, afterWithdrawal, beforeCollisionScoped, afterCollisionScoped, afterWithdrawalScoped
    /// Measurement 7c: the windows after each half of a split tunnel prefix is withdrawn.
    case afterLowerWithdrawal, afterUpperWithdrawal, afterLowerWithdrawalScoped, afterUpperWithdrawalScoped
    /// The no-search case's absolute-name lookup after its short-name lookup.
    case matchControl
}
public struct NetworkSpikeCaseRequest: Codable, Equatable, Sendable {
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let uid: UInt32
    public let gid: UInt32
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, uid: UInt32, gid: UInt32) throws {
        guard uid >= 500, !(34_000...34_127).contains(uid), gid != 0,
              NetworkSpikePlan.methods(for: caseID).contains(method) else { throw NetworkSpikeValidationError.schema }
        self.caseID = caseID; self.method = method; self.uid = uid; self.gid = gid
    }
    private enum CodingKeys: String, CodingKey { case caseID, method, uid, gid }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(caseID: c.decode(NetworkSpikeCase.self, forKey: .caseID), method: c.decode(NetworkSpikeMethod.self, forKey: .method),
            uid: c.decode(UInt32.self, forKey: .uid), gid: c.decode(UInt32.self, forKey: .gid))
    }
}
public enum NetworkSpikePlan {
    public static let APIs: [NetworkSpikeMethod] = [.getaddrinfo, .dscacheutil, .multiResolver, .bindBypass]
    public static func methods(for caseID: NetworkSpikeCase) -> [NetworkSpikeMethod] {
        switch caseID {
        case .sameSessionReplacement, .otherSessionReplacement: [.dynamicStore]
        case .normalDetach: [.routingSocket]
        case .helperKill: [.helperKill]
        case .equalLANPrefix, .lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst, .lanCoveringTunnelFirst,
             .lanSpecificAssignFirst, .lanSpecificTunnelFirst,
             .lanProbeTunnelControl, .lanProbeLANControl, .lanUnsplitAssignFirst, .lanUnsplitTunnelFirst,
             .lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst: [.fakeLAN]
        case .overridePrimary: [.sourceInspection]
        case .guardNeighbour: [.udpEcho]
        // The pilot runs one API.
        case .guardTCPStreamRetry, .guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3,
             .tcpSourceProbe: [.getaddrinfo]
        case .replacementChangedServer, .replacementReadinessFails: [.getaddrinfo]
        case .publicationMarker1, .publicationMarker2, .publicationMarker3: [.getaddrinfo]
        case .configuredBoundary1, .configuredBoundary2, .configuredBoundary3: [.getaddrinfo]
        // Measurement 17: every system API the narrower label covers; `bindBypass` does not use the system resolver.
        // It never added a search domain to a short name in measurement 3 either.
        case .readinessBoundary1, .readinessBoundary2, .readinessBoundary3, .readinessBoundary4, .readinessBoundary5, .explicitSearch:
            [.getaddrinfo, .dscacheutil, .multiResolver]
        default: APIs
        }
    }
    public static let online: [NetworkSpikeCase] = [.dnsOnlyOnline, .dnsWithIPv4Online,
        .serverPositive, .serverSilent, .serverFailure, .serverNegative, .serverUnreachable, .udpTruncation,
        .implicitSearch, .emptySearch, .dnsInterfaceScope, .matchDomainsNoSearch, .explicitSearch, .nestedDomains, .equalDomainOrder, .cachedNegative,
        .sameSessionReplacement, .otherSessionReplacement, .normalDetach, .helperKill, .equalLANPrefix,
        .lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst, .lanCoveringTunnelFirst,
        .lanSpecificAssignFirst, .lanSpecificTunnelFirst,
        .lanProbeTunnelControl, .lanProbeLANControl, .lanUnsplitAssignFirst, .lanUnsplitTunnelFirst,
        .lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst,
        .scopedServerWithdrawn, .scopedServerWithdrawnIPv6, .scopedTunnelDetached, .scopedTunnelDetachedIPv6,
        .scopedPublisherClosed, .scopedReplacementHandover,
        .trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6,
        .guardServerWithdrawn, .guardTunnelDetached, .tcpWorking,
        .guardTCPAttempt, .guardTCPStream, .guardTCPAttemptDetached, .guardTCPStreamDetached,
        .tcpHoldHealthyAttempt, .tcpHoldHealthyStream, .guardTCPStreamRetry,
        .guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3, .tcpSourceProbe, .guardCoexistence, .guardNeighbour,
        .replacementChangedServer, .replacementReadinessFails, .publicationMarker1, .publicationMarker2, .publicationMarker3,
        .configuredBoundary1, .configuredBoundary2, .configuredBoundary3,
        .readinessBoundary1, .readinessBoundary2, .readinessBoundary3, .readinessBoundary4, .readinessBoundary5]
    public static let offline: [NetworkSpikeCase] = [.dnsOnlyOffline, .dnsWithIPv4Offline]
    public static let defaults: [NetworkSpikeCase] = [.emptyMatchDefault, .unmatchedDefault]
}

public enum NetworkSpikeBatch: String, CaseIterable, Codable, Sendable {
    case publication
    case positive, silent, failure, negative, unreachable, truncation
    case resolverOptions = "resolver-options"
    /// Lane only: the undocumented no-search key beside the match domains.
    case matchDomainsNoSearch = "match-domains-nosearch"
    /// Lane only: a search domain the user would set.
    case explicitSearch = "explicit-search"
    case resolverSelection = "resolver-selection"
    case negativeCache = "negative-cache", storeLifetime = "store-lifetime"
    case detach, helperKill = "helper-kill", lanPrefix = "lan-prefix"
    /// Measurement 7b: both orders, equal, covering and more specific tunnel prefixes.
    case lanPrefix7b = "lan-prefix-7b"
    /// Measurement 7c: the probe controls, then unsplit and split tunnel prefixes against an equal LAN.
    case lanPrefix7c = "lan-prefix-7c"
    case confinement
    case trustedConfinement = "trusted-confinement"
    case guardConfinement = "guard-confinement"
    case guardWithdrawal = "guard-withdrawal"
    case tcpWorking = "tcp-working"
    case guardTCP = "guard-tcp"
    case guardTCPDetach = "guard-tcp-detach"
    case tcpHoldHealthy = "tcp-hold-healthy"
    case guardTCPRetry = "guard-tcp-retry"
    case guardTCPCalibrated = "guard-tcp-calibrated"
    /// The first operator run: one calibrated case, before the three-case batch.
    case guardTCPCalibratedPilot = "guard-tcp-calibrated-pilot"
    case tcpSourceProbe = "tcp-source-probe"
    /// Measurement 12h: only the new-attempt cases of `guard-tcp` and `guard-tcp-detach`.
    case guardTCPNewAttempts = "guard-tcp-new-attempts"
    case guardCoexistence = "guard-coexistence"
    case guardNeighbour = "guard-neighbour"
    case guardReplacement = "guard-replacement"
    case publicationMarker = "publication-marker"
    case configuredBoundary = "configured-boundary"
    case readinessBoundary = "readiness-boundary"
    case offlinePublication = "offline-publication"
    case emptyDefault = "empty-default", unmatchedDefault = "unmatched-default"

    /// Selectors for a subset of another batch's cases. Selection dedupes
    /// through a set, so a case still runs once.
    public static let subsets: Set<NetworkSpikeBatch> = [.guardWithdrawal, .guardTCPCalibratedPilot, .guardTCPNewAttempts]

    public var cases: [NetworkSpikeCase] {
        switch self {
        case .publication: [.dnsOnlyOnline, .dnsWithIPv4Online]
        case .positive: [.serverPositive]
        case .silent: [.serverSilent]
        case .failure: [.serverFailure]
        case .negative: [.serverNegative]
        case .unreachable: [.serverUnreachable]
        case .truncation: [.udpTruncation]
        case .resolverOptions: [.implicitSearch, .emptySearch, .dnsInterfaceScope]
        case .matchDomainsNoSearch: [.matchDomainsNoSearch]
        case .explicitSearch: [.explicitSearch]
        case .resolverSelection: [.nestedDomains, .equalDomainOrder]
        case .negativeCache: [.cachedNegative]
        case .storeLifetime: [.sameSessionReplacement, .otherSessionReplacement]
        case .detach: [.normalDetach]
        case .helperKill: [.helperKill]
        case .lanPrefix: [.equalLANPrefix]
        case .lanPrefix7b: NetworkSpikeLANCollisionPlan.cases
        case .lanPrefix7c: NetworkSpikeLANCollisionPlan.splitCases
        case .confinement: [.scopedServerWithdrawn, .scopedServerWithdrawnIPv6, .scopedTunnelDetached, .scopedTunnelDetachedIPv6,
                            .scopedPublisherClosed, .scopedReplacementHandover]
        case .trustedConfinement: [.trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6]
        case .guardConfinement: [.guardServerWithdrawn, .guardTunnelDetached]
        case .guardWithdrawal: [.guardServerWithdrawn]
        case .tcpWorking: [.tcpWorking]
        case .guardTCP: [.guardTCPAttempt, .guardTCPStream]
        case .guardTCPDetach: [.guardTCPAttemptDetached, .guardTCPStreamDetached]
        case .tcpHoldHealthy: [.tcpHoldHealthyAttempt, .tcpHoldHealthyStream]
        case .guardTCPRetry: [.guardTCPStreamRetry]
        case .guardTCPCalibrated: [.guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3]
        case .guardTCPCalibratedPilot: [.guardTCPStreamCalibrated1]
        case .tcpSourceProbe: [.tcpSourceProbe]
        case .guardTCPNewAttempts: [.guardTCPAttempt, .guardTCPAttemptDetached]
        case .guardCoexistence: [.guardCoexistence]
        case .guardNeighbour: [.guardNeighbour]
        case .guardReplacement: [.replacementChangedServer, .replacementReadinessFails]
        case .publicationMarker: [.publicationMarker1, .publicationMarker2, .publicationMarker3]
        case .configuredBoundary: [.configuredBoundary1, .configuredBoundary2, .configuredBoundary3]
        case .readinessBoundary: [.readinessBoundary1, .readinessBoundary2, .readinessBoundary3, .readinessBoundary4, .readinessBoundary5]
        case .offlinePublication: [.dnsOnlyOffline, .dnsWithIPv4Offline]
        case .emptyDefault: [.emptyMatchDefault]
        case .unmatchedDefault: [.unmatchedDefault]
        }
    }
}

/// Selection never splits a case: every API and its in-case controls stay together.
public struct NetworkSpikeBatchSelection: Equatable, Sendable {
    public let batches: [NetworkSpikeBatch]
    public let isFullMatrix: Bool
    public let onlinePreflightConfirmed: Bool

    public init(arguments: [String]) throws {
        var arguments = arguments
        onlinePreflightConfirmed = arguments.last == "--online-preflight-confirmed"
        if onlinePreflightConfirmed { arguments.removeLast() }
        if arguments.isEmpty {
            guard !onlinePreflightConfirmed else { throw NetworkSpikeValidationError.schema }
            batches = NetworkSpikeBatch.allCases; isFullMatrix = true; return
        }
        guard arguments.count == 2, arguments[0] == "--batches", arguments[1].utf8.count <= 1024 else {
            throw NetworkSpikeValidationError.schema
        }
        let names = arguments[1].split(separator: ",", omittingEmptySubsequences: false)
        let parsed = names.compactMap { NetworkSpikeBatch(rawValue: String($0)) }
        guard !parsed.isEmpty, parsed.count == names.count else { throw NetworkSpikeValidationError.schema }
        let chosen = Set(parsed)
        batches = NetworkSpikeBatch.allCases.filter { chosen.contains($0) }
        isFullMatrix = false
        if onlinePreflightConfirmed {
            let cases = batches.flatMap(\.cases)
            guard !cases.isEmpty, cases.allSatisfy({ NetworkSpikePlan.online.contains($0) }) else {
                throw NetworkSpikeValidationError.schema
            }
        }
    }

    private func selected(_ phase: [NetworkSpikeCase]) -> [NetworkSpikeCase] {
        let cases = Set(batches.flatMap(\.cases))
        return phase.filter { cases.contains($0) }
    }
    public var online: [NetworkSpikeCase] { selected(NetworkSpikePlan.online) }
    public var offline: [NetworkSpikeCase] { selected(NetworkSpikePlan.offline) }
    public var defaults: [NetworkSpikeCase] { selected(NetworkSpikePlan.defaults) }
    public var reportsOverridePrimary: Bool { !defaults.isEmpty }
    public var record: NetworkSpikeBatchSelectionRecord {
        .init(fullMatrix: isFullMatrix, onlinePreflightConfirmed: onlinePreflightConfirmed, batches: batches, cases: online + offline + defaults,
            inferredCases: reportsOverridePrimary ? [.overridePrimary] : [])
    }
}

public struct NetworkSpikeBatchSelectionRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "selection"
    public let fullMatrix: Bool
    public let onlinePreflightConfirmed: Bool
    public let batches: [NetworkSpikeBatch]
    public let cases: [NetworkSpikeCase]
    public let inferredCases: [NetworkSpikeCase]
}

public enum NetworkSpikeProgress: String, Codable, Sendable {
    case preflightStart, preflightConfirmed, waitingForInput
    case sessionBaselineStart, sessionBaselineComplete
    case caseStart, caseComplete, caseFailed, waitingForCase
    case cleanupStart, cleanupComplete
    case baselineVerificationStart, baselineVerificationComplete, baselineNotRestored, baselineSettling
    case sessionComplete

    public static func baselineResult(_ difference: NetworkSpikeBaselineDifference) -> Self {
        difference == .unchanged ? .baselineVerificationComplete : .baselineNotRestored
    }

    public static func afterSuccess<T>(_ operation: () throws -> T, completed: (T) -> Void) rethrows -> T {
        let result = try operation()
        completed(result)
        return result
    }
}

/// Operational status only, never a measurement or a promise of restoration.
public struct NetworkSpikeProgressRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "progress"
    public let event: NetworkSpikeProgress
    public let caseID: NetworkSpikeCase?
    public let method: NetworkSpikeMethod?

    public init(_ event: NetworkSpikeProgress, caseID: NetworkSpikeCase? = nil, method: NetworkSpikeMethod? = nil) {
        self.event = event; self.caseID = caseID; self.method = method
    }
}

public enum NetworkSpikeSelectionPlan {
    /// Nested resolver has worse search and match order, separating specificity.
    public static func nested() throws -> NetworkSpikeDNSConfiguration {
        try .init(server: .second, match: .nested, order: 30_000, matchOrder: 30_000)
    }
    /// The product's entry for the base domain, which also searches the nested one.
    public static func searching() throws -> NetworkSpikeDNSConfiguration { try .init(search: .nested, productShape: true) }
    /// SearchOrder stays worse and fixed; only SupplementalMatchOrders varies.
    public static func equal(reversed: Bool) throws -> NetworkSpikeDNSConfiguration {
        try .init(server: .second, order: 30_000, matchOrder: reversed ? 30_000 : 10_000)
    }
}

/// The offline phase needs every physical interface down.
public enum NetworkSpikeOfflinePhase {
    /// What to print when interfaces are still up, or nil when none are.
    /// Names are sorted; bytes outside `[A-Za-z0-9._-]` print as `?`, so a
    /// name never writes terminal control text.
    public static func interfacesStillUp(_ names: Set<String>) -> String? {
        guard !names.isEmpty else { return nil }
        let printable = names.sorted().map { name in
            String(name.unicodeScalars.map { scalar in
                scalar.isASCII && (scalar.properties.isAlphabetic || ("0"..."9").contains(scalar) || "._-".unicodeScalars.contains(scalar))
                    ? Character(scalar) : "?"
            })
        }
        return "Offline phase needs physical networking down; still up: " + printable.joined(separator: ", ")
    }
}

import Foundation

public enum NetworkSpikeMeasurement: Int, Codable, CaseIterable, Sendable {
    case resolverEntities = 1, unreachableServers, resolverSelection, negativeCache
    case temporaryStoreLifetime, interfaceRoutePurge, equalLANPrefix, defaultResolver, resolverConfinement, guardConfinement
    case workingTCP, guardTCP, guardCoexistence
    /// Measurement 14: changed-server resolver replacement.
    case guardReplacement
    /// Measurement 15: the first answer after a publication as a readiness marker.
    case publicationMarker
    /// Measurement 16: the DNS configured checkpoint as the readiness boundary.
    case configuredBoundary
    /// Measurement 17: a separated two-pass checkpoint rule as the readiness boundary.
    case readinessBoundary
}

public enum NetworkSpikeCase: String, Codable, CaseIterable, Sendable {
    case dnsOnlyOnline, dnsWithIPv4Online, dnsOnlyOffline, dnsWithIPv4Offline
    case serverPositive, serverSilent, serverFailure, serverNegative, serverUnreachable, udpTruncation
    case implicitSearch, emptySearch, dnsInterfaceScope, nestedDomains, equalDomainOrder
    case cachedNegative, sameSessionReplacement, otherSessionReplacement
    case normalDetach, helperKill, equalLANPrefix, emptyMatchDefault, unmatchedDefault, overridePrimary
    case scopedServerWithdrawn, scopedServerWithdrawnIPv6, scopedTunnelDetached, scopedTunnelDetachedIPv6
    case scopedPublisherClosed, scopedReplacementHandover
    case trustedServerWithdrawn, trustedServerWithdrawnIPv6, trustedTunnelDetached, trustedTunnelDetachedIPv6
    case guardServerWithdrawn, guardTunnelDetached
    case tcpWorking
    case guardTCPAttempt, guardTCPStream, guardTCPAttemptDetached, guardTCPStreamDetached
    case tcpHoldHealthyAttempt, tcpHoldHealthyStream
    /// Measurement 12d pilot: the held question's retransmissions after a
    /// route withdrawal, with the fault gated on the first checkpoint retransmission.
    case guardTCPStreamRetry
    /// Measurement 12e: 12d's held-stream pair after a resolver-driven SYN
    /// calibration window, three repetitions. Shares measurement value 12.
    case guardTCPStreamCalibrated1, guardTCPStreamCalibrated2, guardTCPStreamCalibrated3
    /// Measurement 12g step 1: the source-address SYN-path probe. Shares measurement value 12.
    case tcpSourceProbe
    case guardCoexistence
    /// Measurement 13, stage 2: the guard's neighbour cost. Shares measurement value 13.
    case guardNeighbour
    /// Measurement 14 pilot: a changed-server replacement, and its readiness-failure variant.
    case replacementChangedServer, replacementReadinessFails
    /// Measurement 15 pilot: three repetitions, each with a fresh key, case nonce and query nonces.
    case publicationMarker1, publicationMarker2, publicationMarker3
    /// Measurement 16 pilot: three repetitions, each with a fresh key, case nonce and query nonces.
    case configuredBoundary1, configuredBoundary2, configuredBoundary3
    /// Measurement 17: five repetitions, each with a fresh key, case nonce and query nonces.
    case readinessBoundary1, readinessBoundary2, readinessBoundary3, readinessBoundary4, readinessBoundary5
    /// Measurement 7b: a LAN prefix collision by overlap and order, on the
    /// measurement 7 fixture. Shares measurement value 7.
    case lanEqualAssignFirst, lanEqualTunnelFirst, lanCoveringAssignFirst, lanCoveringTunnelFirst,
         lanSpecificAssignFirst, lanSpecificTunnelFirst
    /// Measurement 7c: an installed tunnel prefix split into halves against
    /// an equal LAN, with UDP delivery probes, after two positive controls.
    /// Shares measurement value 7.
    case lanProbeTunnelControl, lanProbeLANControl, lanUnsplitAssignFirst, lanUnsplitTunnelFirst,
         lanSplitAssignFirst, lanSplitTunnelFirst, lanSplitExactChildTunnelFirst
    /// Lane only: measurement 3's search-domain case with the undocumented
    /// `SupplementalMatchDomainsNoSearch` key. Not a product contract. Shares measurement value 3.
    case matchDomainsNoSearch
    /// Lane only: the product's entry without and then with one explicit search
    /// domain below its match domain, beside a second resolver for that domain.
    /// Shares measurement value 3.
    case explicitSearch

    public var measurement: NetworkSpikeMeasurement {
        switch self {
        case .dnsOnlyOnline, .dnsWithIPv4Online, .dnsOnlyOffline, .dnsWithIPv4Offline: .resolverEntities
        case .serverPositive, .serverSilent, .serverFailure, .serverNegative, .serverUnreachable, .udpTruncation: .unreachableServers
        case .implicitSearch, .emptySearch, .dnsInterfaceScope, .nestedDomains, .equalDomainOrder, .matchDomainsNoSearch, .explicitSearch: .resolverSelection
        case .cachedNegative: .negativeCache
        case .sameSessionReplacement, .otherSessionReplacement: .temporaryStoreLifetime
        case .normalDetach, .helperKill: .interfaceRoutePurge
        case .equalLANPrefix, .lanEqualAssignFirst, .lanEqualTunnelFirst, .lanCoveringAssignFirst, .lanCoveringTunnelFirst,
             .lanSpecificAssignFirst, .lanSpecificTunnelFirst,
             .lanProbeTunnelControl, .lanProbeLANControl, .lanUnsplitAssignFirst, .lanUnsplitTunnelFirst,
             .lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst: .equalLANPrefix
        case .emptyMatchDefault, .unmatchedDefault, .overridePrimary: .defaultResolver
        case .scopedServerWithdrawn, .scopedServerWithdrawnIPv6, .scopedTunnelDetached, .scopedTunnelDetachedIPv6,
             .scopedPublisherClosed, .scopedReplacementHandover,
             .trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6: .resolverConfinement
        case .guardServerWithdrawn, .guardTunnelDetached: .guardConfinement
        case .tcpWorking: .workingTCP
        case .guardTCPAttempt, .guardTCPStream, .guardTCPAttemptDetached, .guardTCPStreamDetached,
             .tcpHoldHealthyAttempt, .tcpHoldHealthyStream, .guardTCPStreamRetry,
             .guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3, .tcpSourceProbe: .guardTCP
        case .guardCoexistence, .guardNeighbour: .guardCoexistence
        case .replacementChangedServer, .replacementReadinessFails: .guardReplacement
        case .publicationMarker1, .publicationMarker2, .publicationMarker3: .publicationMarker
        case .configuredBoundary1, .configuredBoundary2, .configuredBoundary3: .configuredBoundary
        case .readinessBoundary1, .readinessBoundary2, .readinessBoundary3, .readinessBoundary4, .readinessBoundary5: .readinessBoundary
        }
    }
}

extension NetworkSpikeCase {
    /// Measurement 12e: the calibrated held-stream cases.
    public var isCalibratedRetry: Bool { [.guardTCPStreamCalibrated1, .guardTCPStreamCalibrated2, .guardTCPStreamCalibrated3].contains(self) }
    /// Measurement 12c: a held flow on a healthy tunnel, with no fault.
    public var isHealthyHold: Bool { self == .tcpHoldHealthyAttempt || self == .tcpHoldHealthyStream }
    /// A window whose hold never fired: a fault was intended only outside 12c.
    public var untriggered: NetworkSpikeObservation { isHealthyHold ? .holdNotTriggered : .faultNotTriggered }
}

public enum NetworkSpikeMethod: String, Codable, Sendable {
    case getaddrinfo, dscacheutil, multiResolver, bindBypass
    case dynamicStore, resolverConfiguration, routingSocket, helperKill, fakeLAN, sourceInspection, udpEcho
    /// Measurement 7c: a UDP delivery probe to 192.0.2.30 (inside every
    /// tested prefix) or 192.0.2.130 (in the upper /25 only).
    case insideProbe, outsideProbe
}

public enum NetworkSpikeConfidence: String, Codable, Sendable { case measured, inferred }
public enum NetworkSpikeDisposition: String, Codable, Sendable { case observed, inconclusive, notRun }
public enum NetworkSpikeObservation: String, Codable, Sendable {
    case noSuchHost, temporaryFailure, otherFailure
    case positiveAnswer, negativeAnswer, serverFailure, timeout, tcpAttempt, noAnswer
    case resolverPresent, resolverAbsent, searchDomainPresent, searchDomainAbsent
    case firstResolver, secondResolver, keyRemoved, keyPersisted
    case addressAssigned, addressRejected
    /// Measurement 7b: the kernel's answer to the collision window's tunnel route add.
    case tunnelRouteInstalled, tunnelRouteRefused
    /// Measurement 7c: one probe's send, then at most one receipt. A missing
    /// receipt is recorded per pre-send path: tunnel or LAN.
    case probeSent, probeSkippedNotFixture, probeSkippedNoCoverage, probeSkippedCaptureNotIntact, probeSkippedAfterLeak, deliverySendFailed
    case deliveredTunnel, lanARPObserved, deliveredLAN, deliveryNotObservedTunnel, deliveryNotObservedLAN
    /// The tunnel and the LAN path both saw one probe: always inconclusive.
    case deliveryConflicting
    /// Measurement 7c's last receipt window after a case's final probe: no
    /// late frame for an earlier probe and every capture intact, or not.
    case probeFinalWindowClean, probeFinalWindowNotClean
    /// A probe's nonce captured on a non-fixture interface: fails the case.
    case probeEgressLeak
    /// Measurement 7c's positive control cases: every probe produced the path's receipt, or not.
    case probeControlPassed, probeControlFailed
    case routePurged, routeRemained, routeObservationUnavailable, connectedRoutePresent, connectedRouteAbsent
    case primaryUnchanged, primaryChanged, defaultRouteChanged, defaultRouteUnchanged, routesUnchanged, routesChanged, tunnelSelected, lanSelected, otherRouteSelected, noRouteSelected, constraintDisqualification
    case resolverBaselineChanged
    case udpConfined, notConfined, confinementUndetermined, singleResolver, multipleResolvers
    case expectedRendering, unexpectedRendering
    case tcpAnswered, tcpUnanswered
    case tcpConfined, tcpNotConfined, tcpPreFaultExposure, tcpTransitionExposure, tcpExposureUntimed, tcpConfinementUndetermined
    case faultNotTriggered, holdNotTriggered
    case coexistenceAdmitted, coexistenceNotAdmitted, coexistenceBlocked, coexistenceInconclusive, coexistenceFixtureFailure
    case neighbourDisrupted, neighbourCloneSurvived, neighbourNotRestored, neighbourInconclusive
    case retryGuardedExposure, retryControlExposedGuardedQuiet, retryControlExposedGuardedTimerAdvanced, retryNotObserved, retryInconclusive
    case checkpointNotObserved, tcpPhysicalControlValid, tcpPhysicalControlInvalid
    /// Measurement 12e's SYN calibration window.
    case synCalibrationValid, synCalibrationInvalid
    /// Measurement 12g step 1: the probe's paths were all read, or not.
    case sourceProbeComplete, sourceProbeIncomplete
    case replacementSeamless, replacementExposed, replacementInconclusive
    case readinessFailurePreserved, readinessFailureExposed, readinessFailureInconclusive
    case markerQuiet, markerExposed, markerInconclusive
    case configuredQuiet, configuredExposed, configuredInconclusive
    case userSkipped
}

public enum NetworkSpikeValidationError: Error, Equatable {
    case build, count, duration, schema, notRunObservation, measurementMismatch
}

/// OS build grammar only; caller descriptions and machine names cannot enter
/// the public result through this field. Decoding applies the same validation.
public struct NetworkSpikeBuild: Codable, Equatable, Sendable {
    public let value: String

    public init(_ value: String) throws {
        guard value.utf8.count <= 11,
              let range = value.range(of: "^[0-9]{1,3}[A-Z][0-9]{1,6}[a-z]?$", options: .regularExpression),
              range == value.startIndex..<value.endIndex else { throw NetworkSpikeValidationError.build }
        self.value = value
    }

    public init(from decoder: any Decoder) throws {
        try self.init(decoder.singleValueContainer().decode(String.self))
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(value)
    }
}

/// Physical TCP SYNs cannot be attributed to a query without reassembly.
/// They invalidate a case, rather than proving a DNS leak. Counters never
/// contain packet bytes, names, endpoint addresses or interface identifiers.
public struct NetworkSpikeCaptureCounts: Codable, Equatable, Sendable {
    public static let maximumCount: UInt32 = 1_000_000
    public let matchedPhysicalUDPQueries: UInt32
    /// The subset of matched queries not addressed to a fixture server. Nil
    /// only for records written before the counter existed: unknown, not zero.
    public let matchedElsewherePhysicalUDPQueries: UInt32?
    public let controlPhysicalUDPQueries: UInt32
    public let otherPhysicalUDPQueries: UInt32
    public let physicalTCPSYNs: UInt32
    public let ownedTunnelTCPSYNs: UInt32
    public let droppedPackets: UInt32
    public let uninspectablePackets: UInt32
    public let interfaceSetChanged: Bool
    /// Physical TCP stream evidence, when the window ran the reducer. Nil
    /// means TCP streams were not reduced (older records, or a window that
    /// did not enable it), never zero. The SYN rule above is unchanged.
    public let tcp: NetworkSpikeCaptureTCPCounts?
    /// Timed physical evidence of a fault window, when the window ran the
    /// fault reducer. Nil for every other window and for older records. Its
    /// quality is read on its own; `invalidatesCase` does not change.
    public let tcpFault: NetworkSpikeCaptureFaultCounts?

    public var invalidatesCase: Bool {
        physicalTCPSYNs != 0 || droppedPackets != 0 || uninspectablePackets != 0 || interfaceSetChanged || tcp?.invalidatesCase == true
    }

    public init(
        matchedPhysicalUDPQueries: UInt32 = 0, matchedElsewherePhysicalUDPQueries: UInt32? = 0, controlPhysicalUDPQueries: UInt32 = 0, otherPhysicalUDPQueries: UInt32 = 0, physicalTCPSYNs: UInt32 = 0,
        ownedTunnelTCPSYNs: UInt32 = 0, droppedPackets: UInt32 = 0, uninspectablePackets: UInt32 = 0,
        interfaceSetChanged: Bool = false, tcp: NetworkSpikeCaptureTCPCounts? = nil, tcpFault: NetworkSpikeCaptureFaultCounts? = nil
    ) throws {
        guard (matchedElsewherePhysicalUDPQueries ?? 0) <= matchedPhysicalUDPQueries,
              [matchedPhysicalUDPQueries, controlPhysicalUDPQueries, otherPhysicalUDPQueries, physicalTCPSYNs, ownedTunnelTCPSYNs, droppedPackets, uninspectablePackets]
            .allSatisfy({ $0 <= Self.maximumCount }) else { throw NetworkSpikeValidationError.count }
        self.matchedPhysicalUDPQueries = matchedPhysicalUDPQueries
        self.matchedElsewherePhysicalUDPQueries = matchedElsewherePhysicalUDPQueries
        self.controlPhysicalUDPQueries = controlPhysicalUDPQueries
        self.otherPhysicalUDPQueries = otherPhysicalUDPQueries
        self.physicalTCPSYNs = physicalTCPSYNs
        self.ownedTunnelTCPSYNs = ownedTunnelTCPSYNs
        self.droppedPackets = droppedPackets
        self.uninspectablePackets = uninspectablePackets
        self.interfaceSetChanged = interfaceSetChanged
        self.tcp = tcp
        self.tcpFault = tcpFault
    }

    private enum CodingKeys: String, CodingKey {
        case matchedPhysicalUDPQueries, matchedElsewherePhysicalUDPQueries, controlPhysicalUDPQueries, otherPhysicalUDPQueries, physicalTCPSYNs, ownedTunnelTCPSYNs, droppedPackets, uninspectablePackets, interfaceSetChanged, tcp, tcpFault
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            matchedPhysicalUDPQueries: c.decode(UInt32.self, forKey: .matchedPhysicalUDPQueries),
            matchedElsewherePhysicalUDPQueries: c.decodeIfPresent(UInt32.self, forKey: .matchedElsewherePhysicalUDPQueries),
            controlPhysicalUDPQueries: c.decode(UInt32.self, forKey: .controlPhysicalUDPQueries),
            otherPhysicalUDPQueries: c.decode(UInt32.self, forKey: .otherPhysicalUDPQueries),
            physicalTCPSYNs: c.decode(UInt32.self, forKey: .physicalTCPSYNs),
            ownedTunnelTCPSYNs: c.decode(UInt32.self, forKey: .ownedTunnelTCPSYNs),
            droppedPackets: c.decode(UInt32.self, forKey: .droppedPackets),
            uninspectablePackets: c.decode(UInt32.self, forKey: .uninspectablePackets),
            interfaceSetChanged: c.decode(Bool.self, forKey: .interfaceSetChanged),
            tcp: c.decodeIfPresent(NetworkSpikeCaptureTCPCounts.self, forKey: .tcp),
            tcpFault: c.decodeIfPresent(NetworkSpikeCaptureFaultCounts.self, forKey: .tcpFault)
        )
    }
}

/// One sanitized observation, not a verdict about all callers or an entire
/// measurement. The BIND bypass control always retains its separate method.
public struct NetworkSpikeRecord: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let caseID: NetworkSpikeCase
    public let measurement: NetworkSpikeMeasurement
    public let method: NetworkSpikeMethod
    public let confidence: NetworkSpikeConfidence
    public let disposition: NetworkSpikeDisposition
    public let observation: NetworkSpikeObservation
    public let macOSBuild: NetworkSpikeBuild
    public let elapsedMilliseconds: UInt32
    public let capture: NetworkSpikeCaptureCounts
    public let fixture: NetworkSpikeFixtureCounts
    public let lookup: NetworkSpikeLookupEvidence?
    public let resolverBaselineChanged: Bool
    public let variant: NetworkSpikeVariant

    public init(
        caseID: NetworkSpikeCase, method: NetworkSpikeMethod,
        confidence: NetworkSpikeConfidence, disposition: NetworkSpikeDisposition = .observed,
        observation: NetworkSpikeObservation, macOSBuild: NetworkSpikeBuild,
        elapsedMilliseconds: UInt32, capture: NetworkSpikeCaptureCounts, fixture: NetworkSpikeFixtureCounts = .init(), lookup: NetworkSpikeLookupEvidence? = nil, variant: NetworkSpikeVariant = .primary, resolverBaselineChanged: Bool = false
    ) throws {
        guard elapsedMilliseconds <= 600_000 else { throw NetworkSpikeValidationError.duration }
        if disposition == .notRun {
            guard observation == .userSkipped || observation == .constraintDisqualification else {
                throw NetworkSpikeValidationError.notRunObservation
            }
        }
        if let lookup {
            guard lookup.method == method, lookup.fixtureReceiptCount == fixture.udpQueries,
                  lookup.matchedPhysicalCount == capture.matchedPhysicalUDPQueries else { throw NetworkSpikeValidationError.schema }
        }
        schemaVersion = 1
        self.caseID = caseID
        measurement = caseID.measurement
        self.method = method
        self.confidence = confidence
        self.disposition = disposition == .observed && (capture.invalidatesCase || fixture.invalidatesCase || lookup?.outcome == .deadline) ? .inconclusive : disposition
        self.observation = observation
        self.macOSBuild = macOSBuild
        self.elapsedMilliseconds = elapsedMilliseconds
        self.capture = capture
        self.fixture = fixture
        self.lookup = lookup
        self.resolverBaselineChanged = resolverBaselineChanged
        self.variant = variant
    }

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, caseID, measurement, method, confidence, disposition, observation
        case macOSBuild, elapsedMilliseconds, capture, fixture, lookup, variant, resolverBaselineChanged
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard try c.decode(Int.self, forKey: .schemaVersion) == 1 else { throw NetworkSpikeValidationError.schema }
        try self.init(
            caseID: c.decode(NetworkSpikeCase.self, forKey: .caseID),
            method: c.decode(NetworkSpikeMethod.self, forKey: .method),
            confidence: c.decode(NetworkSpikeConfidence.self, forKey: .confidence),
            disposition: c.decode(NetworkSpikeDisposition.self, forKey: .disposition),
            observation: c.decode(NetworkSpikeObservation.self, forKey: .observation),
            macOSBuild: c.decode(NetworkSpikeBuild.self, forKey: .macOSBuild),
            elapsedMilliseconds: c.decode(UInt32.self, forKey: .elapsedMilliseconds),
            capture: c.decode(NetworkSpikeCaptureCounts.self, forKey: .capture),
            fixture: c.decode(NetworkSpikeFixtureCounts.self, forKey: .fixture),
            lookup: c.decodeIfPresent(NetworkSpikeLookupEvidence.self, forKey: .lookup),
            variant: c.decode(NetworkSpikeVariant.self, forKey: .variant),
            resolverBaselineChanged: c.decodeIfPresent(Bool.self, forKey: .resolverBaselineChanged) ?? false
        )
        guard try c.decode(NetworkSpikeMeasurement.self, forKey: .measurement) == measurement else {
            throw NetworkSpikeValidationError.measurementMismatch
        }
    }
}

/// Run-level restoration event, separate from every measurement case.
public struct NetworkSpikeSessionRecord: Encodable, Sendable {
    public let schemaVersion = 1
    public let scope = "session"
    public let confidence = NetworkSpikeConfidence.measured
    public let disposition = NetworkSpikeDisposition.inconclusive
    public let observation = NetworkSpikeObservation.resolverBaselineChanged
    public let macOSBuild: NetworkSpikeBuild
    public init(macOSBuild: NetworkSpikeBuild) { self.macOSBuild = macOSBuild }
}

import Foundation

public enum PrivilegedIPCWireContract {
    public static let wireEnvelopeVersion: UInt16 = 1
    public static let negotiationProtocolVersion: UInt16 = 0
    /// Provisional "v2 plus route slice" (PRD #4 route-only slice). Reserved
    /// identifier: its numeric value implies no later protocol's features;
    /// `operationProfile(of:)` maps it to the v2 operation set. Bumped from 0x7F01 when the network report gained
    /// the owner skip and the takeover failure (M2), from 0x7F02 when it
    /// gained `dns` (M3 D2b), from 0x7F03 when `dns` gained its plan and
    /// skipped domains and the `notApplied` state (M3 D5), from 0x7F04 when
    /// it gained `diagnosis` (M3 D3c), from 0x7F05 when it gained `hold`
    /// and the `routeLost` failure (the DNS pilot), and from 0x7F06 when it
    /// gained the `routesLost` and `routesUnverified` failures, and from
    /// 0x7F07 when `engine.start` gained `excludedRoutes` and the report
    /// `leftOutRoutes` (M4), and from 0x7F08 when it gained the skips of a
    /// local network that came later (M5), `engine.reconnect` (M6) and the
    /// routes the user adds (`includedRoutes`, `addedRoutes`; M4), and from
    /// 0x7F0A when it gained the names the user adds (`extraDomains`,
    /// `addedDomains`), the DNS servers they set (`dnsServers`,
    /// `ownDNSServers`; M4), the skip reason `heldByOtherVPN` (M3) and
    /// `diagnosticsAppended` in `engine.status`, and from 0x7F0B when the user
    /// could approve a VPN's names in the app (`dns.approval`, `dns.approve`,
    /// `dns.withdraw`, the report's `dns.proposal`), and from 0x7F0C when
    /// `engine.start` and the report gained `usesGatewayNames` and
    /// `usesGatewayRoutes` (M4), and from 0x7F0D when names could start
    /// right after the user's yes (`starting` in the answer of `dns.approve`,
    /// `starting` and `lastStart` in the report's `dns`), and from 0x7F0E when
    /// the metadata in `engine.status` named the kinds of what the gateway
    /// sent and the engine did not keep, and the search names it does not use
    /// (`overflow` as a list, `unusedSearchDomains`,
    /// `moreUnusedSearchDomains`), and from 0x7F0F when the metadata said for
    /// each family whether the server offered to carry all traffic
    /// (`allTrafficIPv4`, `allTrafficIPv6`; PRD #5), and from 0x7F10 when a
    /// VPN could take this Mac's internet traffic (`engine.internet`, the
    /// report's `internet`; PRD #5, M2b), and from 0x7F12 when the traffic could
    /// be tested first (`prepare`, `testable`; M2c). 0x7F09 was M5 alone and
    /// is in no installed build. Mismatched versions so
    /// refuse at negotiation instead of at a status decode. Only the current value is
    /// offered, so an app and a helper with different ones negotiate v2.
    /// The helper then serves an ordinary v2 session (no `network`, the
    /// status of an engine with routes is a conflict, v2 stop still cleans
    /// up), and the app does not fall back: it starts no engine on it.
    public static let routeSliceProtocolVersion: UInt16 = 0x7F12
    /// The route-slice version of a build that has OpenVPN (PRD #125). It adds
    /// `engine.startOpenVPN`, the method that carries its descriptor and
    /// `cleanupComplete` in the status, and changes nothing else. Such a build
    /// offers both, so beside one without OpenVPN it speaks the plain
    /// route-slice version. A flavour of the base number, so that a new base
    /// moves both.
    public static let openVPNProtocolVersion: UInt16 = routeSliceProtocolVersion + 0x80
    #if ZEOVPN_OPENVPN
    public static let supportedProtocolVersions: [UInt16] = [1, 2, routeSliceProtocolVersion, openVPNProtocolVersion]
    #else
    public static let supportedProtocolVersions: [UInt16] = [1, 2, routeSliceProtocolVersion]
    #endif

    /// The operation-protocol version whose operations a negotiated version
    /// speaks.
    public static func operationProfile(of version: UInt16) -> UInt16 {
        isRouteSlice(version) ? 2 : version
    }

    public static func isRouteSlice(_ version: UInt16) -> Bool {
        version == routeSliceProtocolVersion || hasOpenVPN(version)
    }

    public static func hasOpenVPN(_ version: UInt16) -> Bool { version == openVPNProtocolVersion }

    public static let maximumFrameBytes = 65_536
    public static let maximumNestingDepth = 8
    public static let maximumObjectMembers = 32
    public static let maximumArrayElements = 128
    public static let maximumTotalNodes = 1_024
    public static let maximumStringBytes = 4_096
    public static let maximumNegotiatedVersions = 16
    public static let maximumActiveLeases = 128
    public static let envelopeKeys = [
        "operation",
        "payload",
        "protocolVersion",
        "requestID",
        "wireEnvelopeVersion",
    ]
    public static let responsePayloadKeys = ["error", "result", "status"]
    public static let errorKeys = ["code", "retryable"]
    public static let lifecycleLeaseResultKeys = ["errorCode", "leaseID", "outcome"]
    public static let transportErrorDomain = "io.github.vtmocanu.zeo-vpn-bar.xpc.transport"
}

public enum PrivilegedIPCTransportErrorCode: Int, CaseIterable, Sendable {
    case invalidFrame = 1
    case unsupportedWireEnvelope = 2
    case responseEncodingFailure = 3

    public var error: NSError {
        NSError(
            domain: PrivilegedIPCWireContract.transportErrorDomain,
            code: rawValue,
            userInfo: [:]
        )
    }
}

public enum PrivilegedIPCOperation: String, CaseIterable, Sendable {
    case negotiate
    case health
    case leaseCreate = "lease.create"
    case leaseQuery = "lease.query"
    case leaseRemove = "lease.remove"
    case leaseRecover = "lease.recover"
    case lifecycleBeginUnregister = "lifecycle.beginUnregister"
    case lifecycleCancelUnregister = "lifecycle.cancelUnregister"
    case engineStart = "engine.start"
    case engineStartOpenVPN = "engine.startOpenVPN"
    case engineStatus = "engine.status"
    case engineStop = "engine.stop"
    case engineReconnect = "engine.reconnect"
    case engineInternet = "engine.internet"
    case dnsApproval = "dns.approval"
    case dnsApprove = "dns.approve"
    case dnsWithdraw = "dns.withdraw"
    case error

    public var isRequestOperation: Bool { self != .error }

    /// The operation-protocol version that introduced the operation. On a
    /// session negotiated below it the helper answers `unknownOperation`,
    /// exactly as an older helper answers an unknown token.
    public var introducedInProtocolVersion: UInt16 {
        switch self {
        case .engineStart, .engineStartOpenVPN, .engineStatus, .engineStop, .engineReconnect, .engineInternet,
             .dnsApproval, .dnsApprove, .dnsWithdraw:
            2
        case .negotiate, .health, .leaseCreate, .leaseQuery, .leaseRemove, .leaseRecover,
             .lifecycleBeginUnregister, .lifecycleCancelUnregister, .error:
            1
        }
    }

    /// Whether a session negotiated at `version` has the operation. Where it
    /// has not, the helper answers `unknownOperation`.
    public func isAvailable(in version: UInt16) -> Bool {
        PrivilegedIPCWireContract.operationProfile(of: version) >= introducedInProtocolVersion
            && (!isRouteSliceOnly || PrivilegedIPCWireContract.isRouteSlice(version))
            && (self != .engineStartOpenVPN || PrivilegedIPCWireContract.hasOpenVPN(version))
    }

    /// Operations that exist only on route-slice sessions.
    public var isRouteSliceOnly: Bool {
        switch self {
        case .engineReconnect, .engineInternet, .dnsApproval, .dnsApprove, .dnsWithdraw: true
        default: false
        }
    }

    public var requestPayloadKeys: [String]? {
        switch self {
        case .negotiate:
            ["supportedProtocolVersions"]
        case .health:
            []
        case .leaseCreate, .leaseRecover:
            ["operationID", "profileID"]
        case .leaseQuery, .leaseRemove:
            ["capability", "leaseID", "profileID"]
        case .lifecycleBeginUnregister, .lifecycleCancelUnregister:
            ["operationID"]
        case .engineStart:
            [
                "attemptID", "capability", "certificatePassphrase", "connectURL", "cookie", "gatewayAddress",
                "leaseID", "pkcs12Chunks", "profileID", "protocol", "serverPin",
            ]
        case .engineStartOpenVPN:
            [
                "attemptID", "capability", "dnsServers", "excludedRoutes", "extraDomains", "gatewayAddress", "gateways", "host",
                "includedRoutes", "leaseID", "port", "profileID", "transport", "trustDigest",
                "usesGatewayNames", "usesGatewayRoutes",
            ]
        case .engineStatus, .engineStop, .engineReconnect:
            ["attemptID", "capability", "leaseID", "profileID"]
        case .engineInternet:
            ["action", "attemptID", "capability", "leaseID", "number", "preparation", "profileID", "testAddress"]
        case .dnsApproval, .dnsWithdraw:
            ["profileID"]
        case .dnsApprove:
            ["attemptID", "capability", "digest", "leaseID", "profileID", "questionVersion"]
        case .error:
            nil
        }
    }

    /// The payload keys on a session negotiated at `protocolVersion`: a
    /// route-slice session's `engine.start` adds `dnsServers`,
    /// `excludedRoutes`, `extraDomains`, `gateways`, `includedRoutes`,
    /// `usesGatewayNames` and `usesGatewayRoutes`.
    public func requestPayloadKeys(protocolVersion: UInt16) -> [String]? {
        guard self == .engineStart, PrivilegedIPCWireContract.isRouteSlice(protocolVersion) else { return requestPayloadKeys }
        return requestPayloadKeys.map { ($0 + ["dnsServers", "excludedRoutes", "extraDomains", "gateways", "includedRoutes",
                                              "usesGatewayNames", "usesGatewayRoutes"]).sorted() }
    }

    /// The success keys on a session negotiated at `protocolVersion`: a
    /// route-slice session's `engine.status` adds `network` and
    /// `diagnosticsAppended`.
    public func successResultKeys(protocolVersion: UInt16) -> [String]? {
        guard self == .engineStatus, PrivilegedIPCWireContract.isRouteSlice(protocolVersion), let keys = successResultKeys else {
            return successResultKeys
        }
        return (keys + ["diagnosticsAppended", "network"] + (PrivilegedIPCWireContract.hasOpenVPN(protocolVersion) ? ["cleanupComplete"] : [])).sorted()
    }

    public var successResultKeys: [String]? {
        switch self {
        case .negotiate:
            ["selectedProtocolVersion", "supportedProtocolVersions"]
        case .health:
            ["activeLeaseCount", "buildVersion", "mode"]
        case .leaseCreate:
            ["capability", "leaseID", "outcome"]
        case .leaseQuery:
            ["state"]
        case .leaseRemove, .leaseRecover, .lifecycleCancelUnregister, .engineReconnect, .dnsApprove, .dnsWithdraw:
            ["outcome"]
        case .engineInternet:
            ["outcome", "reason"]
        case .dnsApproval:
            ["approvals", "proposal"]
        case .lifecycleBeginUnregister:
            ["leases", "outcome"]
        case .engineStart, .engineStop:
            ["engineState"]
        case .engineStartOpenVPN:
            ["engineState", "number"]
        case .engineStatus:
            ["diagnostics", "engineState", "exitReason", "interfaceName", "metadata"]
        case .error:
            nil
        }
    }
}

public enum PrivilegedIPCResponseStatus: String, CaseIterable, Sendable {
    case ok
    case error
}

public enum PrivilegedIPCErrorCode: String, CaseIterable, Sendable {
    case invalidRequest
    case noCommonProtocolVersion
    case protocolVersionMismatch
    case notNegotiated
    case unknownOperation
    case invalidArgument
    case conflict
    case notFound
    case quiescing
    case internalFailure
    /// A route-slice start beside an engine of the other kind, one being
    /// recovered, or a journaled engine not admitted as a slice engine.
    /// Route-slice sessions only.
    case routeSliceBusy

    /// Values that exist only on route-slice sessions.
    public var isRouteSliceOnly: Bool {
        self == .routeSliceBusy
    }
}

public struct PrivilegedIPCErrorPayload: Equatable, Sendable {
    public let code: PrivilegedIPCErrorCode
    public let retryable: Bool

    public init(code: PrivilegedIPCErrorCode, retryable: Bool) {
        self.code = code
        self.retryable = retryable
    }
}

public struct PrivilegedIPCEnvelopeHeader: Equatable, Sendable {
    public let wireEnvelopeVersion: UInt16
    public let protocolVersion: UInt16
    public let operation: PrivilegedIPCOperation
    public let requestID: RequestID

    public init(
        wireEnvelopeVersion: UInt16 = PrivilegedIPCWireContract.wireEnvelopeVersion,
        protocolVersion: UInt16,
        operation: PrivilegedIPCOperation,
        requestID: RequestID
    ) {
        self.wireEnvelopeVersion = wireEnvelopeVersion
        self.protocolVersion = protocolVersion
        self.operation = operation
        self.requestID = requestID
    }
}

public struct PrivilegedIPCRequestEnvelope<Payload: ~Copyable & Sendable>: ~Copyable, Sendable {
    public let header: PrivilegedIPCEnvelopeHeader
    public var payload: Payload

    public init(
        header: PrivilegedIPCEnvelopeHeader,
        payload: consuming Payload
    ) {
        self.header = header
        self.payload = payload
    }
}

public enum PrivilegedIPCResponsePayload<Result: ~Copyable & Sendable>: ~Copyable, Sendable {
    case success(Result)
    case failure(PrivilegedIPCErrorPayload)

    public var status: PrivilegedIPCResponseStatus {
        switch self {
        case .success:
            .ok
        case .failure:
            .error
        }
    }
}

public struct PrivilegedIPCResponseEnvelope<Result: ~Copyable & Sendable>: ~Copyable, Sendable {
    public let header: PrivilegedIPCEnvelopeHeader
    public var payload: PrivilegedIPCResponsePayload<Result>

    public init(
        header: PrivilegedIPCEnvelopeHeader,
        payload: consuming PrivilegedIPCResponsePayload<Result>
    ) {
        self.header = header
        self.payload = payload
    }
}

@objc public protocol PrivilegedIPCService {
    func perform(
        _ request: Data,
        withReply reply: @escaping (Data?, NSError?) -> Void
    )
}

/// What a helper with OpenVPN offers. A method that the other side does not
/// know ends the whole connection, and with it every VPN started over it. So
/// the app calls the second one only on a session of
/// ``PrivilegedIPCWireContract/openVPNProtocolVersion``.
@objc public protocol PrivilegedIPCChannelService: PrivilegedIPCService {
    /// Takes only `engine.startOpenVPN`, and `perform(_:withReply:)` never
    /// takes it. `channel` is the runner's end of its channel to the app.
    func perform(
        _ request: Data,
        channel: FileHandle,
        withReply reply: @escaping (Data?, NSError?) -> Void
    )
}

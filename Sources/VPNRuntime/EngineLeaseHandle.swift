import Foundation
import PrivilegedIPC
import VPNCore

/// The outcome of one engine call through an ``EngineLeaseHandle``.
public enum EngineCallOutcome<Result: Sendable>: Sendable {
    case success(Result)
    case failed(HelperFailure)
    /// The attempt's lease was already released; nothing was sent.
    case leaseReleased
}

/// The helper engine operations the runtime needs, returning outcomes instead
/// of throwing. Services never return `leaseReleased`; only the handle does.
public protocol HelperEngineService: Sendable {
    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult>
    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult>
    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult>
    func engineReconnect(_ request: consuming EngineReconnectRequest) async -> EngineCallOutcome<EngineReconnectResult>
    func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult>
}

extension HelperEngineService {
    /// For services without engines of their own.
    public func engineReconnect(_ request: consuming EngineReconnectRequest) async -> EngineCallOutcome<EngineReconnectResult> {
        .failed(.unavailable)
    }

    public func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult> {
        .failed(.unavailable)
    }
}

/// No engine service: every call fails as unavailable. Used when a helper
/// client cannot be constructed, and as the default for injected graphs.
public struct UnavailableHelperEngineService: HelperEngineService {
    public init() {}

    public func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        .failed(.unavailable)
    }

    public func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        .failed(.unavailable)
    }

    public func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        .failed(.unavailable)
    }
}

/// What a session supplies to start its engine: everything in an
/// `engine.start` except the lease tuple and attempt, which the handle adds.
public struct EngineStartParameters: ~Copyable, Sendable {
    private let engineProtocol: OpenConnectProtocol
    private let connectURL: EngineConnectURL
    private let gatewayAddress: IPAddressLiteral
    private let serverPin: ServerPin
    private let excludedRoutes: [IPPrefix]
    private let includedRoutes: [IPPrefix]
    private let extraDomains: [DNSDomain]
    private let dnsServers: [IPAddressLiteral]
    private let gateways: ProfileGateways?
    private let usesGatewayNames: Bool
    private let usesGatewayRoutes: Bool
    private let cookie: SecretBytes
    private let clientIdentity: EngineClientIdentity?

    /// Applies the `engine.start` grammar; throws `EngineRequestError`.
    public init(
        engineProtocol: OpenConnectProtocol,
        connectURL: EngineConnectURL,
        gatewayAddress: IPAddressLiteral,
        serverPin: ServerPin,
        cookie: consuming SecretBytes,
        clientIdentity: consuming EngineClientIdentity?,
        excludedRoutes: [IPPrefix] = [],
        includedRoutes: [IPPrefix] = [],
        extraDomains: [DNSDomain] = [],
        dnsServers: [IPAddressLiteral] = [],
        gateways: ProfileGateways? = nil,
        usesGatewayNames: Bool = true,
        usesGatewayRoutes: Bool = true
    ) throws {
        try EngineStartRequest.validateCookie(cookie)
        let excludedRoutes = try EngineStartRequest.validateExcludedRoutes(excludedRoutes)
        let includedRoutes = try EngineStartRequest.validateIncludedRoutes(includedRoutes, excludedRoutes: excludedRoutes)
        let extraDomains = try EngineStartRequest.validateExtraDomains(extraDomains)
        let dnsServers = try EngineStartRequest.validateDNSServers(dnsServers)
        let gateways = try EngineStartRequest.validateGateways(gateways, connectURL: connectURL, serverPin: serverPin)
        if clientIdentity != nil, engineProtocol != .anyConnect {
            throw EngineRequestError.clientIdentityNotAllowed
        }
        self.engineProtocol = engineProtocol
        self.connectURL = connectURL
        self.gatewayAddress = gatewayAddress
        self.serverPin = serverPin
        self.excludedRoutes = excludedRoutes
        self.includedRoutes = includedRoutes
        self.extraDomains = extraDomains
        self.dnsServers = dnsServers
        self.gateways = gateways
        self.usesGatewayNames = usesGatewayNames
        self.usesGatewayRoutes = usesGatewayRoutes
        self.cookie = cookie
        self.clientIdentity = clientIdentity
    }

    /// Builds the request. The copyable fields are read into locals before the
    /// move-only ones are taken, which Swift 6.0 requires when partially
    /// consuming `self`.
    consuming func makeRequest(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: consuming LeaseCapability
    ) throws -> EngineStartRequest {
        let engineProtocol = self.engineProtocol
        let connectURL = self.connectURL
        let gatewayAddress = self.gatewayAddress
        let serverPin = self.serverPin
        let excludedRoutes = self.excludedRoutes
        let includedRoutes = self.includedRoutes
        let extraDomains = self.extraDomains
        let dnsServers = self.dnsServers
        let gateways = self.gateways
        let usesGatewayNames = self.usesGatewayNames, usesGatewayRoutes = self.usesGatewayRoutes
        let cookie = self.cookie
        let clientIdentity = self.clientIdentity
        return try EngineStartRequest(
            profileID: profileID,
            leaseID: leaseID,
            capability: capability,
            attemptID: attemptID,
            engineProtocol: engineProtocol,
            connectURL: connectURL,
            gatewayAddress: gatewayAddress,
            serverPin: serverPin,
            cookie: cookie,
            clientIdentity: clientIdentity,
            excludedRoutes: excludedRoutes,
            includedRoutes: includedRoutes,
            extraDomains: extraDomains,
            dnsServers: dnsServers,
            gateways: gateways,
            usesGatewayNames: usesGatewayNames,
            usesGatewayRoutes: usesGatewayRoutes
        )
    }
}

/// A revocable, non-owning handle to one attempt's helper lease, held by the
/// engine session. The capability never leaves this handle except inside the
/// requests it builds, each with its own copy; once the runtime releases the
/// lease, every call answers `leaseReleased` without touching the service.
public final class EngineLeaseHandle: @unchecked Sendable {
    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    private let service: any HelperEngineService
    private let lock = NSLock()
    private var capability: LeaseCapability?

    public init(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: consuming LeaseCapability,
        service: any HelperEngineService
    ) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.attemptID = attemptID
        self.service = service
        self.capability = .some(capability)
    }

    public func start(_ parameters: consuming EngineStartParameters) async -> EngineCallOutcome<EngineStartResult> {
        guard let copy = duplicateCapability() else { return .leaseReleased }
        let request: EngineStartRequest
        do {
            request = try parameters.makeRequest(
                profileID: profileID,
                leaseID: leaseID,
                attemptID: attemptID,
                capability: copy
            )
        } catch {
            // Unreachable: the parameters already passed the same grammar.
            assertionFailure("engine start parameters failed the grammar they were built with")
            return .failed(.protocolError(.invalidArgument))
        }
        return await service.engineStart(request)
    }

    public func status() async -> EngineCallOutcome<EngineStatusResult> {
        guard let copy = duplicateCapability() else { return .leaseReleased }
        return await service.engineStatus(
            EngineStatusRequest(profileID: profileID, leaseID: leaseID, capability: copy, attemptID: attemptID)
        )
    }

    public func stop() async -> EngineCallOutcome<EngineStopResult> {
        guard let copy = duplicateCapability() else { return .leaseReleased }
        return await service.engineStop(
            EngineStopRequest(profileID: profileID, leaseID: leaseID, capability: copy, attemptID: attemptID)
        )
    }

    public func reconnect() async -> EngineCallOutcome<EngineReconnectResult> {
        guard let copy = duplicateCapability() else { return .leaseReleased }
        return await service.engineReconnect(
            EngineReconnectRequest(profileID: profileID, leaseID: leaseID, capability: copy, attemptID: attemptID)
        )
    }

    /// Hands on the user's yes to exactly the proposal that `digest` names.
    public func approveNames(_ digest: DNSProposalDigest) async -> EngineCallOutcome<DNSApproveResult> {
        guard let copy = duplicateCapability() else { return .leaseReleased }
        return await service.dnsApprove(
            DNSApproveRequest(profileID: profileID, leaseID: leaseID, capability: copy, attemptID: attemptID, digest: digest)
        )
    }

    public var isRevoked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return capability == nil
    }

    /// Moves the capability out, revoking the handle. The only exit for the
    /// capability itself.
    func revoke() -> LeaseCapability? {
        lock.lock()
        defer { lock.unlock() }
        return capability.take()
    }

    private func duplicateCapability() -> LeaseCapability? {
        lock.lock()
        defer { lock.unlock() }
        switch capability {
        case .some(let held):
            return held.duplicate()
        case .none:
            return nil
        }
    }
}

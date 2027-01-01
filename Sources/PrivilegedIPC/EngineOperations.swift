import Foundation
import VPNCore

/// Byte bounds of the secret-bearing `engine.start` members, within the v1
/// envelope limits.
public enum EngineWireLimits {
    /// Cookie grammar: 1...4,096 bytes of 0x21...0x7E other than `"` and `\`.
    public static let cookieMaximumBytes = 4_096
    /// Sent as canonical unpadded base64url of at most 1,366 characters.
    public static let certificatePassphraseMaximumBytes = 1_024
    public static let pkcs12MaximumBytes = 30_720
    /// Characters per full chunk (3,072 bytes).
    public static let pkcs12ChunkCharacters = 4_096
    public static let pkcs12MaximumChunks = 10
    public static let diagnosticsMaximumLines = 16
    /// Where the count of diagnostic lines stops: then it only says "at least".
    public static let diagnosticsMaximumCount: UInt64 = 1_000_000_000
    /// The random number that an OpenVPN start is answered with.
    public static let openVPNNumberBytes = 32
}

public enum EngineState: String, CaseIterable, Sendable {
    case starting
    case up
    case reconnecting
    case stopping
    case exited
}

/// Why an engine exited. Null on the wire means it was stopped by `engine.stop`.
public enum EngineExitReason: String, CaseIterable, Sendable {
    case runnerUntrusted
    case interfaceUnavailable
    case identityUnavailable
    case identityFileFailed
    case launchFailed
    case pinMismatch
    case gatewayUnreachable
    case gatewayRouteUnusable
    case sessionRejected
    case invalidMetadata
    case ipChangedOnReconnect
    case engineCrashed
    case engineExited
    case helperStopped
    #if ZEOVPN_ROUTE_SLICE
    /// The route plan was refused or applying it failed. Route-slice sessions
    /// only.
    case networkApplyFailed
    #endif

    /// Values that exist only on route-slice sessions.
    public var isRouteSliceOnly: Bool {
        #if ZEOVPN_ROUTE_SLICE
        self == .networkApplyFailed
        #else
        false
        #endif
    }
}

/// A helper-created tunnel interface name, `utun256` through `utun1023`, with
/// no leading zeros.
public struct TunnelInterfaceName: RawRepresentable, Hashable, Sendable {
    public static let unitRange = 256...1_023

    public let rawValue: String

    public init?(rawValue: String) {
        let prefix = "utun"
        guard rawValue.hasPrefix(prefix) else { return nil }
        let digits = rawValue.utf8.dropFirst(prefix.utf8.count)
        guard (3...4).contains(digits.count),
              digits.allSatisfy({ (0x30...0x39).contains($0) }),
              digits.first != 0x30,
              let unit = Int(String(decoding: digits, as: UTF8.self)),
              Self.unitRange.contains(unit)
        else {
            return nil
        }
        self.rawValue = rawValue
    }
}

public enum EngineRequestError: Error, Equatable, Sendable {
    case invalidCookie
    case invalidCertificatePassphrase
    case invalidPKCS12
    case clientIdentityNotAllowed
    case invalidExcludedRoutes
    case invalidIncludedRoutes
    case invalidExtraDomains
    case invalidDNSServers
    case invalidGateways
    /// Not an IPv4 address.
    case unsupportedGateway
}

/// Why an engine result value was refused.
public enum EngineResultError: Error, Equatable, Sendable {
    case invalidEngineState
    case inconsistentStatus
    case tooManyDiagnostics
    case inconsistentDiagnosticsCount
    case invalidNumber
}

/// An AnyConnect client certificate for one engine: the encrypted PKCS#12
/// bytes and their passphrase, both move-only secrets.
public struct EngineClientIdentity: ~Copyable, Sendable {
    private let passphrase: SecretBytes
    private let pkcs12: SecretBytes

    /// The passphrase is 1...1,024 bytes and the PKCS#12 1...30,720 bytes.
    public init(passphrase: consuming SecretBytes, pkcs12: consuming SecretBytes) throws {
        guard (1...EngineWireLimits.certificatePassphraseMaximumBytes).contains(passphrase.count) else {
            throw EngineRequestError.invalidCertificatePassphrase
        }
        guard (1...EngineWireLimits.pkcs12MaximumBytes).contains(pkcs12.count) else {
            throw EngineRequestError.invalidPKCS12
        }
        self.passphrase = passphrase
        self.pkcs12 = pkcs12
    }

    public borrowing func withPassphraseBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try passphrase.withUnsafeBytes(body)
    }

    public borrowing func withPKCS12Bytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try pkcs12.withUnsafeBytes(body)
    }
}

/// Starts an engine for one attempt of a lease. Move-only: it carries the lease
/// capability, the session cookie and an optional client identity.
public struct EngineStartRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineStart

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    public let engineProtocol: OpenConnectProtocol
    public let connectURL: EngineConnectURL
    public let gatewayAddress: IPAddressLiteral
    public let serverPin: ServerPin
    /// The ranges the user leaves out of this VPN, in address order. They
    /// hold for the whole attempt. Only a route-slice session carries them.
    public let excludedRoutes: [IPPrefix]
    /// The ranges the user adds to this VPN, by the same rules. The helper
    /// keeps them apart from what the gateway reports.
    public let includedRoutes: [IPPrefix]
    /// The names the user adds to this VPN, in alphabetical order. The
    /// helper publishes them only with the user's approval.
    public let extraDomains: [DNSDomain]
    /// The DNS servers the user sets in place of the gateway's, in their
    /// order; empty for the gateway's. They need the same approval.
    public let dnsServers: [IPAddressLiteral]
    /// What the profile lists at this moment. The user's approval of names
    /// is for all of them. This connection is one of them, or on another port
    /// of a listed host, with a listed key. Nil when the list was not given,
    /// also because it is over the bounds: an approval is then for this
    /// connection's server and key alone.
    public let gateways: ProfileGateways?
    /// Whether this attempt uses the names, and the routes, that the gateway
    /// reports. If not, only the user's are used; the gateway's excludes hold
    /// either way.
    public let usesGatewayNames: Bool
    public let usesGatewayRoutes: Bool
    private let capability: LeaseCapability
    private let cookie: SecretBytes
    private let clientIdentity: EngineClientIdentity?

    public init(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: consuming LeaseCapability,
        attemptID: AttemptID,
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
        try Self.validateCookie(cookie)
        let excludedRoutes = try Self.validateExcludedRoutes(excludedRoutes)
        let includedRoutes = try Self.validateIncludedRoutes(includedRoutes, excludedRoutes: excludedRoutes)
        let extraDomains = try Self.validateExtraDomains(extraDomains)
        let dnsServers = try Self.validateDNSServers(dnsServers)
        let gateways = try Self.validateGateways(gateways, connectURL: connectURL, serverPin: serverPin)
        if clientIdentity != nil, engineProtocol != .anyConnect {
            throw EngineRequestError.clientIdentityNotAllowed
        }
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
        self.attemptID = attemptID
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

    /// The wire cookie grammar: 1...4,096 bytes of 0x21...0x7E other than `"`
    /// and `\`. Throws ``EngineRequestError/invalidCookie``.
    package static func validateCookie(_ cookie: borrowing SecretBytes) throws {
        let valid = cookie.withUnsafeBytes { bytes in
            (1...EngineWireLimits.cookieMaximumBytes).contains(bytes.count)
                && bytes.allSatisfy { (0x21...0x7E).contains($0) && $0 != 0x22 && $0 != 0x5C }
        }
        guard valid else { throw EngineRequestError.invalidCookie }
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }

    /// The profile's own rules for the list, applied again on both sides of
    /// the wire. Throws ``EngineRequestError/invalidExcludedRoutes``.
    package static func validateExcludedRoutes(_ routes: [IPPrefix]) throws -> [IPPrefix] {
        do { return try NetworkPolicy.validated(routes) } catch { throw EngineRequestError.invalidExcludedRoutes }
    }

    /// The same for the added routes, none of which may be left out too.
    /// Throws ``EngineRequestError/invalidIncludedRoutes``.
    package static func validateIncludedRoutes(_ routes: [IPPrefix], excludedRoutes: [IPPrefix]) throws -> [IPPrefix] {
        guard let routes = try? NetworkPolicy.validatedIncluded(routes), Set(routes).isDisjoint(with: excludedRoutes)
        else { throw EngineRequestError.invalidIncludedRoutes }
        return routes
    }

    /// The same for the added names. Throws
    /// ``EngineRequestError/invalidExtraDomains``.
    package static func validateExtraDomains(_ names: [DNSDomain]) throws -> [DNSDomain] {
        do { return try NetworkPolicy.validatedExtra(names) } catch { throw EngineRequestError.invalidExtraDomains }
    }

    /// The same for the DNS servers. Throws
    /// ``EngineRequestError/invalidDNSServers``.
    package static func validateDNSServers(_ servers: [IPAddressLiteral]) throws -> [IPAddressLiteral] {
        do { return try NetworkPolicy.validatedServers(servers) } catch { throw EngineRequestError.invalidDNSServers }
    }

    /// Nil stays nil: the profile's list is not known, which is not a list of
    /// this connection alone. A given one must admit the connection. Throws
    /// ``EngineRequestError/invalidGateways``.
    package static func validateGateways(_ gateways: ProfileGateways?, connectURL: EngineConnectURL, serverPin: ServerPin) throws -> ProfileGateways? {
        guard let gateways else { return nil }
        guard let endpoint = connectURL.endpoint, gateways.admits(endpoint, .pin(serverPin)) else { throw EngineRequestError.invalidGateways }
        return gateways
    }

    public borrowing func withCookieBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try cookie.withUnsafeBytes(body)
    }

    public borrowing func withClientIdentity<R>(_ body: (borrowing EngineClientIdentity) throws -> R) rethrows -> R? {
        switch clientIdentity {
        case .some(let identity):
            return try body(identity)
        case .none:
            return nil
        }
    }
}

/// Starts an OpenVPN engine for one attempt of a lease. It carries no key and
/// no password: those go from the app to the runner, on the channel that is
/// handed over with this request. Move-only for the lease capability.
public struct EngineStartOpenVPNRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineStartOpenVPN

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    /// As configured. The helper does not look the name up.
    public let server: VPNEndpoint
    public let transport: OpenVPN.Transport
    /// The one address that the runner connects to, IPv4 for now.
    public let gatewayAddress: IPAddressLiteral
    public let trustDigest: OpenVPNTrustDigest
    // The user's own settings, as in ``EngineStartRequest``.
    public let excludedRoutes: [IPPrefix]
    public let includedRoutes: [IPPrefix]
    public let extraDomains: [DNSDomain]
    public let dnsServers: [IPAddressLiteral]
    /// All servers of the profile, with its rules. Nil when they do not fit in
    /// one list. An approval of names is for these.
    public let gateways: ProfileGateways?
    public let usesGatewayNames: Bool
    public let usesGatewayRoutes: Bool
    private let capability: LeaseCapability

    public init(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: consuming LeaseCapability,
        attemptID: AttemptID,
        server: VPNEndpoint,
        transport: OpenVPN.Transport,
        gatewayAddress: IPAddressLiteral,
        trustDigest: OpenVPNTrustDigest,
        excludedRoutes: [IPPrefix],
        includedRoutes: [IPPrefix] = [],
        extraDomains: [DNSDomain] = [],
        dnsServers: [IPAddressLiteral] = [],
        gateways: ProfileGateways? = nil,
        usesGatewayNames: Bool = true,
        usesGatewayRoutes: Bool = true
    ) throws {
        guard gatewayAddress.family == .ipv4 else { throw EngineRequestError.unsupportedGateway }
        // No server sends this client on to another one.
        guard gateways?.covers(server, .openVPNTrust(trustDigest)) != false else { throw EngineRequestError.invalidGateways }
        // All that can throw comes before the first member is set.
        let excludedRoutes = try EngineStartRequest.validateExcludedRoutes(excludedRoutes)
        let includedRoutes = try EngineStartRequest.validateIncludedRoutes(includedRoutes, excludedRoutes: excludedRoutes)
        let extraDomains = try EngineStartRequest.validateExtraDomains(extraDomains)
        let dnsServers = try EngineStartRequest.validateDNSServers(dnsServers)
        self.includedRoutes = includedRoutes
        self.extraDomains = extraDomains
        self.dnsServers = dnsServers
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
        self.attemptID = attemptID
        self.server = server
        self.transport = transport
        self.gatewayAddress = gatewayAddress
        self.trustDigest = trustDigest
        self.excludedRoutes = excludedRoutes
        self.gateways = gateways
        self.usesGatewayNames = usesGatewayNames
        self.usesGatewayRoutes = usesGatewayRoutes
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

/// Reads one engine's state.
public struct EngineStatusRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineStatus

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    private let capability: LeaseCapability

    public init(profileID: ProfileID, leaseID: LeaseID, capability: consuming LeaseCapability, attemptID: AttemptID) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
        self.attemptID = attemptID
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

/// Stops one engine.
public struct EngineStopRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineStop

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    private let capability: LeaseCapability

    public init(profileID: ProfileID, leaseID: LeaseID, capability: consuming LeaseCapability, attemptID: AttemptID) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
        self.attemptID = attemptID
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

/// Asks one engine for a new connection with the sign-in it has, because its
/// tunnel receives nothing any more (PRD #4, M6). Route-slice sessions only.
public struct EngineReconnectRequest: ~Copyable, Sendable {
    public static let operation = PrivilegedIPCOperation.engineReconnect

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    private let capability: LeaseCapability

    public init(profileID: ProfileID, leaseID: LeaseID, capability: consuming LeaseCapability, attemptID: AttemptID) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
        self.attemptID = attemptID
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

/// What became of the request, not of the reconnect: that shows in the status.
public enum EngineReconnectResult: String, CaseIterable, Sendable {
    /// The engine was told.
    case requested
    /// It is not up, or was told only a short time ago.
    case notNow
}

public struct EngineStartResult: Equatable, Sendable {
    public let engineState: EngineState

    /// A start answers only `starting`.
    public init(engineState: EngineState) throws {
        guard engineState == .starting else { throw EngineResultError.invalidEngineState }
        self.engineState = engineState
    }
}

public struct EngineStartOpenVPNResult: Equatable, Sendable {
    public let engineState: EngineState
    /// Random, for this start only. The helper gives it to the runner that it
    /// has verified, started and journaled, so a greeting with it on the
    /// channel comes from that runner.
    public let number: [UInt8]

    /// Answers only `starting`.
    public init(engineState: EngineState, number: [UInt8]) throws {
        guard engineState == .starting else { throw EngineResultError.invalidEngineState }
        guard number.count == EngineWireLimits.openVPNNumberBytes else { throw EngineResultError.invalidNumber }
        self.engineState = engineState
        self.number = number
    }
}

public struct EngineStopResult: Equatable, Sendable {
    public let engineState: EngineState

    /// A stop answers `stopping` or `exited`.
    public init(engineState: EngineState) throws {
        guard engineState == .stopping || engineState == .exited else {
            throw EngineResultError.invalidEngineState
        }
        self.engineState = engineState
    }
}

public struct EngineStatusResult: Equatable, Sendable {
    public let engineState: EngineState
    public let interfaceName: TunnelInterfaceName?
    public let metadata: EngineNetworkMetadata?
    public let exitReason: EngineExitReason?
    /// At most 16 lines.
    public let diagnostics: [EngineDiagnosticLine]
    /// The lines this attempt has had, also those no longer in `diagnostics`.
    /// On the wire on route-slice sessions only, where a helper always knows it.
    public let diagnosticsAppended: UInt64?
    /// Route-slice sessions only.
    public let network: EngineNetworkReport?
    /// The helper has proven that nothing of an OpenVPN engine is left: no
    /// process, interface, route, DNS or record. False when it has not, and on
    /// sessions without OpenVPN.
    public let cleanupComplete: Bool

    /// An exit reason and `cleanupComplete` require `exited`; metadata is
    /// absent while `starting`; the lines are the last ones of the count.
    public init(
        engineState: EngineState,
        interfaceName: TunnelInterfaceName?,
        metadata: EngineNetworkMetadata?,
        exitReason: EngineExitReason?,
        diagnostics: [EngineDiagnosticLine],
        diagnosticsAppended: UInt64? = nil,
        network: EngineNetworkReport? = nil,
        cleanupComplete: Bool = false
    ) throws {
        guard exitReason == nil || engineState == .exited, !cleanupComplete || engineState == .exited,
              metadata == nil || engineState != .starting
        else {
            throw EngineResultError.inconsistentStatus
        }
        guard diagnostics.count <= EngineWireLimits.diagnosticsMaximumLines else {
            throw EngineResultError.tooManyDiagnostics
        }
        if let count = diagnosticsAppended {
            guard count <= EngineWireLimits.diagnosticsMaximumCount,
                  UInt64(diagnostics.count) == min(count, UInt64(EngineWireLimits.diagnosticsMaximumLines))
            else { throw EngineResultError.inconsistentDiagnosticsCount }
        }
        self.engineState = engineState
        self.interfaceName = interfaceName
        self.metadata = metadata
        self.exitReason = exitReason
        self.diagnostics = diagnostics
        self.diagnosticsAppended = diagnosticsAppended
        self.network = network
        self.cleanupComplete = cleanupComplete
    }
}

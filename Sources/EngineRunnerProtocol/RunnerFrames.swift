import Foundation
import PrivilegedIPC
import VPNCore

// Frame catalogue. Keys are exact; "?" marks a key that is always present and
// may be null. Secret members are SecretChunks: a JSON array of 1...k canonical
// unpadded base64url strings, every one but the last exactly 4,096 characters,
// each decoding to at least 1 byte, no escapes, within the byte cap shown.
//
// | stream         | type                     | body keys                                                                                                   | secret members (byte cap)                          |
// |----------------|--------------------------|-------------------------------------------------------------------------------------------------------------|----------------------------------------------------|
// | app to auth    | authStart                | authGroup?, certificatePassphrase?, clientCertificatePath?, endpoints, gpEntry?, loginPassword, protocol, serverPins, username? | loginPassword (4,096), certificatePassphrase (1,024) |
// | app to auth    | formResponse             | answers, promptID                                                                                           | answers[*].text (1,024)                            |
// | app to auth    | cancel                   | (none)                                                                                                      |                                                    |
// | app to auth    | serverKeyLook            | host, port                                                                                                  |                                                    |
// | auth to app    | form                     | banner?, error?, fields, formID, message?, promptID                                                         |                                                    |
// | auth to app    | diagnostic               | line                                                                                                        |                                                    |
// | auth to app    | succeeded                | connectURL, cookie, gatewayAddress, matchedPin                                                              | cookie (4,096)                                     |
// | auth to app    | failed                   | code                                                                                                        |                                                    |
// | auth to app    | serverKey                | certificates, chainOmitted, pin                                                                             |                                                    |
// | helper to tun. | tunnelStart              | certificatePassphrase?, connectURL, cookie, gatewayAddress, protocol, serverPin                             | cookie (4,096), certificatePassphrase (1,024)      |
// | helper to tun. | openVPNStart             | attemptID, gatewayAddress, host, leaseID, number, port, transport, trustDigest                              |                                                    |
// | helper to tun. | stop                     | (none)                                                                                                      |                                                    |
// | helper to tun. | reconnect                | deadline                                                                                                    |                                                    |
// | tun. to helper | tlsConnected, reconnecting | (none)                                                                                                    |                                                    |
// | tun. to helper | requestedReconnect       | deadline                                                                                                    |                                                    |
// | tun. to helper | up, metadata             | metadata (EngineNetworkMetadata wire keys)                                                                  |                                                    |
// | tun. to helper | diagnostic               | line                                                                                                        |                                                    |
// | tun. to helper | exited                   | code                                                                                                        |                                                    |
//
// Sub-objects: `endpoints[*]` is {host, port} (1...16); `serverPins` has 1...4
// pins; `clientCertificatePath` is non-null iff `certificatePassphrase` is, and
// only for anyConnect; `answers[*]` is {field, selection?, text?} with exactly
// one of the two non-null (at most 16); `fields[*]` is {kind, label, name,
// options?} with `options` ({index, label} list) non-null iff kind is select. A
// non-null `tunnelStart.certificatePassphrase` means the identity descriptor is
// open.
//
// State machines. Auth: the app sends `authStart` once, first; the runner then
// sends any number of `form` and `diagnostic` frames and exactly one terminal
// `succeeded` or `failed`, and exits; each form's promptID is strictly greater
// than the last; the app answers only the latest prompt, or sends `cancel` at
// any time, answered by `failed(cancelled)`. Look: the app sends `serverKeyLook`
// instead of `authStart`; the runner answers with one `serverKey` or `failed`,
// and exits. Tunnel: the helper sends
// `tunnelStart` once, first; the runner sends `tlsConnected` once, `up` once,
// then zero or more `reconnecting` + `metadata` cycles; `requestedReconnect` may
// come after `up`, at most once for each `reconnect`, whose deadline it repeats; `diagnostic` may come at
// any time and one terminal `exited` ends the stream; the helper may send `stop`
// at any time and `reconnect` after `up`. Any violation takes the crash path (`engineCrashed`).
// An OpenVPN runner gets `openVPNStart` in place of `tunnelStart`, and never `reconnect`.

/// Why an auth runner attempt failed.
public enum AuthFailureCode: String, CaseIterable, Sendable {
    case authenticationRejected
    /// The passphrase does not open the client certificate's file.
    case certificatePassphrase
    case pinMismatch
    case samlRequired
    case unsupportedForm
    case gatewayUnreachable
    case gatewayRouteUnusable
    case cancelled
    case engineExited
}

/// Why a tunnel runner exited.
public enum TunnelExitCode: String, CaseIterable, Sendable {
    case pinMismatch
    case gatewayUnreachable
    case gatewayRouteUnusable
    case sessionRejected
    case identityFileFailed
    case invalidMetadata
    case ipChangedOnReconnect
    case engineExited
}

/// An absolute path of 1...1,024 bytes with no NUL and no `.` or `..`
/// component.
public struct RunnerFilePath: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 1_024

    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        guard (1...Self.maximumBytes).contains(bytes.count),
              bytes.first == UInt8(ascii: "/"),
              !bytes.contains(0),
              !rawValue.split(separator: "/", omittingEmptySubsequences: false).contains(where: {
                  $0 == "." || $0 == ".."
              })
        else {
            return nil
        }
        self.rawValue = rawValue
    }
}

/// Byte caps of the secret members of runner frames.
enum RunnerSecretLimits {
    static let loginPasswordMaximumBytes = 4_096
    static let certificatePassphraseMaximumBytes = 1_024
    static let cookieMaximumBytes = 4_096
    static let maximumEndpoints = 16
    static let maximumServerPins = 4
}

/// The app's `authStart` frame body.
public struct AuthStartRequest: ~Copyable, Sendable {
    public let engineProtocol: OpenConnectProtocol
    public let gpEntry: GlobalProtectEntry?
    public let authGroup: OpenConnectAuthGroup?
    public let username: VPNUsername?
    public let endpoints: [VPNEndpoint]
    public let serverPins: [ServerPin]
    public let clientCertificatePath: RunnerFilePath?
    private let loginPassword: SecretBytes
    private let certificatePassphrase: SecretBytes?

    /// Throws ``RunnerProtocolError/invalidBody`` when a member breaks the
    /// frame grammar.
    public init(
        engineProtocol: OpenConnectProtocol,
        gpEntry: GlobalProtectEntry?,
        authGroup: OpenConnectAuthGroup?,
        username: VPNUsername?,
        endpoints: [VPNEndpoint],
        serverPins: [ServerPin],
        clientCertificatePath: RunnerFilePath?,
        loginPassword: consuming SecretBytes,
        certificatePassphrase: consuming SecretBytes?
    ) throws {
        let isAnyConnect = engineProtocol == .anyConnect
        let passphraseCount: Int? = switch certificatePassphrase {
        case .some(let passphrase): passphrase.count
        case .none: nil
        }
        guard (gpEntry != nil) == !isAnyConnect,
              authGroup == nil || isAnyConnect,
              (1...RunnerSecretLimits.maximumEndpoints).contains(endpoints.count),
              (1...RunnerSecretLimits.maximumServerPins).contains(serverPins.count),
              Set(serverPins).count == serverPins.count,
              (clientCertificatePath != nil) == (passphraseCount != nil),
              clientCertificatePath == nil || isAnyConnect,
              (1...RunnerSecretLimits.loginPasswordMaximumBytes).contains(loginPassword.count),
              passphraseCount.map({ (1...RunnerSecretLimits.certificatePassphraseMaximumBytes).contains($0) }) ?? true
        else {
            throw RunnerProtocolError.invalidBody
        }
        self.engineProtocol = engineProtocol
        self.gpEntry = gpEntry
        self.authGroup = authGroup
        self.username = username
        self.endpoints = endpoints
        self.serverPins = serverPins
        self.clientCertificatePath = clientCertificatePath
        self.loginPassword = loginPassword
        self.certificatePassphrase = certificatePassphrase
    }

    public borrowing func withLoginPasswordBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try loginPassword.withUnsafeBytes(body)
    }

    public borrowing func withCertificatePassphraseBytes<R>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R? {
        switch certificatePassphrase {
        case .some(let passphrase):
            return try passphrase.withUnsafeBytes(body)
        case .none:
            return nil
        }
    }
}

/// What a look at a server saw: its pin and its certificates in DER, the
/// server's own first. Nothing in it is secret, and nothing is trusted yet.
public struct ServerKeySighting: Equatable, Sendable {
    public static let maximumCertificates = 10
    public static let maximumCertificateBytes = 8_192
    public static let maximumChainBytes = 20_480

    public let pin: ServerPin
    public let certificates: [[UInt8]]
    /// The chain was over its bound, so only the server's certificate is here.
    public let chainOmitted: Bool

    /// Throws ``RunnerProtocolError/invalidBody`` outside the bounds, and for
    /// a pin of zeros, which can only be a hash that was never calculated.
    public init(pin: ServerPin, certificates: [[UInt8]], chainOmitted: Bool) throws {
        guard (1...Self.maximumCertificates).contains(certificates.count),
              certificates.allSatisfy({ (1...Self.maximumCertificateBytes).contains($0.count) }),
              certificates.reduce(0, { $0 + $1.count }) <= Self.maximumChainBytes,
              !chainOmitted || certificates.count == 1,
              pin.digest.contains(where: { $0 != 0 })
        else {
            throw RunnerProtocolError.invalidBody
        }
        self.pin = pin
        self.certificates = certificates
        self.chainOmitted = chainOmitted
    }
}

/// A frame the app sends to the auth runner.
public enum AuthRunnerRequest: ~Copyable, Sendable {
    case authStart(AuthStartRequest)
    /// Look at this server's certificate. It carries no secret.
    case serverKeyLook(VPNEndpoint)
    case formResponse(ChallengeResponse)
    case cancel
}

/// The auth runner's `succeeded` frame body.
///
/// The cookie is checked here only for its chunk encoding and the 1...4,096
/// byte cap. The wire cookie grammar is checked later, when the app builds the
/// engine start, so a cookie outside it surfaces as an unusable auth result
/// rather than a frame violation.
public struct AuthSuccess: ~Copyable, Sendable {
    public let connectURL: EngineConnectURL
    public let gatewayAddress: IPAddressLiteral
    public let matchedPin: ServerPin
    private let cookie: SecretBytes

    public init(
        connectURL: EngineConnectURL,
        gatewayAddress: IPAddressLiteral,
        matchedPin: ServerPin,
        cookie: consuming SecretBytes
    ) throws {
        guard (1...RunnerSecretLimits.cookieMaximumBytes).contains(cookie.count) else {
            throw RunnerProtocolError.invalidBody
        }
        self.connectURL = connectURL
        self.gatewayAddress = gatewayAddress
        self.matchedPin = matchedPin
        self.cookie = cookie
    }

    public borrowing func withCookieBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try cookie.withUnsafeBytes(body)
    }

    public consuming func takeCookie() -> SecretBytes {
        cookie
    }
}

/// A frame the auth runner sends to the app.
public enum AuthRunnerEvent: ~Copyable, Sendable {
    case form(GatewayAuthForm)
    case diagnostic(EngineDiagnosticLine)
    case succeeded(AuthSuccess)
    case serverKey(ServerKeySighting)
    case failed(AuthFailureCode)
}

/// The helper's `tunnelStart` frame body.
public struct TunnelStartCommand: ~Copyable, Sendable {
    public let engineProtocol: OpenConnectProtocol
    public let connectURL: EngineConnectURL
    public let gatewayAddress: IPAddressLiteral
    public let serverPin: ServerPin
    /// True when the identity descriptor is open for the runner.
    public let hasClientIdentity: Bool
    private let cookie: SecretBytes
    private let certificatePassphrase: SecretBytes?

    public init(
        engineProtocol: OpenConnectProtocol,
        connectURL: EngineConnectURL,
        gatewayAddress: IPAddressLiteral,
        serverPin: ServerPin,
        cookie: consuming SecretBytes,
        certificatePassphrase: consuming SecretBytes?
    ) throws {
        let passphraseCount: Int? = switch certificatePassphrase {
        case .some(let passphrase): passphrase.count
        case .none: nil
        }
        guard (1...RunnerSecretLimits.cookieMaximumBytes).contains(cookie.count),
              passphraseCount.map({ (1...RunnerSecretLimits.certificatePassphraseMaximumBytes).contains($0) }) ?? true,
              passphraseCount == nil || engineProtocol == .anyConnect
        else {
            throw RunnerProtocolError.invalidBody
        }
        self.engineProtocol = engineProtocol
        self.connectURL = connectURL
        self.gatewayAddress = gatewayAddress
        self.serverPin = serverPin
        hasClientIdentity = passphraseCount != nil
        self.cookie = cookie
        self.certificatePassphrase = certificatePassphrase
    }

    public borrowing func withCookieBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try cookie.withUnsafeBytes(body)
    }

    public borrowing func withCertificatePassphraseBytes<R>(
        _ body: (UnsafeRawBufferPointer) throws -> R
    ) rethrows -> R? {
        switch certificatePassphrase {
        case .some(let passphrase):
            return try passphrase.withUnsafeBytes(body)
        case .none:
            return nil
        }
    }
}

/// A clock that all processes share and that goes on while the Mac sleeps.
public enum RunnerClock {
    public static var nanoseconds: UInt64 { clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) }
}

/// The helper's `openVPNStart` frame body. It holds no secret: those come from
/// the app, once it has seen `number` in the runner's greeting.
public struct OpenVPNStartCommand: Equatable, Sendable {
    /// The server as the app named it to the helper. The runner refuses
    /// settings for another one, and connects only to `gatewayAddress`.
    public let server: VPNEndpoint
    public let transport: OpenVPN.Transport
    public let gatewayAddress: IPAddressLiteral
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    public let number: [UInt8]
    public let trustDigest: OpenVPNTrustDigest

    public init(
        server: VPNEndpoint, transport: OpenVPN.Transport, gatewayAddress: IPAddressLiteral, leaseID: LeaseID, attemptID: AttemptID,
        number: [UInt8], trustDigest: OpenVPNTrustDigest
    ) throws {
        guard number.count == EngineWireLimits.openVPNNumberBytes, gatewayAddress.family == .ipv4 else {
            throw RunnerProtocolError.invalidBody
        }
        self.server = server
        self.transport = transport
        self.gatewayAddress = gatewayAddress
        self.leaseID = leaseID
        self.attemptID = attemptID
        self.number = number
        self.trustDigest = trustDigest
    }
}

/// A frame the helper sends to the tunnel runner.
public enum TunnelRunnerCommand: ~Copyable, Sendable {
    case tunnelStart(TunnelStartCommand)
    case openVPNStart(OpenVPNStartCommand)
    case stop
    /// Close the connection and make a new one with the same sign-in. The
    /// runner drops it after `deadline` on ``RunnerClock``, however long the
    /// frame was on its way, and while it repairs the connection already.
    case reconnect(deadline: UInt64)
}

/// A frame the tunnel runner sends to the helper.
public enum TunnelRunnerEvent: Equatable, Sendable {
    case tlsConnected
    case up(EngineNetworkMetadata)
    case metadata(EngineNetworkMetadata)
    case reconnecting
    /// A `reconnect` command is being carried out: its pause ended the loop,
    /// and a new one starts. The deadline tells which command. Nothing is said
    /// about one that was dropped.
    case requestedReconnect(deadline: UInt64)
    case diagnostic(EngineDiagnosticLine)
    case exited(TunnelExitCode)
}

public enum RunnerProtocolError: Error, Equatable, Sendable {
    case frameLengthInvalid
    case malformedFrame
    case unsupportedFrameVersion
    case unknownFrameType
    case invalidBody
    case secretEncodingInvalid
    case limitExceeded
    case endOfStream
    case ioFailure(errno: Int32)
}

/// One direction of one runner socket.
public enum RunnerStream: Sendable {
    case appToAuth
    case authToApp
    case helperToTunnel
    case tunnelToHelper

    /// The largest frame body on this stream, checked on the length prefix
    /// before any allocation.
    public var maximumFrameBytes: Int {
        switch self {
        case .appToAuth: 32_768
        case .authToApp: 32_768
        case .helperToTunnel: 16_384
        case .tunnelToHelper: 32_768
        }
    }
}

/// Token bucket for one receiving stream, kept for the stream's lifetime. The
/// clock is injected so tests are deterministic.
public struct RunnerStreamBudget: Sendable {
    private let framesPerSecond: Int
    private let burst: Int
    private let now: @Sendable () -> ContinuousClock.Instant
    private var tokens: Double
    private var last: ContinuousClock.Instant

    public init(
        framesPerSecond: Int = EngineRunnerProtocolContract.streamFramesPerSecond,
        burst: Int = EngineRunnerProtocolContract.streamFrameBurst,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    ) {
        self.framesPerSecond = framesPerSecond
        self.burst = burst
        self.now = now
        tokens = Double(burst)
        last = now()
    }

    /// Takes one frame from the budget. Throws
    /// ``RunnerProtocolError/limitExceeded`` when it is empty.
    public mutating func charge() throws {
        let current = now()
        let elapsed = last.duration(to: current)
        last = current
        let seconds = Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) / 1e18
        tokens = min(Double(burst), tokens + max(0, seconds) * Double(framesPerSecond))
        guard tokens >= 1 else { throw RunnerProtocolError.limitExceeded }
        tokens -= 1
    }
}

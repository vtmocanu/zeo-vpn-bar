import Darwin

/// The scoped DNS one slot pushes with `--push-dns`: one documentation
/// server inside the slot's split include and one `.test` domain. The /31
/// partner of the server is never assigned by the fixture. `answer` is the
/// documentation address the slot's in-tunnel responder gives for a nonce
/// name (`--answer-dns` only); it is never pushed or printed.
public struct LiveSlotDNS: Sendable, Equatable {
    public let server: String
    public let domain: String
    public let answer: String

    public init(server: String, domain: String, answer: String) {
        self.server = server
        self.domain = domain
        self.answer = answer
    }
}

/// One fixture gateway slot. Every value is a published dummy, never a secret.
public struct LiveSlotConfiguration: Sendable, Equatable {
    public let name: String
    public let port: UInt16
    public let username: String
    public let password: String
    /// The answer to the one challenge round after the password; nil for a
    /// slot that asks no challenge.
    public let challengeAnswer: String?
    public let address: String
    public let netmask: String
    public let splitInclude: String
    /// File names in the state directory, fixed and without a separator.
    public let serverKeyFile: String
    public let caKeyFile: String
    /// Pushed only with `--push-dns`; nil pushes no DNS header at all.
    public let dns: LiveSlotDNS?
    /// The only client certificate the slot accepts: a PEM file in the state
    /// directory that whoever starts the gateway puts there. nil asks for none.
    public let clientCertificateFile: String?

    public init(name: String, port: UInt16, username: String, password: String, challengeAnswer: String? = nil,
                address: String, netmask: String, splitInclude: String, serverKeyFile: String, caKeyFile: String,
                dns: LiveSlotDNS? = nil, clientCertificateFile: String? = nil) {
        self.name = name
        self.port = port
        self.username = username
        self.password = password
        self.challengeAnswer = challengeAnswer
        self.address = address
        self.netmask = netmask
        self.splitInclude = splitInclude
        self.serverKeyFile = serverKeyFile
        self.caKeyFile = caKeyFile
        self.dns = dns
        self.clientCertificateFile = clientCertificateFile
    }

    /// Slot A: username and password, split-include 192.0.2.0/24, no DNS and
    /// never a default route.
    public static let slotA = LiveSlotConfiguration(
        name: "A", port: 18443, username: "fixture-user", password: "fixture-password",
        address: "192.0.2.10", netmask: "255.255.255.0", splitInclude: "192.0.2.0/255.255.255.0",
        serverKeyFile: "slot-a-server.key", caKeyFile: "slot-a-ca.key"
    )

    /// Slot B: username and password, then always one challenge, so every
    /// connect waits for input in the app; split-include 198.51.100.0/24, no
    /// DNS and never a default route.
    public static let slotB = LiveSlotConfiguration(
        name: "B", port: 18444, username: "fixture-user", password: "fixture-password", challengeAnswer: "fixture-code",
        address: "198.51.100.10", netmask: "255.255.255.0", splitInclude: "198.51.100.0/255.255.255.0",
        serverKeyFile: "slot-b-server.key", caKeyFile: "slot-b-ca.key"
    )

    /// The DNS each slot pushes with `--push-dns`, by slot name.
    public static let pushedDNS: [String: LiveSlotDNS] = [
        "A": LiveSlotDNS(server: "192.0.2.53", domain: "a.fixture.test", answer: "203.0.113.65"),
        "B": LiveSlotDNS(server: "198.51.100.53", domain: "b.fixture.test", answer: "203.0.113.66"),
    ]

    /// The same slot on another port, for tests that need a free port.
    public func on(port: UInt16) -> LiveSlotConfiguration {
        LiveSlotConfiguration(name: name, port: port, username: username, password: password,
            challengeAnswer: challengeAnswer, address: address, netmask: netmask, splitInclude: splitInclude,
            serverKeyFile: serverKeyFile, caKeyFile: caKeyFile, dns: dns,
            clientCertificateFile: clientCertificateFile)
    }

    /// The same slot pushing its fixed scoped DNS.
    public func pushingDNS() -> LiveSlotConfiguration {
        LiveSlotConfiguration(name: name, port: port, username: username, password: password,
            challengeAnswer: challengeAnswer, address: address, netmask: netmask, splitInclude: splitInclude,
            serverKeyFile: serverKeyFile, caKeyFile: caKeyFile, dns: Self.pushedDNS[name],
            clientCertificateFile: clientCertificateFile)
    }
}

/// Every bound the live fixture enforces. `production` is the only value the
/// executable uses; tests shorten them.
public struct LiveGatewayLimits: Sendable, Equatable {
    /// TLS handshake complete within this long of accept.
    public var handshakeMilliseconds: Int64 = 10_000
    /// First request byte within this long of the handshake.
    public var firstByteMilliseconds: Int64 = 10_000
    /// Each HTTP request complete within this long of its first byte.
    public var requestMilliseconds: Int64 = 10_000
    /// Every form round of one login within this long of the first accept.
    public var loginMilliseconds: Int64 = 60_000
    /// A tunnel with no client frame for this long is closed (three DPD intervals).
    public var tunnelIdleMilliseconds: Int64 = 180_000
    /// Each CSTP frame complete within this long of its first byte.
    public var frameMilliseconds: Int64 = 10_000
    /// Each send complete within this long.
    public var sendMilliseconds: Int64 = 10_000
    /// Accepted connections per slot per run, refused ones included.
    public var attemptsPerSlot = 64
    /// Hard run lifetime.
    public var lifetimeMilliseconds: Int64 = 4 * 3_600_000
    public var requestBytes = 32 * 1_024
    public var headerCount = 64
    public var frameBytes = 1_024
    public var dpdSeconds = 60
    public var keepaliveSeconds = 60
    /// Certificate validity, comfortably past the lifetime.
    public var certificateSeconds: UInt32 = 6 * 3_600
    /// The longest any single wait runs before deadlines and the clock are
    /// rechecked, so an injected clock takes effect promptly.
    public var pollSliceMilliseconds: Int64 = 1_000

    public init() {}
    public static let production = LiveGatewayLimits()
}

/// Monotonic milliseconds. Injected so tests can move time.
public protocol LiveGatewayClock: Sendable {
    func milliseconds() -> Int64
}

public struct SystemMonotonicClock: LiveGatewayClock {
    public init() {}
    public func milliseconds() -> Int64 { Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC) / 1_000_000) }
}

/// Fixed event tokens. Request text is never part of any output; a DNS
/// receipt carries only the validated nonce label, a certificate receipt only
/// a fingerprint.
public enum LiveGatewayEvent: Sendable, Equatable {
    case loginAccepted, loginRefused, tunnelOpen, tunnelClosed, attemptLimit
    /// A query the in-tunnel responder answered, after its reply was sent.
    case dnsQuery(nonce: String)
    /// The client presented the required certificate: the SHA-256 of the one
    /// it sent, in lowercase hex. Once per connection.
    case certificateAccepted(sha256: String)
    /// The client presented another certificate, or none.
    case certificateRefused, certificateMissing

    public var token: String {
        switch self {
        case .loginAccepted: "login-accepted"
        case .loginRefused: "login-refused"
        case .tunnelOpen: "tunnel-open"
        case .tunnelClosed: "tunnel-closed"
        case .attemptLimit: "attempt-limit"
        case .dnsQuery: "dns-query"
        case .certificateAccepted: "certificate-accepted"
        case .certificateRefused: "certificate-refused"
        case .certificateMissing: "certificate-missing"
        }
    }
}

/// Why a run ended.
public enum LiveGatewayStop: String, Sendable, Equatable {
    case requested
    case endOfInput = "end-of-input"
    case lifetime
    case attemptLimit = "attempt-limit"
    case failed
}

public enum LiveGatewayOutput {
    /// The one readiness line per slot, with a fixed key order. A slot that
    /// pushes DNS also names its server and domain, so a reader can check
    /// them against its own fixed values.
    public static func readyLine(slot: String, port: UInt16, pin: String, dns: LiveSlotDNS? = nil) -> String {
        guard let dns else {
            return "{\"event\":\"ready\",\"pin\":\"\(pin)\",\"port\":\(port),\"slot\":\"\(slot)\"}"
        }
        return "{\"dnsDomains\":[\"\(dns.domain)\"],\"dnsServers\":[\"\(dns.server)\"],\"event\":\"ready\","
            + "\"pin\":\"\(pin)\",\"port\":\(port),\"slot\":\"\(slot)\"}"
    }

    public static func eventLine(slot: String, event: LiveGatewayEvent) -> String {
        if case .dnsQuery(let nonce) = event, LiveDNSResponder.isNonce(nonce) {
            return "{\"event\":\"dns-query\",\"nonce\":\"\(nonce)\",\"slot\":\"\(slot)\"}"
        }
        if case .certificateAccepted(let sha256) = event {
            return "{\"event\":\"certificate-accepted\",\"sha256\":\"\(sha256)\",\"slot\":\"\(slot)\"}"
        }
        return "{\"event\":\"\(event.token)\",\"slot\":\"\(slot)\"}"
    }

    public static func stoppedLine(_ stop: LiveGatewayStop) -> String {
        "{\"event\":\"stopped\",\"reason\":\"\(stop.rawValue)\"}"
    }
}

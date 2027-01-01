import COpenVPN
import Darwin
import Foundation
import OpenVPNChannel
import VPNCore

public enum OpenVPNConnectionEnd: Equatable, Sendable {
    case stopped, invalidConfiguration, unreachable
    /// Nothing came back. A wrong TLS key looks the same from here.
    case noAnswer
    /// One of the two, after something had come back earlier in the run.
    case serverLost
    case serverCertificate, clientCertificate, signInRejected, signInNeeded, keyPassphrase, challenge, noCommonCipher, compression
    case serverTooOld, invalidNetworkSettings, unreadableExclusion, settingsChanged, endedByServer, handshake, other

    init(_ end: copenvpn_end) {
        self = switch end {
        case COPENVPN_END_STOPPED: .stopped
        case COPENVPN_END_INVALID_CONFIGURATION: .invalidConfiguration
        case COPENVPN_END_UNREACHABLE: .unreachable
        case COPENVPN_END_NO_ANSWER: .noAnswer
        case COPENVPN_END_SERVER_CERTIFICATE: .serverCertificate
        case COPENVPN_END_CLIENT_CERTIFICATE: .clientCertificate
        case COPENVPN_END_SIGN_IN: .signInRejected
        case COPENVPN_END_SIGN_IN_AGAIN: .signInNeeded
        case COPENVPN_END_KEY_PASSPHRASE: .keyPassphrase
        case COPENVPN_END_CHALLENGE: .challenge
        case COPENVPN_END_CIPHER: .noCommonCipher
        case COPENVPN_END_COMPRESSION: .compression
        case COPENVPN_END_SERVER_TOO_OLD: .serverTooOld
        case COPENVPN_END_NETWORK_SETTINGS: .invalidNetworkSettings
        case COPENVPN_END_SETTINGS_CHANGED: .settingsChanged
        case COPENVPN_END_UNREAD_EXCLUSION: .unreadableExclusion
        case COPENVPN_END_SERVER_ENDED: .endedByServer
        case COPENVPN_END_HANDSHAKE: .handshake
        default: .other
        }
    }
}

public struct OpenVPNProtection: Equatable, Sendable {
    public let cipher: OpenVPN.Cipher
    /// Nil when the cipher needs no digest.
    public let digest: OpenVPN.Digest?
    /// The server may send compressed packets.
    public let unpacksCompression: Bool
}

public enum OpenVPNConnectionEvent: Equatable, Sendable {
    case waiting, answered, reconnecting
    /// Once for each run.
    case network(OpenVPNNetworkReport, OpenVPNProtection)
    /// The same settings with another offer of all traffic, which is only
    /// passed on.
    case offer(EngineNetworkMetadata)
    /// A reconnect agreed on another cipher, digest or compression.
    case protection(OpenVPNProtection)
    case connected
}

/// One connection. `run` blocks its thread until the end and works once: a
/// second call does nothing and returns `.other`. `stop` may come from any other
/// thread, also before `run`, which then opens no connection.
public final class OpenVPNConnection: @unchecked Sendable {
    // The library's thread owns everything but `session`, which never changes.
    private var session: OpaquePointer!
    private let start: Limits
    private let tunnel: Int32
    private let onEvent: (OpenVPNConnectionEvent) -> Void
    private var collector: NetworkCollector
    private var protection: OpenVPNProtection?
    private var accepted: OpenVPNNetworkReport?
    private var announced: OpenVPNProtection?
    private var question: SecretBytes?

    private struct Limits {
        let gateway: IPAddressLiteral
        /// The server's name in the settings.
        let host: String?
        let allowsCBC: Bool
        let allowsCompression: Bool
        let usesServerRoutes: Bool
    }

    /// `tunnel` stays the caller's: the library gets a copy for each use.
    /// Every packet on it has the four-byte header of a macOS utun. `onEvent`
    /// is called on the thread of `run`. Without `usesServerRoutes` the helper applies
    /// none of them, and an exclusion that cannot be read is no reason to end.
    public init?(gateway: IPAddressLiteral, host: String? = nil, allowsCBC: Bool, allowsCompression: Bool, usesServerRoutes: Bool = true,
                 tunnel: Int32, onEvent: @escaping (OpenVPNConnectionEvent) -> Void) {
        start = Limits(gateway: gateway, host: host, allowsCBC: allowsCBC, allowsCompression: allowsCompression, usesServerRoutes: usesServerRoutes)
        self.tunnel = tunnel
        self.onEvent = onEvent
        collector = NetworkCollector(gateway: gateway, host: host)
        var callbacks = Self.callbacks
        callbacks.context = Unmanaged.passUnretained(self).toOpaque()
        guard let created = copenvpn_create(&callbacks) else { return nil }
        session = created
    }

    deinit { if let session { copenvpn_free(session) } }

    public func stop() { copenvpn_stop(session) }

    /// What the server asked, once, after `run` has returned `.challenge`.
    public func takeQuestion() -> SecretBytes? { question.take() }

    /// What the server wants outside the VPN, in its own words, after `run` has
    /// returned `.unreadableExclusion`.
    public private(set) var unreadableExclusion: String?

    public func run(_ request: consuming OpenVPNStart) -> OpenVPNConnectionEnd {
        // Our copies of the keys and of the sign-in are gone when it returns,
        // before the connection, which can last for days.
        if let end = prepare(request) { return end }
        // The library holds only a plain pointer to this object.
        return withExtendedLifetime(self) { OpenVPNConnectionEnd(copenvpn_run(session)) }
    }

    /// Nil when the connection can be run.
    private func prepare(_ request: consuming OpenVPNStart) -> OpenVPNConnectionEnd? {
        guard request.address == start.gateway, request.allowsCBC == start.allowsCBC,
              (request.compression?.needsConsent == true) == start.allowsCompression,
              request.silenceTimeoutSeconds > 0, let configuration = try? ConfigurationWriter.write(request)
        else { return .invalidConfiguration }
        var username = request.username ?? ""
        let timeouts = (request.connectTimeoutSeconds, request.reconnectTimeoutSeconds, request.answerTimeoutSeconds,
                        request.silenceTimeoutSeconds)
        let isFirst = configuration.withUnsafeBytes { configuration in
            username.withUTF8 { username in
                request.password.withOptionalBytes { password in
                    request.code.withOptionalBytes { code in
                        request.question.withOptionalBytes { question in
                            request.clientKeyPassphrase.withOptionalBytes { passphrase in
                                var options = copenvpn_options()
                                options.configuration = Self.view(configuration)
                                options.username = Self.view(UnsafeRawBufferPointer(username))
                                options.password = Self.view(password)
                                options.response = Self.view(code)
                                options.question = Self.view(question)
                                options.key_passphrase = Self.view(passphrase)
                                options.allow_cbc = start.allowsCBC
                                options.allow_compression = start.allowsCompression
                                options.connect_timeout_seconds = timeouts.0
                                options.reconnect_timeout_seconds = timeouts.1
                                options.answer_timeout_seconds = timeouts.2
                                options.silence_timeout_seconds = timeouts.3
                                return copenvpn_prepare(session, &options)
                            }
                        }
                    }
                }
            }
        }
        return isFirst ? nil : .other
    }

    private static func view(_ bytes: UnsafeRawBufferPointer) -> copenvpn_bytes {
        copenvpn_bytes(bytes: bytes.baseAddress?.assumingMemoryBound(to: CChar.self), count: bytes.count)
    }

    private static func text<Characters>(_ characters: inout Characters) -> String {
        withUnsafeBytes(of: &characters) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    // MARK: Calls from the library

    private static func at(_ context: UnsafeMutableRawPointer?) -> OpenVPNConnection {
        Unmanaged<OpenVPNConnection>.fromOpaque(context!).takeUnretainedValue()
    }

    private static var callbacks: copenvpn_callbacks { copenvpn_callbacks(
        context: nil,
        state: { context, state in
            let connection = OpenVPNConnection.at(context)
            switch state {
            case COPENVPN_STATE_WAITING: connection.onEvent(.waiting)
            case COPENVPN_STATE_ANSWERED: connection.onEvent(.answered)
            case COPENVPN_STATE_CONNECTED: connection.onEvent(.connected)
            case COPENVPN_STATE_RECONNECTING: connection.onEvent(.reconnecting)
            default: break
            }
        },
        begin: { context in
            let connection = OpenVPNConnection.at(context)
            connection.collector = NetworkCollector(gateway: connection.start.gateway, host: connection.start.host)
            connection.protection = nil
            return true
        },
        server: { context, address, isIPv6 in
            !isIPv6 && OpenVPNConnection.at(context).collector.isServer(String(cString: address!))
        },
        address: { context, address, prefix, isIPv6 in
            OpenVPNConnection.at(context).collector.address(String(cString: address!), prefix: Int(prefix), isIPv6: isIPv6)
        },
        route: { context, address, prefix, isIPv6, isExcluded in
            OpenVPNConnection.at(context).collector.route(
                String(cString: address!), prefix: Int(prefix), isIPv6: isIPv6, isExcluded: isExcluded)
        },
        default_route: { context, ipv4, ipv6 in OpenVPNConnection.at(context).collector.defaultRoute(ipv4: ipv4, ipv6: ipv6) },
        dns_server: { context, address in OpenVPNConnection.at(context).collector.dnsServer(String(cString: address!)) },
        dns_domain: { context, domain in
            OpenVPNConnection.at(context).collector.dnsDomain(String(cString: domain!))
            return true
        },
        mtu: { context, mtu in OpenVPNConnection.at(context).collector.setMTU(Int(mtu)) },
        omitted: { context, what in
            let connection = OpenVPNConnection.at(context)
            switch what {
            case COPENVPN_OMITTED_DNS: connection.collector.omittedDNS()
            case COPENVPN_OMITTED_DOMAIN: connection.collector.omittedDomain()
            case COPENVPN_OMITTED_BLOCK: connection.collector.omittedBlock()
            default: connection.collector.omittedOther()
            }
        },
        unread_route: { context, route in
            var route = route!.pointee
            OpenVPNConnection.at(context).collector.unreadRoute(
                OpenVPNConnection.text(&route.address), mask: OpenVPNConnection.text(&route.mask), isIPv6: route.is_ipv6, isExcluded: route.excluded,
                isPlain: route.plain)
        },
        protection: { context, cipher, digest, compression in
            OpenVPNConnection.at(context).accept(
                cipher: String(cString: cipher!), digest: String(cString: digest!), compression: String(cString: compression!))
        },
        establish: { context in OpenVPNConnection.at(context).establish() },
        question: { context, bytes, count in
            OpenVPNConnection.at(context).keep(question: UnsafeRawBufferPointer(start: bytes, count: count))
        }
    ) }

    /// The push limits should have refused all of this before. Looked at once
    /// more, because a server without negotiation pushes no cipher at all.
    static func protection(
        cipher: String, digest: String, compression: String, allowsCBC: Bool, allowsCompression: Bool
    ) -> OpenVPNProtection? {
        guard let cipher = OpenVPN.Cipher(rawValue: cipher), allowsCBC || !cipher.isCBC else { return nil }
        let knownDigest = OpenVPN.Digest(rawValue: digest)
        guard cipher.isCBC ? knownDigest != nil : digest.isEmpty else { return nil }
        let unpacks: Bool
        switch compression {
        case "", "COMP_STUBv2": unpacks = false
        case "LZO_STUB", "COMP_STUB":
            guard allowsCompression else { return nil }
            unpacks = false
        case "LZO", "LZO_SWAP", "LZ4", "LZ4v2", "ANY", "ANY_LZO":
            guard allowsCompression else { return nil }
            unpacks = true
        default: return nil
        }
        return OpenVPNProtection(cipher: cipher, digest: knownDigest, unpacksCompression: unpacks)
    }

    private func accept(cipher: String, digest: String, compression: String) -> Bool {
        protection = Self.protection(
            cipher: cipher, digest: digest, compression: compression,
            allowsCBC: start.allowsCBC, allowsCompression: start.allowsCompression)
        return protection != nil
    }

    /// One that is too long is not kept, and the app then has none to show.
    private func keep(question bytes: UnsafeRawBufferPointer) {
        guard (1...OpenVPNQuestion.maximumBytes).contains(bytes.count),
              var copy = try? SecretBytesBuilder(capacity: bytes.count),
              (try? copy.append(contentsOf: bytes)) != nil else { return }
        question = copy.finish()
    }

    /// The settings of a connection are fixed when it is first established. If
    /// a reconnect or a later message of the server brings others, the attempt
    /// ends, and a new start gets them through all checks again. An offer of
    /// all traffic is not applied, so another one is only reported.
    private func establish() -> Int32 {
        if start.usesServerRoutes, let range = collector.unreadableExclusion {
            unreadableExclusion = range
            return COPENVPN_UNREAD_EXCLUSION
        }
        guard let protection, let report = try? collector.report() else { return -1 }
        if let accepted, !accepted.hasSameSettings(as: report) { return COPENVPN_CHANGED }
        // First the descriptor: settings are announced only for a tunnel that exists.
        let descriptor = fcntl(tunnel, F_DUPFD_CLOEXEC, 3)
        guard descriptor >= 0 else { return -1 }
        if accepted == nil {
            accepted = report
            onEvent(.network(report, protection))
        } else {
            if accepted != report {
                accepted = report
                onEvent(.offer(report.metadata))
            }
            if announced != protection { onEvent(.protection(protection)) }
        }
        announced = protection
        return descriptor
    }
}

extension Optional where Wrapped == SecretBytes {
    /// An empty view when there is no secret.
    borrowing func withOptionalBytes<Result>(_ body: (UnsafeRawBufferPointer) -> Result) -> Result {
        switch self {
        case .none: body(UnsafeRawBufferPointer(start: nil, count: 0))
        case .some(let bytes): bytes.withUnsafeBytes(body)
        }
    }
}

import Dispatch
import struct Foundation.Data
import Network
import Security
import VPNCore

/// Asks one address for one page: a connection, TLS, one `GET`, and the header
/// of the answer. The system's web client is not used, because it brings
/// cookies, saved sign-ins, proxies and redirects of its own.
///
/// Everything happens on `queue`, and the answer is given only after the
/// connection is closed.
///
/// The system can be told to prefer a direct connection, not to insist on one: if
/// that fails it may try a proxy of this Mac. So each connection is asked how it
/// was made, and through a proxy nothing is sent.
///
/// Through a VPN it connects to a ``PageRelay`` of the app and is never told the
/// server's address. It then asks for nothing before the relay has seen that the
/// connection is the app's own.
final class WebsiteRequest: @unchecked Sendable {
    let queue = DispatchQueue(label: "zeo.check.website")
    private let site: WebsiteAddress
    let connection: NWConnection
    let trust: ServerTrust?
    private let relay: PageRelay?
    private var head = ResponseHead()
    private var continuation: CheckedContinuation<AttemptOutcome, Never>?
    private var outcome: AttemptOutcome?
    private var hasSent = false

    /// `anchors` are a test's own issuers, trusted beside those of this Mac, and
    /// `proxies` its own proxies. Those are used at once: no address
    /// of this Mac makes the system fall back to one.
    static func run(
        _ site: WebsiteAddress, at address: IPAddressLiteral, anchors: [SecCertificate] = [], proxies: [ProxyConfiguration] = []
    ) async -> AttemptOutcome {
        guard let request = WebsiteRequest(site, at: address, anchors: anchors, proxies: proxies) else { return .failed }
        return await request.answer()
    }

    static func run(
        _ site: WebsiteAddress, through relay: PageRelay, anchors: [SecCertificate] = [], proxies: [ProxyConfiguration] = []
    ) async -> AttemptOutcome {
        await WebsiteRequest(site, to: .unix(path: relay.path), relay: relay, anchors: anchors, proxies: proxies).answer()
    }

    private func answer() async -> AttemptOutcome {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { [self] in
                    if wait(continuation) { connection.start(queue: queue) }
                }
            }
        } onCancel: {
            queue.async { [self] in end(.interrupted) }
        }
    }

    convenience init?(_ site: WebsiteAddress, at address: IPAddressLiteral, anchors: [SecCertificate] = [], proxies: [ProxyConfiguration] = []) {
        let host: NWEndpoint.Host
        switch address.family {
        case .ipv4:
            guard let ipv4 = IPv4Address(Data(address.bytes)) else { return nil }
            host = .ipv4(ipv4)
        case .ipv6:
            guard let ipv6 = IPv6Address(Data(address.bytes)) else { return nil }
            host = .ipv6(ipv6)
        }
        guard let port = NWEndpoint.Port(rawValue: site.endpoint.port) else { return nil }
        self.init(site, to: .hostPort(host: host, port: port), anchors: anchors, proxies: proxies)
    }

    init(_ site: WebsiteAddress, to endpoint: NWEndpoint, relay: PageRelay? = nil, anchors: [SecCertificate] = [], proxies: [ProxyConfiguration] = []) {
        self.site = site
        self.relay = relay
        trust = site.isEncrypted ? ServerTrust(host: site.endpoint.host, anchors: anchors, queue: queue) : nil
        let parameters = NWParameters(tls: trust?.options, tcp: NWProtocolTCP.Options())
        parameters.preferNoProxies = proxies.isEmpty
        if !proxies.isEmpty {
            let context = NWParameters.PrivacyContext(description: "zeo.check.test")
            context.proxyConfigurations = proxies
            parameters.setPrivacyContext(context)
        }
        connection = NWConnection(to: endpoint, using: parameters)
    }

    /// All of the request. Nothing in it comes from the user but the host and the
    /// path.
    static func bytes(for site: WebsiteAddress) -> Data {
        Data("GET \(site.path) HTTP/1.1\r\nHost: \(site.authority)\r\nUser-Agent: website-check\r\nAccept: */*\r\nConnection: close\r\n\r\n".utf8)
    }

    /// Whoever waits is answered once. False if the request was cancelled before it
    /// began: then nothing is opened.
    func wait(_ continuation: CheckedContinuation<AttemptOutcome, Never>) -> Bool {
        if let outcome {
            continuation.resume(returning: outcome)
            return false
        }
        self.continuation = continuation
        connection.stateUpdateHandler = { [weak self] in self?.changed(to: $0) }
        return true
    }

    func changed(to state: NWConnection.State) {
        switch state {
        case .ready: askHowConnected()
        // The system would try again later, a check does not.
        case .waiting(let error): end(outcome(of: error))
        // The connection is over: no other state has to follow.
        case .failed(let error):
            end(outcome(of: error))
            close()
        case .cancelled: close()
        default: break
        }
    }

    private func askHowConnected() {
        connection.requestEstablishmentReport(queue: queue) { [weak self] report in
            guard let self, self.outcome == nil else { return }
            // Not reached directly, or not known.
            guard let report, !report.usedProxy else { return self.end(.failed) }
            guard let relay = self.relay else { return self.send() }
            relay.whenAdmitted { [weak self] isOwn in
                guard let self else { return }
                self.queue.async { self.admitted(isOwn) }
            }
        }
    }

    private func admitted(_ isOwn: Bool) {
        guard outcome == nil else { return }
        if isOwn { send() } else { end(.failed) }
    }

    private func send() {
        guard !hasSent else { return }
        hasSent = true
        // If this fails, the read says so, or still brings an early answer.
        connection.send(content: Self.bytes(for: site), completion: .contentProcessed { _ in })
        receive()
    }

    private func receive() {
        guard outcome == nil else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            self?.received(data, isComplete: isComplete, error)
        }
    }

    private func received(_ data: Data?, isComplete: Bool, _ error: NWError?) {
        guard outcome == nil else { return }
        switch head.read(data ?? Data()) {
        case .answer(let status, let locations): return end(.observed(.answered(status: status, redirect: redirect(status, locations))))
        case .invalid: return end(.observed(.invalidResponse))
        case .incomplete: break
        }
        if let error { return end(outcome(of: error)) }
        guard !isComplete else { return end(.observed(head.hasBegun ? .invalidResponse : .noResponse)) }
        receive()
    }

    private func redirect(_ status: Int, _ locations: [String]) -> CheckObservation.Redirect? {
        guard [301, 302, 303, 307, 308].contains(status) else { return nil }
        guard locations.count == 1, let host = site.redirectHost(locations[0]) else { return .unnamed }
        return .host(host)
    }

    private func outcome(of error: NWError) -> AttemptOutcome {
        if trust?.isRefused == true { return .observed(.certificateNotTrusted) }
        switch error {
        case .tls: return .observed(.encryptionFailed)
        case .posix(.ECONNREFUSED) where !hasSent: return .refused
        // Only a server that accepted the connection can end it.
        case .posix(.ECONNRESET), .posix(.EPIPE), .posix(.ENOTCONN), .posix(.ECONNABORTED): return .observed(head.hasBegun ? .invalidResponse : .noResponse)
        default: return hasSent ? .observed(.noResponse) : .failed
        }
    }

    /// The first call decides; later ones do nothing.
    private func end(_ outcome: AttemptOutcome) {
        guard self.outcome == nil else { return }
        self.outcome = outcome
        // Not started yet: `start` answers.
        guard continuation != nil else { return }
        connection.forceCancel()
    }

    private func close() {
        connection.stateUpdateHandler = nil
        continuation?.resume(returning: outcome ?? .interrupted)
        continuation = nil
    }
}

/// Decides whether the server is the one that was typed, with this Mac's own
/// trust settings and without any traffic of its own.
final class ServerTrust: @unchecked Sendable {
    let options = NWProtocolTLS.Options()
    /// Only on the request's queue.
    private(set) var isRefused = false
    /// How often macOS wanted a certificate of the user for the server and got none. That can be more than once for one connection.
    private(set) var declined = 0

    init(host: String, anchors: [SecCertificate], queue: DispatchQueue) {
        let security = options.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(security, .TLSv12)
        sec_protocol_options_add_tls_application_protocol(security, "http/1.1")
        // An address is not a name that a server is asked for.
        if IPAddressLiteral(rawValue: host) == nil { sec_protocol_options_set_tls_server_name(security, host) }
        // Every run sees the certificate again.
        sec_protocol_options_set_tls_resumption_enabled(security, false)
        sec_protocol_options_set_tls_tickets_enabled(security, false)
        // Answered here, so that the choice of a certificate is not left to macOS.
        sec_protocol_options_set_challenge_block(security, { [weak self] _, complete in
            self?.declined += 1
            complete(nil)
        }, queue)
        sec_protocol_options_set_verify_block(security, { [weak self] _, trust, complete in
            let trust = sec_trust_copy_ref(trust).takeRetainedValue()
            guard Self.prepare(trust, host: host, anchors: anchors) else {
                self?.isRefused = true
                return complete(false)
            }
            let status = SecTrustEvaluateAsyncWithError(trust, queue) { _, isTrusted, _ in
                if !isTrusted { self?.isRefused = true }
                complete(isTrusted)
            }
            if status != errSecSuccess {
                self?.isRefused = true
                complete(false)
            }
        }, queue)
    }

    /// Two settings, because missing certificates and revocation are fetched
    /// separately. Without either of them nothing is evaluated.
    private static func prepare(_ trust: SecTrust, host: String, anchors: [SecCertificate]) -> Bool {
        guard let revocation = SecPolicyCreateRevocation(kSecRevocationUseAnyAvailableMethod | kSecRevocationNetworkAccessDisabled),
              SecTrustSetPolicies(trust, [SecPolicyCreateSSL(true, host as CFString), revocation] as CFArray) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
        else { return false }
        guard !anchors.isEmpty else { return true }
        return SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess
            && SecTrustSetAnchorCertificatesOnly(trust, false) == errSecSuccess
    }
}

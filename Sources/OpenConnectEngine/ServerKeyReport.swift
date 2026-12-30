import EngineRunnerProtocol
import Foundation
import Security
import VPNCore

/// What the app shows about a server before the user trusts it. Names come
/// from the server and are not checked here.
public struct ServerKeyReport: Equatable, Sendable {
    /// What macOS thinks of the certificate for this host name. It decides
    /// what the app offers, never whether a server is accepted.
    public enum SystemOpinion: Equatable, Sendable {
        case trusted
        case notTrusted
        /// The server sent more certificates than the app reads.
        case notChecked
    }

    public let endpoint: VPNEndpoint
    public let pin: ServerPin
    public let subject: String?
    public let issuer: String?
    public let notBefore: Date
    public let notAfter: Date
    public let opinion: SystemOpinion

    public init(
        endpoint: VPNEndpoint, pin: ServerPin, subject: String?, issuer: String?,
        notBefore: Date, notAfter: Date, opinion: SystemOpinion
    ) {
        self.endpoint = endpoint
        self.pin = pin
        self.subject = subject
        self.issuer = issuer
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.opinion = opinion
    }

    /// Nil when the first certificate cannot be read, or its key is not the
    /// one that `sighting` names: what is shown must be what gets trusted.
    /// `anchors` replaces the system's, for tests.
    init?(endpoint: VPNEndpoint, sighting: ServerKeySighting, anchors: [SecCertificate]? = nil) {
        guard let leaf = sighting.certificates.first, let certificate = ServerCertificate(der: leaf),
              certificate.pin == sighting.pin
        else { return nil }
        let opinion: SystemOpinion = sighting.chainOmitted ? .notChecked
            : Self.isTrusted(sighting.certificates, host: endpoint.host, anchors: anchors) ? .trusted : .notTrusted
        self.init(endpoint: endpoint, pin: sighting.pin, subject: certificate.subject, issuer: certificate.issuer,
                  notBefore: certificate.notBefore, notAfter: certificate.notAfter, opinion: opinion)
    }

    /// The system's TLS policy for `host`, without network access. The first
    /// certificate is the server's, the others only help to build the chain.
    private static func isTrusted(_ chain: [[UInt8]], host: String, anchors: [SecCertificate]?) -> Bool {
        let certificates = chain.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
        guard certificates.count == chain.count else { return false }
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, host as CFString)
        guard SecTrustCreateWithCertificates(certificates as CFArray, policy, &trust) == errSecSuccess, let trust,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess
        else { return false }
        if let anchors, SecTrustSetAnchorCertificates(trust, anchors as CFArray) != errSecSuccess { return false }
        return SecTrustEvaluateWithError(trust, nil)
    }
}

public enum ServerKeyLookFailure: Error, Equatable, Sendable {
    case unreachable
    case noUsableRoute
    case timedOut
    case cancelled
    /// The server's certificate or key could not be read.
    case unusableCertificate
    case runnerUntrusted
    case runnerFailed
    /// Another look is running.
    case busy
}

/// Looks at one server at a time, in a runner of its own that gets no secret.
public actor ServerKeyLooker {
    public static let timeLimit: Duration = .seconds(20)

    private let launcher: AuthRunnerLauncher
    private let timeLimit: Duration
    private var isLooking = false

    public init() { launcher = AuthRunnerLauncher(); timeLimit = Self.timeLimit }

    init(launcher: AuthRunnerLauncher, timeLimit: Duration) {
        self.launcher = launcher
        self.timeLimit = timeLimit
    }

    public func look(at endpoint: VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure> {
        guard !isLooking else { return .failure(.busy) }
        isLooking = true
        defer { isLooking = false }
        let sighting: ServerKeySighting
        switch await sight(endpoint) {
        case .success(let seen): sighting = seen
        case .failure(let failure): return .failure(failure)
        }
        // Evaluating a chain can block, so it runs outside this actor.
        let report = await Task.detached { ServerKeyReport(endpoint: endpoint, sighting: sighting) }.value
        if Task.isCancelled { return .failure(.cancelled) }
        return report.map { .success($0) } ?? .failure(.unusableCertificate)
    }

    private func sight(_ endpoint: VPNEndpoint) async -> Result<ServerKeySighting, ServerKeyLookFailure> {
        if Task.isCancelled { return .failure(.cancelled) }
        let runner: AuthRunnerConnection
        do { runner = try await launcher.launch() }
        catch AuthRunnerLaunchError.runnerUntrusted { return .failure(.runnerUntrusted) }
        catch { return .failure(.runnerFailed) }
        // Ending the runner also ends a pending read or write.
        let limit = timeLimit
        let timer = Task {
            try await Task.sleep(for: limit)
            await runner.finish(killImmediately: true)
        }
        let started = ContinuousClock.now
        let result = await withTaskCancellationHandler {
            await Self.exchange(endpoint, runner)
        } onCancel: {
            Task { await runner.finish(killImmediately: true) }
        }
        timer.cancel()
        await runner.finish(killImmediately: true)
        if Task.isCancelled { return .failure(.cancelled) }
        if case .failure(.runnerFailed) = result, ContinuousClock.now - started >= limit { return .failure(.timedOut) }
        return result
    }

    private static func exchange(
        _ endpoint: VPNEndpoint, _ runner: AuthRunnerConnection
    ) async -> Result<ServerKeySighting, ServerKeyLookFailure> {
        do {
            try await runner.send(try RunnerFrameCodec.encode(AuthRunnerRequest.serverKeyLook(endpoint)))
            guard let frame = try await runner.receive().take() else { return .failure(.runnerFailed) }
            var decoded: AuthRunnerEvent?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
            guard let event = decoded.take() else { return .failure(.runnerFailed) }
            switch consume event {
            case .serverKey(let sighting): return .success(sighting)
            case .failed(.gatewayUnreachable): return .failure(.unreachable)
            case .failed(.gatewayRouteUnusable): return .failure(.noUsableRoute)
            case .failed(.cancelled): return .failure(.cancelled)
            case .failed: return .failure(.unusableCertificate)
            case .form: return .failure(.runnerFailed)
            case .diagnostic: return .failure(.runnerFailed)
            case .succeeded: return .failure(.runnerFailed)
            }
        } catch {
            return .failure(.runnerFailed)
        }
    }
}

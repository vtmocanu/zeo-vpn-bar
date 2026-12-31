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
    /// `trusted`, but not by an issuer that came with macOS: only by an issuer
    /// or certificate that the user or a company added to this Mac. For the
    /// text only; it changes nothing that the app offers. False also when that
    /// could not be found out.
    public let needsAddedTrust: Bool

    public init(
        endpoint: VPNEndpoint, pin: ServerPin, subject: String?, issuer: String?,
        notBefore: Date, notAfter: Date, opinion: SystemOpinion, needsAddedTrust: Bool = false
    ) {
        self.endpoint = endpoint
        self.pin = pin
        self.subject = subject
        self.issuer = issuer
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.opinion = opinion
        self.needsAddedTrust = opinion == .trusted && needsAddedTrust
    }

    /// Nil when this app or macOS cannot read the first certificate, or its key
    /// is not the one that `sighting` names: what is shown must be what gets
    /// trusted.
    /// `anchors` replaces everything this Mac trusts, and `builtInAnchors` what
    /// came with macOS, for tests.
    init?(
        endpoint: VPNEndpoint, sighting: ServerKeySighting, anchors: [SecCertificate]? = nil,
        builtInAnchors: () -> [SecCertificate]? = Self.anchorsOfMacOS
    ) {
        guard let leaf = sighting.certificates.first, let certificate = ServerCertificate(der: leaf),
              certificate.pin == sighting.pin,
              SecCertificateCreateWithData(nil, Data(leaf) as CFData) != nil
        else { return nil }
        // One date for both checks, so that only the issuers differ.
        let now = Date()
        func evaluate(_ anchors: [SecCertificate]?) -> Evaluation? {
            Self.evaluate(sighting.certificates, host: endpoint.host, at: now, anchors: anchors)
        }
        let whole = sighting.chainOmitted ? nil : evaluate(anchors)
        let opinion: SystemOpinion = sighting.chainOmitted ? .notChecked : whole?.isTrusted == true ? .trusted : .notTrusted
        let needsAddedTrust = Self.needsAddedTrust(whole, builtIn: builtInAnchors, alone: evaluate)
        self.init(endpoint: endpoint, pin: sighting.pin, subject: certificate.subject, issuer: certificate.issuer,
                  notBefore: certificate.notBefore, notAfter: certificate.notAfter, opinion: opinion,
                  needsAddedTrust: needsAddedTrust)
    }

    /// The issuers that came with macOS, without those added to this Mac.
    private static func anchorsOfMacOS() -> [SecCertificate]? {
        var found: CFArray?
        guard SecTrustSettingsCopyCertificates(.system, &found) == errSecSuccess,
              let anchors = found as? [SecCertificate], !anchors.isEmpty
        else { return nil }
        return anchors
    }

    /// The system's TLS policy for `host` at `date`, without network access. The
    /// first certificate is the server's, the others only help to build the
    /// chain. Nil is a check that was not made.
    private static func evaluate(
        _ chain: [[UInt8]], host: String, at date: Date, anchors: [SecCertificate]?
    ) -> Evaluation? {
        let certificates = chain.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
        guard certificates.count == chain.count else { return nil }
        var trust: SecTrust?
        let policy = SecPolicyCreateSSL(true, host as CFString)
        guard SecTrustCreateWithCertificates(certificates as CFArray, policy, &trust) == errSecSuccess, let trust,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetVerifyDate(trust, date as CFDate) == errSecSuccess
        else { return nil }
        if let anchors {
            guard SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess
            else { return nil }
        }
        // The answer is false also when macOS could not evaluate at all, and
        // reading the result can evaluate again. Only if both agree does the
        // check count.
        let isTrusted = SecTrustEvaluateWithError(trust, nil)
        var result = SecTrustResultType.invalid
        guard SecTrustGetTrustResult(trust, &result) == errSecSuccess, result != .invalid, result != .otherError,
              isTrusted == (result == .proceed || result == .unspecified)
        else { return nil }
        let used = SecTrustCopyCertificateChain(trust) as? [SecCertificate]
        return Evaluation(isTrusted: isTrusted, end: used?.last.map { SecCertificateCopyData($0) as Data })
    }

    /// Two things together show it: the trusted chain ends at a certificate
    /// that did not come with macOS, and `alone`, a check with only those that
    /// did, was made and gives no trust. Neither closure is called without a
    /// trusted chain.
    static func needsAddedTrust(
        _ whole: Evaluation?, builtIn: () -> [SecCertificate]?, alone: ([SecCertificate]) -> Evaluation?
    ) -> Bool {
        guard let whole, whole.isTrusted, let end = whole.end, let anchors = builtIn(),
              !anchors.contains(where: { SecCertificateCopyData($0) as Data == end }),
              let restricted = alone(anchors)
        else { return false }
        return !restricted.isTrusted
    }

    struct Evaluation {
        let isTrusted: Bool
        /// The last certificate of the chain that macOS built.
        let end: Data?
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
    private let evaluate: Evaluation
    private var isLooking = false
    /// Also after a look that did not wait for its end.
    private var isEvaluating = false

    typealias Evaluation = @Sendable (VPNEndpoint, ServerKeySighting) -> ServerKeyReport?

    public init() { self.init(launcher: AuthRunnerLauncher(), timeLimit: Self.timeLimit) }

    init(
        launcher: AuthRunnerLauncher, timeLimit: Duration,
        evaluate: @escaping Evaluation = { ServerKeyReport(endpoint: $0, sighting: $1) }
    ) {
        self.launcher = launcher
        self.timeLimit = timeLimit
        self.evaluate = evaluate
    }

    /// The time limit covers everything, and an answer after it does not count.
    public func look(at endpoint: VPNEndpoint) async -> Result<ServerKeyReport, ServerKeyLookFailure> {
        guard !isLooking, !isEvaluating else { return .failure(.busy) }
        isLooking = true
        defer { isLooking = false }
        let sighting: ServerKeySighting
        let deadline = ContinuousClock.now + timeLimit
        switch await sight(endpoint, until: deadline) {
        case .success(let seen): sighting = seen
        case .failure(let failure): return .failure(failure)
        }
        return await report(endpoint, sighting, until: deadline)
    }

    /// Evaluating a chain can block and cannot be stopped, so it runs on a
    /// thread of its own, not on one of the few that all tasks share, and at the
    /// deadline or a cancel nobody waits for it. Until it has ended there is no
    /// other look, so at most one can hang.
    func report(
        _ endpoint: VPNEndpoint, _ sighting: ServerKeySighting, until deadline: ContinuousClock.Instant
    ) async -> Result<ServerKeyReport, ServerKeyLookFailure> {
        let (answers, answer) = AsyncStream.makeStream(of: Result<ServerKeyReport, ServerKeyLookFailure>.self)
        isEvaluating = true
        Thread.detachNewThread { [evaluate] in
            let report = evaluate(endpoint, sighting)
            Task {
                await self.evaluationEnded()
                answer.yield(report.map { .success($0) } ?? .failure(.unusableCertificate))
            }
        }
        let timer = Task {
            try await Task.sleep(until: deadline, clock: .continuous)
            answer.finish()
        }
        defer { timer.cancel() }
        var first: Result<ServerKeyReport, ServerKeyLookFailure>?
        for await result in answers { first = result; break }
        if Task.isCancelled { return .failure(.cancelled) }
        guard let first, ContinuousClock.now < deadline else { return .failure(.timedOut) }
        return first
    }

    private func evaluationEnded() { isEvaluating = false }

    private func sight(
        _ endpoint: VPNEndpoint, until deadline: ContinuousClock.Instant
    ) async -> Result<ServerKeySighting, ServerKeyLookFailure> {
        if Task.isCancelled { return .failure(.cancelled) }
        let runner: AuthRunnerConnection
        do { runner = try await launcher.launch() }
        catch AuthRunnerLaunchError.runnerUntrusted { return .failure(.runnerUntrusted) }
        catch { return .failure(.runnerFailed) }
        // The launch may have used up the time; then the runner is told nothing.
        guard !Task.isCancelled, ContinuousClock.now < deadline else {
            await runner.finish(killImmediately: true)
            return .failure(Task.isCancelled ? .cancelled : .timedOut)
        }
        // Ending the runner also ends a pending read or write.
        let timer = Task {
            try await Task.sleep(until: deadline, clock: .continuous)
            await runner.finish(killImmediately: true)
        }
        let result = await withTaskCancellationHandler {
            await Self.exchange(endpoint, runner)
        } onCancel: {
            Task { await runner.finish(killImmediately: true) }
        }
        timer.cancel()
        await runner.finish(killImmediately: true)
        if Task.isCancelled { return .failure(.cancelled) }
        return ContinuousClock.now < deadline ? result : .failure(.timedOut)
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

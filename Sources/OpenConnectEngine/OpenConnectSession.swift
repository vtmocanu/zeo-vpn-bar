import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// Serializes one auth exchange and the ensuing helper engine operations.
actor OpenConnectSession: EngineSession {
    nonisolated let events: AsyncStream<EngineEvent>
    private let output: AsyncStream<EngineEvent>.Continuation
    private let profile: VPNProfile
    private let attemptID: AttemptID
    private let lease: EngineLeaseHandle
    private let profileStore: ProfileStore
    private let paths: ProfileStorePaths
    private let launcher: AuthRunnerLauncher
    private var connection: AuthRunnerConnection?
    private var prompt: ChallengePromptID?
    private var lastPrompt: UInt32 = 0
    private var stopping = false
    private var started = false
    private var startEnded = false
    private var startWaiters: [CheckedContinuation<Void, Never>] = []
    private var engineStarted = false
    private var engineStop: Task<Void, Never>?
    private var polling: Task<Void, Never>?
    private var diagnostics: [EngineDiagnosticLine] = []
    private var diagnosticBudget: RunnerStreamBudget

    var diagnosticSnapshot: [EngineDiagnosticLine] { diagnostics }
    var authTerminationStatus: Int32? { connection?.terminationStatus }
    var authKillDelay: Duration? { connection?.killDelay }
    var cancellationRequested: Bool { stopping }

    // Checked once and tested exhaustively. Invalid future wording cannot
    // crash the app; the diagnostic-constant test will fail its gate instead.
    private static let invalidCookieLine = rejectionLine("invalidCookie")
    private static let invalidPassphraseLine = rejectionLine("invalidCertificatePassphrase")
    private static let invalidPKCS12Line = rejectionLine("invalidPKCS12")
    private static let disallowedIdentityLine = rejectionLine("clientIdentityNotAllowed")

    private static func rejectionLine(_ caseName: String) -> EngineDiagnosticLine? {
        EngineDiagnosticLine(rawValue: "auth result rejected: " + caseName)
    }

    static func rejectionDiagnostic(_ error: EngineRequestError) -> EngineDiagnosticLine? {
        switch error {
        case .invalidCookie: invalidCookieLine
        case .invalidCertificatePassphrase: invalidPassphraseLine
        case .invalidPKCS12: invalidPKCS12Line
        case .clientIdentityNotAllowed: disallowedIdentityLine
        }
    }

    init(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle,
         profileStore: ProfileStore, paths: ProfileStorePaths, launcher: AuthRunnerLauncher) {
        self.profile = profile
        self.attemptID = attemptID
        self.lease = lease
        self.profileStore = profileStore
        self.paths = paths
        self.launcher = launcher
        diagnosticBudget = launcher.diagnosticBudget()
        (events, output) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    func start(credentials: borrowing AttemptCredentials) async {
        guard !started, !stopping else { return }
        started = true
        defer {
            startEnded = true
            let waiters = startWaiters
            startWaiters.removeAll()
            for waiter in waiters { waiter.resume() }
        }
        guard case .openConnect(let settings)? = profile.backendExtension else {
            emit(.failed(.invalidAuthResult)); return
        }
        do {
            // Owned duplicates use fixed-capacity builders, never array staging.
            let password = try Self.copyCredential(credentials, slot: OpenConnectAdapter.loginPassword, maximum: 4_096)
            let passphrase: SecretBytes?
            let identityPath: RunnerFilePath?
            if let identity = settings.clientIdentityID {
                // Read and validate the copy before launching a child. The helper
                // receives a fresh bounded read below, after auth succeeds.
                let bytes = try await profileStore.readClientIdentity(identity)
                _ = consume bytes
                guard !stopping else { return }
                passphrase = try Self.copyCredential(credentials, slot: OpenConnectAdapter.certificatePassphrase, maximum: 1_024)
                identityPath = RunnerFilePath(rawValue: paths.identityFile(identity).path)
                guard identityPath != nil else { throw RunnerProtocolError.invalidBody }
            } else { passphrase = nil; identityPath = nil }
            let request = try AuthStartRequest(
                engineProtocol: settings.engineProtocol, gpEntry: settings.gpEntry, authGroup: settings.authGroup,
                username: settings.username, endpoints: profile.endpoints, serverPins: settings.serverPins,
                clientCertificatePath: identityPath, loginPassword: password, certificatePassphrase: passphrase
            )
            let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(request))
            let runner = try await launcher.launch()
            connection = runner
            if stopping { await runner.finish(killImmediately: true); return }
            try await runner.send(frame)
            var count = 0
            var forms = 0
            while !stopping {
                let handoff = try await runner.receive()
                guard !stopping, let frame = handoff.take() else { break }
                count += 1
                guard count <= EngineRunnerProtocolContract.maximumFramesPerAuthAttempt else {
                    throw RunnerProtocolError.limitExceeded
                }
                var decoded: AuthRunnerEvent?
                try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthEvent($0) }
                guard let event = decoded.take() else { throw RunnerProtocolError.invalidBody }
                switch consume event {
                case .form(let form):
                    forms += 1
                    if forms > EngineRunnerProtocolContract.maximumFormRoundsPerAttempt {
                        emit(.failed(.unsupportedForm)); await runner.finish(killImmediately: true); return
                    }
                    guard form.promptID.rawValue > lastPrompt else { throw RunnerProtocolError.invalidBody }
                    lastPrompt = form.promptID.rawValue
                    prompt = form.promptID
                    emit(.authenticationChallenge(form))
                case .diagnostic(let line):
                    do { try diagnosticBudget.charge() } catch { continue }
                    diagnostics.append(line)
                    if diagnostics.count > EngineRunnerProtocolContract.diagnosticRetainedLines { diagnostics.removeFirst() }
                case .failed(let code):
                    if let kind = Self.authFailure(code) { emit(kind) }
                    await runner.finish()
                    output.finish()
                    return
                case .succeeded(let result):
                    guard prompt == nil else { throw RunnerProtocolError.invalidBody }
                    guard profile.endpoints.contains(where: { $0.host == result.connectURL.host }),
                          settings.serverPins.contains(result.matchedPin) else {
                        emit(.failed(.invalidAuthResult)); await runner.finish(killImmediately: true); return
                    }
                    emit(.authenticated)
                    let connectURL = result.connectURL
                    let gateway = result.gatewayAddress
                    let pin = result.matchedPin
                    let cookie = result.takeCookie()
                    await runner.finish()
                    guard !stopping else { return }
                    let identity: EngineClientIdentity?
                    if let identityID = settings.clientIdentityID {
                        let pkcs12 = try await profileStore.readClientIdentity(identityID)
                        guard !stopping else { return }
                        let passphrase = try Self.copyCredential(credentials, slot: OpenConnectAdapter.certificatePassphrase, maximum: 1_024)
                        identity = try EngineClientIdentity(passphrase: passphrase, pkcs12: pkcs12)
                    } else { identity = nil }
                    let parameters = try EngineStartParameters(
                        engineProtocol: settings.engineProtocol, connectURL: connectURL, gatewayAddress: gateway,
                        serverPin: pin, cookie: cookie, clientIdentity: identity
                    )
                    guard !stopping else { return }
                    let result = await lease.start(parameters)
                    switch result {
                    case .success:
                        engineStarted = true
                        if stopping { await stopEngine() }
                        else { polling = Task { await self.poll() } }
                    case .failed: if !stopping { emit(.failed(.launchFailed)) }
                    case .leaseReleased: if !stopping { emit(.failed(.helperStopped)) }
                    }
                    return
                }
            }
        } catch let error as AuthRunnerLaunchError {
            if !stopping { emit(.failed(error == .runnerUntrusted ? .runnerUntrusted : .launchFailed)) }
        } catch let error as EngineRequestError {
            if !stopping {
                if let line = Self.rejectionDiagnostic(error) { diagnostics.append(line) }
                emit(.failed(.invalidAuthResult))
            }
        } catch is ClientIdentityError {
            if !stopping { emit(.failed(.identityFileFailed)) }
        } catch {
            if !stopping { emit(.failed(.engineCrashed)) }
        }
        // A stop may win while the initial write is suspended, before the
        // receive loop starts. Its grace remains authoritative on this path.
        if let connection { await connection.finish(killImmediately: !stopping) }
        output.finish()
    }

    private static func copyCredential(_ credentials: borrowing AttemptCredentials,
                                       slot: CredentialSlotID, maximum: Int) throws -> SecretBytes {
        var builder = try SecretBytesBuilder(capacity: maximum)
        let found: Void? = try credentials.withSecret(slot) { secret in
            try secret.withUnsafeBytes { try builder.append(contentsOf: $0) }
        }
        guard found != nil, builder.count > 0 else { throw RunnerProtocolError.invalidBody }
        return builder.finish()
    }

    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        guard !stopping, let connection, prompt == response.promptID else { return .stalePrompt }
        prompt = nil
        do {
            let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(response))
            try await connection.send(frame)
            return .accepted
        } catch {
            if !stopping { emit(.failed(.engineCrashed)) }
            await connection.finish(killImmediately: !stopping)
            return .accepted
        }
    }

    func cancelChallenge(promptID: ChallengePromptID) async {
        guard prompt == promptID else { return }
        await stop()
    }

    func stop() async {
        stopping = true
        prompt = nil
        polling?.cancel()
        if let connection {
            // The finish backstop starts independently of a blocked writer.
            async let finished: Void = connection.finish()
            if let cancel = try? RunnerFrameCodec.encode(AuthRunnerRequest.cancel) { try? await connection.send(cancel) }
            await finished
        }
        if started, !startEnded {
            await withCheckedContinuation { startWaiters.append($0) }
        }
        await stopEngine()
        output.finish()
    }

    private func stopEngine() async {
        guard engineStarted else { return }
        if let engineStop { await engineStop.value; return }
        let lease = lease
        let task = Task { _ = await lease.stop() }
        engineStop = task
        await task.value
    }

    private func poll() async {
        var wasUp = false
        while !stopping {
            switch await lease.status() {
            case .success(let status):
                guard !stopping else { return }
                switch status.engineState {
                case .up:
                    guard let name = status.interfaceName, let metadata = status.metadata else {
                        emit(.failed(.engineCrashed)); return
                    }
                    if !wasUp { emit(.tunnelUp(interfaceName: name)); wasUp = true }
                    emit(.metadataReceived(metadata))
                case .starting: break
                case .reconnecting: emit(.reconnecting)
                case .stopping: emit(.failed(.helperStopped)); return
                case .exited:
                    emit(.failed(status.exitReason.flatMap { EngineFailureReason(rawValue: $0.rawValue) } ?? .engineExited))
                    return
                }
            case .failed, .leaseReleased: emit(.failed(.helperStopped)); return
            }
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
        }
    }

    private func emit(_ kind: EngineEventKind) { output.yield(EngineEvent(attemptID: attemptID, kind: kind)) }

    static func authFailure(_ code: AuthFailureCode, cancellationRequested: Bool = false) -> EngineEventKind? {
        switch code {
        case .authenticationRejected: .authenticationRejected
        case .cancelled: cancellationRequested ? nil : .failed(.engineCrashed)
        case .pinMismatch: .failed(.pinMismatch)
        case .samlRequired: .failed(.samlRequired)
        case .unsupportedForm: .failed(.unsupportedForm)
        case .gatewayUnreachable: .failed(.gatewayUnreachable)
        case .gatewayRouteUnusable: .failed(.gatewayRouteUnusable)
        case .engineExited: .failed(.engineExited)
        }
    }
}

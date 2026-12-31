import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

private enum AuthIdentityReadError: Error { case unavailable }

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
    private var certificateCheck: Task<Bool, Never>?
    private let certificateCheckLimit: Duration
    private var lastStatus: EngineStatusResult?
    private var helperDiagnostics: [EngineDiagnosticLine] = []
    private var helperDiagnosticsAppended: UInt64?
    private var lastPublishedDiagnostics = EngineDiagnostics.empty
    private var diagnostics: [EngineDiagnosticLine] = []
    /// Every app-side line appended this attempt, retained or not.
    private var diagnosticsAppended: UInt64 = 0
    private var diagnosticBudget: RunnerStreamBudget
    #if ZEOVPN_ROUTE_SLICE
    private nonisolated let network = NetworkSnapshotBox()
    private var lastEmittedNetwork: EngineNetworkReport?
    /// The latest answered yes, and the one that a report was last newer than.
    private var namesAnswer: NamesAnswerID?
    private var reportedNamesAnswer: NamesAnswerID?
    nonisolated var networkSnapshot: EngineNetworkSnapshot { network.snapshot }
    #endif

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
    private static let invalidExcludedRoutesLine = rejectionLine("invalidExcludedRoutes")
    private static let invalidIncludedRoutesLine = rejectionLine("invalidIncludedRoutes")
    private static let invalidExtraDomainsLine = rejectionLine("invalidExtraDomains")
    private static let invalidDNSServersLine = rejectionLine("invalidDNSServers")
    private static let invalidGatewaysLine = rejectionLine("invalidGateways")

    private static func rejectionLine(_ caseName: String) -> EngineDiagnosticLine? {
        EngineDiagnosticLine(rawValue: "auth result rejected: " + caseName)
    }

    static func rejectionDiagnostic(_ error: EngineRequestError) -> EngineDiagnosticLine? {
        switch error {
        case .invalidCookie: invalidCookieLine
        case .invalidCertificatePassphrase: invalidPassphraseLine
        case .invalidPKCS12: invalidPKCS12Line
        case .clientIdentityNotAllowed: disallowedIdentityLine
        case .invalidExcludedRoutes: invalidExcludedRoutesLine
        case .invalidIncludedRoutes: invalidIncludedRoutesLine
        case .invalidExtraDomains: invalidExtraDomainsLine
        case .invalidDNSServers: invalidDNSServersLine
        case .invalidGateways: invalidGatewaysLine
        }
    }

    init(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle,
         profileStore: ProfileStore, paths: ProfileStorePaths, launcher: AuthRunnerLauncher,
         certificateCheckLimit: Duration = .seconds(5)) {
        self.profile = profile
        self.attemptID = attemptID
        self.lease = lease
        self.profileStore = profileStore
        self.paths = paths
        self.launcher = launcher
        self.certificateCheckLimit = certificateCheckLimit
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
                let bytes = try await readIdentity(identity)
                guard !stopping else { return }
                let entry = try Self.copyCredential(credentials, slot: OpenConnectAdapter.certificatePassphrase, maximum: 1_024)
                if await isWrongPassphrase(entry, for: bytes) {
                    if !stopping { emit(.failed(.certificatePassphrase)) }
                    output.finish()
                    return
                }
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
                    diagnosticsAppended += 1
                    if diagnostics.count > EngineRunnerProtocolContract.diagnosticRetainedLines { diagnostics.removeFirst() }
                    publishDiagnostics()
                case .failed(let code):
                    if let kind = Self.authFailure(code) { emit(kind) }
                    await runner.finish()
                    output.finish()
                    return
                case .serverKey: throw RunnerProtocolError.invalidBody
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
                        let pkcs12 = try await readIdentity(identityID)
                        guard !stopping else { return }
                        let passphrase = try Self.copyCredential(credentials, slot: OpenConnectAdapter.certificatePassphrase, maximum: 1_024)
                        identity = try EngineClientIdentity(passphrase: passphrase, pkcs12: pkcs12)
                    } else { identity = nil }
                    // Only a route-slice helper applies routes and DNS, so
                    // only it is told what the user changed about them.
                    #if ZEOVPN_ROUTE_SLICE
                    let excludedRoutes = profile.networkPolicyExtension?.excludedRoutes ?? []
                    let includedRoutes = profile.networkPolicyExtension?.includedRoutes ?? []
                    let extraDomains = profile.networkPolicyExtension?.extraDomains ?? []
                    let dnsServers = profile.networkPolicyExtension?.dnsServers ?? []
                    let gateways = ProfileGateways(endpoints: profile.endpoints, keys: settings.serverPins)
                    let usesGatewayNames = profile.networkPolicyExtension?.usesGatewayNames ?? true
                    let usesGatewayRoutes = profile.networkPolicyExtension?.usesGatewayRoutes ?? true
                    #else
                    let excludedRoutes: [IPPrefix] = [], includedRoutes: [IPPrefix] = [], extraDomains: [DNSDomain] = []
                    let dnsServers: [IPAddressLiteral] = [], gateways: ProfileGateways? = nil
                    let usesGatewayNames = true, usesGatewayRoutes = true
                    #endif
                    let parameters = try EngineStartParameters(
                        engineProtocol: settings.engineProtocol, connectURL: connectURL, gatewayAddress: gateway,
                        serverPin: pin, cookie: cookie, clientIdentity: identity, excludedRoutes: excludedRoutes,
                        includedRoutes: includedRoutes, extraDomains: extraDomains, dnsServers: dnsServers, gateways: gateways,
                        usesGatewayNames: usesGatewayNames, usesGatewayRoutes: usesGatewayRoutes
                    )
                    guard !stopping else { return }
                    #if ZEOVPN_ROUTE_SLICE
                    // Before sending: a lost reply can still leave routes applied.
                    network.markStartSent()
                    #endif
                    let result = await lease.start(parameters)
                    switch result {
                    case .success:
                        engineStarted = true
                        if stopping { await stopEngine() }
                        else { polling = Task { await self.poll() } }
                    case .failed(let failure): if !stopping { emit(.failed(Self.helperFailure(failure, starting: true))) }
                    case .leaseReleased: if !stopping { emit(.failed(.helperStopped)) }
                    }
                    return
                }
            }
        } catch let error as AuthRunnerLaunchError {
            if !stopping { emit(.failed(error == .runnerUntrusted ? .runnerUntrusted : .launchFailed)) }
        } catch let error as EngineRequestError {
            if !stopping {
                if let line = Self.rejectionDiagnostic(error) {
                    diagnostics.append(line)
                    diagnosticsAppended += 1
                    diagnostics = Array(diagnostics.suffix(16))
                    publishDiagnostics()
                }
                emit(.failed(.invalidAuthResult))
            }
        } catch is AuthIdentityReadError {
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

    /// Asks the check that the import uses, before anything reaches the network.
    /// It ends at the limit and with ``stop()``; then nothing is known.
    private func isWrongPassphrase(_ passphrase: consuming SecretBytes, for contents: consuming SecretBytes) async -> Bool {
        let entry = AuthFrameHandoff(passphrase), file = AuthFrameHandoff(contents)
        let check = Task { [profileStore] in
            guard let passphrase = entry.take(), let contents = file.take() else { return false }
            return await profileStore.isWrongPassphrase(passphrase, for: contents)
        }
        certificateCheck = check
        let limit = Task { [certificateCheckLimit] in
            do { try await Task.sleep(for: certificateCheckLimit) } catch { return }
            check.cancel()
        }
        defer { limit.cancel(); certificateCheck = nil }
        return await check.value
    }

    private func readIdentity(_ id: ClientIdentityID) async throws -> SecretBytes {
        do { return try await profileStore.readClientIdentity(id) }
        catch { throw AuthIdentityReadError.unavailable }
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
        certificateCheck?.cancel()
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

    func reconnect() async -> Bool {
        guard engineStarted, !stopping, case .success(.requested) = await lease.reconnect() else { return false }
        return true
    }

    func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID) async -> EngineCallOutcome<DNSApproveResult> {
        guard engineStarted, !stopping else { return .leaseReleased }
        let outcome = await lease.approveNames(digest)
        #if ZEOVPN_ROUTE_SLICE
        // Also after a lost answer: the helper can have taken the yes.
        namesAnswer = answer
        #endif
        return outcome
    }

    private func stopEngine() async {
        guard engineStarted else { return }
        if let engineStop { await engineStop.value; return }
        let lease = lease
        #if ZEOVPN_ROUTE_SLICE
        let network = network
        #endif
        let task = Task {
            switch await lease.stop() {
            #if ZEOVPN_ROUTE_SLICE
            // A stop result carries no report: read the final one below.
            case .success: break
            #else
            case .success(let result) where result.engineState == .exited: return
            case .success: break
            #endif
            case .failed, .leaseReleased: return
            }
            while true {
                let status = await lease.status()
                #if ZEOVPN_ROUTE_SLICE
                if case .success(let result) = status { network.record(result.network) }
                #endif
                switch status {
                case .success(let result) where result.engineState == .exited: return
                case .success: break
                case .failed, .leaseReleased: return
                }
                do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
            }
        }
        engineStop = task
        await task.value
    }

    private func poll() async {
        var wasUp = false
        defer { output.finish() }
        while !stopping {
            #if ZEOVPN_ROUTE_SLICE
            // Before the status is asked for: one already under way can be
            // older than the answer.
            let answered = namesAnswer
            #endif
            switch await lease.status() {
            case .success(let status):
                guard !stopping else { return }
                helperDiagnostics = status.diagnostics
                // At its highest value the count stands still and says nothing.
                helperDiagnosticsAppended = status.diagnosticsAppended.flatMap { $0 < EngineWireLimits.diagnosticsMaximumCount ? $0 : nil }
                publishDiagnostics()
                #if ZEOVPN_ROUTE_SLICE
                // Before any state event, so the details are complete before
                // tunnelUp and the terminal facts arrive before failed.
                network.record(status.network)
                if let report = status.network, report != lastEmittedNetwork {
                    lastEmittedNetwork = report
                    emit(.networkReported(report))
                }
                if let answered, answered != reportedNamesAnswer, status.network != nil {
                    reportedNamesAnswer = answered
                    emit(.namesAnswerReported(answered))
                }
                #endif
                switch status.engineState {
                case .up:
                    guard let name = status.interfaceName, let metadata = status.metadata else {
                        emit(.failed(.engineCrashed)); return
                    }
                    // The same validated status supplies both values. Publish
                    // details before tunnelUp can make the runtime connected.
                    if lastStatus?.engineState != .up || lastStatus?.metadata != metadata {
                        emit(.metadataReceived(metadata))
                    }
                    if !wasUp { emit(.tunnelUp(interfaceName: name)); wasUp = true }
                case .starting: break
                case .reconnecting:
                    if lastStatus?.engineState != .reconnecting { emit(.reconnecting) }
                case .stopping: emit(.failed(.helperStopped)); return
                case .exited:
                    emit(.failed(Self.tunnelFailure(status.exitReason)))
                    return
                }
                lastStatus = status
            case .failed(let failure):
                if !stopping { emit(.failed(Self.helperFailure(failure, starting: false))) }
                return
            case .leaseReleased:
                if !stopping { emit(.failed(.helperStopped)) }
                return
            }
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
        }
    }

    private func emit(_ kind: EngineEventKind) { output.yield(EngineEvent(attemptID: attemptID, kind: kind)) }

    private func publishDiagnostics() {
        // The count is part of the comparison: a repeated line that leaves
        // both windows unchanged is still a new line.
        let snapshot = EngineDiagnostics(
            localAppended: diagnosticsAppended, localWindow: diagnostics,
            helperAppended: helperDiagnosticsAppended, helperWindow: helperDiagnostics
        )
        guard snapshot != lastPublishedDiagnostics else { return }
        lastPublishedDiagnostics = snapshot
        emit(.diagnosticsUpdated(snapshot))
    }

    static func helperFailure(_ failure: HelperFailure, starting: Bool) -> EngineFailureReason {
        switch failure {
        case .unavailable: .helperStopped
        case .malformedResponse, .requestIDMismatch: .engineCrashed
        #if ZEOVPN_ROUTE_SLICE
        case .protocolError(.routeSliceBusy) where starting: .routeSliceBusy
        #endif
        case .protocolError: starting ? .launchFailed : .helperStopped
        }
    }

    static func tunnelFailure(_ reason: EngineExitReason?) -> EngineFailureReason {
        switch reason {
        case .none: .engineExited
        case .runnerUntrusted: .runnerUntrusted
        case .interfaceUnavailable: .interfaceUnavailable
        case .identityUnavailable: .identityUnavailable
        case .identityFileFailed: .identityFileFailed
        case .launchFailed: .launchFailed
        case .pinMismatch: .pinMismatch
        case .gatewayUnreachable: .gatewayUnreachable
        case .gatewayRouteUnusable: .gatewayRouteUnusable
        case .sessionRejected: .sessionRejected
        case .invalidMetadata: .invalidMetadata
        case .ipChangedOnReconnect: .ipChangedOnReconnect
        case .engineCrashed: .engineCrashed
        case .engineExited: .engineExited
        case .helperStopped: .helperStopped
        #if ZEOVPN_ROUTE_SLICE
        case .networkApplyFailed: .networkApplyFailed
        #endif
        }
    }

    static func authFailure(_ code: AuthFailureCode, cancellationRequested: Bool = false) -> EngineEventKind? {
        switch code {
        case .authenticationRejected: .authenticationRejected
        case .certificatePassphrase: .failed(.certificatePassphrase)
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

#if ZEOVPN_ROUTE_SLICE
/// The session's route facts, readable without the actor.
final class NetworkSnapshotBox: Sendable {
    private let lock = NSLock()
    nonisolated(unsafe) private var value = EngineNetworkSnapshot()

    var snapshot: EngineNetworkSnapshot { lock.withLock { value } }

    func markStartSent() { lock.withLock { value.engineStartSent = true } }

    /// Keeps the latest observed report; a status without one (applying not
    /// finished) never erases it.
    func record(_ report: EngineNetworkReport?) {
        guard let report else { return }
        lock.withLock { value.report = report }
    }
}
#endif

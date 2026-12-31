import CredentialStore
import Foundation
import OpenVPNChannel
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// One attempt: reads the import, looks the server up, has the helper start a
/// runner, gives that runner the settings and the keys, and follows it.
actor OpenVPNSession: EngineSession {
    /// The helper ends a start that is not connected after this time.
    private static let startLimit = Duration.seconds(60)

    private struct Failure: Error { let reason: EngineFailureReason }

    nonisolated let events: AsyncStream<EngineEvent>
    private let output: AsyncStream<EngineEvent>.Continuation
    private let profile: VPNProfile
    private let attemptID: AttemptID
    private let lease: EngineLeaseHandle
    private let profiles: ProfileStore
    private let credentials: CredentialStore
    private let lookUp: @Sendable (String) async -> [IPAddressLiteral]

    private var isStopping = false
    private var hasStarted = false
    private var startEnded = false
    private var startWaiters: [CheckedContinuation<Void, Never>] = []
    private var lookup: Task<[IPAddressLiteral], Never>?
    private var channel: RunnerChannel?
    /// With the keys, until a runner has been started for it. A stop drops it,
    /// however long the helper takes to answer.
    private var unsent: StartHolder?
    /// The helper has an engine for this attempt, or may have one because its
    /// answer was lost.
    private var mayHaveEngine = false
    private var engineStop: Task<Void, Never>?
    private var polling: Task<Void, Never>?
    private var lastDiagnostics = EngineDiagnostics.empty
    #if ZEOVPN_ROUTE_SLICE
    private nonisolated let network = NetworkSnapshotBox()
    private var lastReport: EngineNetworkReport?
    nonisolated var networkSnapshot: EngineNetworkSnapshot { network.snapshot }
    #endif

    init(
        profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle, profiles: ProfileStore, credentials: CredentialStore,
        lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral] = NameLookup.addresses(of:)
    ) {
        self.profile = profile
        self.attemptID = attemptID
        self.lease = lease
        self.profiles = profiles
        self.credentials = credentials
        self.lookUp = lookUp
        (events, output) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    // MARK: Start

    func start(credentials: borrowing AttemptCredentials) async {
        guard !hasStarted, !isStopping else { return }
        hasStarted = true
        do { try await connect(credentials) } catch let failure as Failure { fail(failure.reason) } catch { fail(.engineCrashed) }
        startEnded = true
        let waiters = startWaiters
        startWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    /// Returns early, without an error, when the attempt is being stopped.
    private func connect(_ credentials: borrowing AttemptCredentials) async throws {
        let record = try await usableRecord(credentials.binding)
        // One server and one address for each start; the other servers of the
        // file come with PRD #125 M5.
        let server = record.settings.servers[0]
        guard let trust = OpenVPNTrustDigest(record.settings.trust) else { throw Failure(reason: .importUnusable) }
        let lookup = Task { [lookUp] in await lookUp(server.endpoint.host) }
        self.lookup = lookup
        if isStopping { lookup.cancel() }
        let address = await lookup.value.first { $0.family == .ipv4 }
        guard !isStopping else { return }
        guard let address else { throw Failure(reason: .gatewayUnreachable) }

        unsent = try await startHolder(record, server, credentials)
        // The helper can take long to answer, and a stop drops only `unsent`.
        credentials.release()
        guard !isStopping else { return unsent = nil }
        guard let (channel, runnerEnd) = RunnerChannel.pair() else { throw Failure(reason: .launchFailed) }
        self.channel = channel
        // Only a helper with routes applies them, so only it is told which
        // ones the user leaves out.
        #if ZEOVPN_ROUTE_SLICE
        let excludedRoutes = profile.networkPolicyExtension?.excludedRoutes ?? []
        // Before sending: a lost reply can still leave routes applied.
        network.markStartSent()
        #else
        let excludedRoutes: [IPPrefix] = []
        #endif
        mayHaveEngine = true
        let answer = await lease.startOpenVPN(
            OpenVPNStartParameters(
                server: server.endpoint, transport: server.transport, gatewayAddress: address, trustDigest: trust,
                excludedRoutes: excludedRoutes),
            channel: runnerEnd)
        // The helper has its own copy. With this one open, the app would not
        // see the end of the runner.
        try? runnerEnd.close()
        let number: [UInt8]
        switch answer {
        case .success(let result): number = result.number
        case .failed(let failure):
            // Only a refusal says that there is no engine.
            if case .protocolError = failure { mayHaveEngine = false }
            throw Failure(reason: failure == .protocolError(.unknownOperation) ? .helperTooOld : EngineFailureReason(failure, starting: true))
        case .leaseReleased:
            mayHaveEngine = false
            throw Failure(reason: .helperStopped)
        }
        guard !isStopping, let start = unsent else { return }
        unsent = nil
        polling = Task { await self.poll() }
        guard let greeting = OpenVPNGreeting(lease: lease.leaseID, attempt: attemptID, number: number) else {
            throw Failure(reason: .engineCrashed)
        }
        switch await channel.send(start, expecting: greeting, within: Self.startLimit) {
        case nil: break
        case .wrongGreeting?: throw Failure(reason: .runnerUntrusted)
        case .notSendable?: throw Failure(reason: .importUnusable)
        case .closed?, .cut?, .timedOut?, .notCurrent?, .otherVersion?, .tooLarge?, .malformed?, .ioFailure?:
            // The runner ends with its channel, and the helper knows why.
            channel.hangUp()
        }
    }

    /// The settings of the import, if the profile still has its servers and
    /// they are the settings that the attempt began with. A new import can come
    /// while the user is asked, and its server must not get the answer.
    private func usableRecord(_ binding: CredentialBinding) async throws -> OpenVPNRecord {
        guard case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id),
              record.settings.endpoints == profile.endpoints, CredentialBinding(openVPNSignIn: record.settings) == binding else { throw Failure(reason: .importUnusable) }
        return record
    }

    private func startHolder(
        _ record: OpenVPNRecord, _ server: OpenVPNSettings.Server, _ entered: borrowing AttemptCredentials
    ) async throws -> StartHolder {
        let clientKey = try await key(.client, of: record)
        // Said to nobody: a stopped attempt has no failure.
        guard !isStopping else { throw Failure(reason: .helperStopped) }
        let controlKey = try await key(.control, of: record)
        let password = try Self.entry(OpenVPNAdapter.password, record.settings.asksForPassword, entered)
        let code = try Self.entry(OpenVPNAdapter.code, record.settings.challenge != nil, entered)
        let keyPassphrase = try Self.entry(OpenVPNAdapter.keyPassphrase, record.clientKeyNeedsPassphrase, entered)
        do {
            return StartHolder(try OpenVPNStartMessage(
                record, server: server, clientKey: clientKey, controlKey: controlKey,
                password: password, code: code, keyPassphrase: keyPassphrase))
        } catch { throw Failure(reason: .importUnusable) }
    }

    /// A copy of what the attempt holds for one question of the settings.
    private static func entry(
        _ slot: CredentialSlotID, _ isAsked: Bool, _ entered: borrowing AttemptCredentials
    ) throws -> SecretBytes? {
        guard isAsked else { return nil }
        var copy: SecretBytes?
        let size: Int? = try entered.withSecret(slot) { secret in
            var builder = try SecretBytesBuilder(capacity: secret.count)
            try secret.withUnsafeBytes { try builder.append(contentsOf: $0) }
            copy = builder.finish()
            return secret.count
        }
        // The attempt starts only with an answer to every question.
        guard let size, size > 0 else { throw Failure(reason: .launchFailed) }
        return copy
    }

    /// Nil when the settings need no such key.
    private func key(_ key: OpenVPNKey, of record: OpenVPNRecord) async throws -> SecretBytes? {
        guard record.keys.contains(key) else { return nil }
        let outcome: CredentialReadOutcome
        do {
            outcome = try await credentials.loadSecret(
                profileID: profile.id, slotID: key.slot(record.importID), binding: CredentialBinding(openVPN: record))
        } catch { throw Failure(reason: .importUnusable) }
        switch consume outcome {
        case .found(let secret): return secret
        case .waitingForCredentialAccess: throw Failure(reason: .keychainLocked)
        case .absent: throw Failure(reason: .importUnusable)
        case .savedForOtherServer: throw Failure(reason: .importUnusable)
        case .savedWithoutServer: throw Failure(reason: .importUnusable)
        }
    }

    // MARK: Stop

    /// No runner runs while a question is open, so there is none to answer.
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery { .stalePrompt }

    func cancelChallenge(promptID: ChallengePromptID) async {}

    func stop() async {
        isStopping = true
        lookup?.cancel()
        unsent = nil
        // The runner begins to stop at once, before the helper is asked.
        channel?.hangUp()
        polling?.cancel()
        if hasStarted, !startEnded { await withCheckedContinuation { startWaiters.append($0) } }
        await stopEngine()
        output.finish()
    }

    private func stopEngine() async {
        guard mayHaveEngine else { return }
        let task = engineStop ?? Task { await self.stopAndWait() }
        engineStop = task
        await task.value
    }

    /// Until the helper says that the engine is gone.
    private func stopAndWait() async {
        guard case .success = await lease.stop() else { return }
        while case .success(let status) = await lease.status() {
            #if ZEOVPN_ROUTE_SLICE
            network.record(status.network)
            #endif
            if status.engineState == .exited { return }
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
        }
    }

    // MARK: Follow

    private func poll() async {
        var last: EngineStatusResult?
        var wasUp = false
        while !isStopping {
            let answer = await lease.status()
            guard !isStopping else { return }
            let status: EngineStatusResult
            switch answer {
            case .success(let result): status = result
            case .failed(let failure): return fail(EngineFailureReason(failure, starting: false))
            case .leaseReleased: return fail(.helperStopped)
            }
            // Before any change of state, so that the details are complete
            // when it is shown.
            publish(status)
            switch status.engineState {
            case .starting: break
            case .up:
                guard let name = status.interfaceName, let metadata = status.metadata else { return fail(.engineCrashed) }
                if last?.engineState != .up || last?.metadata != metadata { emit(.metadataReceived(metadata)) }
                if !wasUp {
                    // Everything that was entered was right.
                    emit(.authenticated)
                    emit(.tunnelUp(interfaceName: name))
                    wasUp = true
                }
            case .reconnecting:
                if last?.engineState != .reconnecting { emit(.reconnecting) }
            // The helper is ending it. Why, it says with "exited".
            case .stopping: break
            // A connection that was up has its sign-in behind it: what the
            // server refuses now is the session.
            case .exited: return fail(wasUp ? .failed(Self.reason(status)) : Self.end(status))
            }
            last = status
            do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
        }
    }

    /// A sign-in that was not accepted is an end of its own: nothing is
    /// repeated, and the page offers to replace what was saved.
    static func end(_ status: EngineStatusResult) -> EngineEventKind {
        switch (status.exitReason, note(status)) {
        case (.sessionRejected, .signInRejected?): .authenticationRejected
        default: .failed(reason(status))
        }
    }

    private static func note(_ status: EngineStatusResult) -> OpenVPNNote? {
        status.diagnostics.last { OpenVPNNote(rawValue: $0.rawValue) != nil }.flatMap { OpenVPNNote(rawValue: $0.rawValue) }
    }

    /// The helper's reason decides. The runner's last note only says more about
    /// the same reason.
    static func reason(_ status: EngineStatusResult) -> EngineFailureReason {
        switch (status.exitReason, note(status)) {
        case (.pinMismatch, _): .serverCertificate
        case (.gatewayUnreachable, .noAnswer?): .serverNotAnswering
        case (.sessionRejected, .clientCertificate?): .clientCertificate
        // Until the questions of a server, later in PRD #125 M4.
        case (.sessionRejected, .challenge?): .unsupportedForm
        case (.engineExited, .keyPassphrase?): .keyPassphrase
        case (.engineExited, .noCommonCipher?): .noCommonCipher
        case (.engineExited, .serverTooOld?): .serverTooOld
        case (.engineExited, .serverCompression?): .serverCompression
        default: EngineFailureReason(status.exitReason)
        }
    }

    private func publish(_ status: EngineStatusResult) {
        let diagnostics = EngineDiagnostics(localAppended: 0, localWindow: [], helperWindow: status.diagnostics)
        if diagnostics != lastDiagnostics {
            lastDiagnostics = diagnostics
            emit(.diagnosticsUpdated(diagnostics))
        }
        #if ZEOVPN_ROUTE_SLICE
        network.record(status.network)
        if let report = status.network, report != lastReport {
            lastReport = report
            emit(.networkReported(report))
        }
        #endif
    }

    /// The first failure ends the stream, so a second one is not heard. From
    /// here on no greeting gets the keys any more.
    private func fail(_ reason: EngineFailureReason) { fail(.failed(reason)) }

    private func fail(_ kind: EngineEventKind) {
        unsent = nil
        channel?.hangUp()
        polling?.cancel()
        guard !isStopping else { return }
        emit(kind)
        output.finish()
    }

    private func emit(_ kind: EngineEventKind) { output.yield(EngineEvent(attemptID: attemptID, kind: kind)) }
}

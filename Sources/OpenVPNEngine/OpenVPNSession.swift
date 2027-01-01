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

    /// How long one name may take. With several servers the others may still
    /// have time.
    struct LookupLimits {
        var oneServer = Duration.seconds(30)
        var severalServers = Duration.seconds(10)
    }

    /// How the server's question comes out of the channel. Tests hold it up.
    struct QuestionReading {
        /// For the reading, and for a stop that waits until it is over.
        var limit = Duration.seconds(5)
        var read: @Sendable (RunnerChannel, Duration) async -> OpenVPNQuestion? = { await $0.question(within: $1) }
    }

    /// How many questions of the server one attempt shows.
    private static let maximumQuestions: UInt32 = 8
    static let answerField: GatewayAuthFieldName = {
        guard let name = GatewayAuthFieldName(rawValue: "answer") else { preconditionFailure("A fixed name is always valid") }
        return name
    }()

    private struct Failure: Error { let reason: EngineFailureReason }

    /// Whom the latest start talks to. An answer goes to the same address as the
    /// password, whatever the name says by then.
    private struct Target {
        let server: OpenVPNSettings.Server
        let address: IPAddressLiteral
        let trust: OpenVPNTrustDigest
        let binding: CredentialBinding
        let importID: OpenVPNImportID
        /// A question can only follow a password.
        let hasPassword: Bool
    }

    /// What one start signs in with, apart from the keys of the import.
    private struct SignIn: ~Copyable {
        var password: SecretBytes?
        var code: SecretBytes?
        var keyPassphrase: SecretBytes?
        var question: SecretBytes?
        /// Of the open question. It goes back with the answer.
        var cookie: SecretBytes?
    }

    nonisolated let events: AsyncStream<EngineEvent>
    private let output: AsyncStream<EngineEvent>.Continuation
    private let profile: VPNProfile
    private let attemptID: AttemptID
    /// Of the latest start.
    private var lease: EngineLeaseHandle
    private let profiles: ProfileStore
    private let credentials: CredentialStore
    /// Nil when it was cancelled before there was an answer.
    private let lookUp: @Sendable (String) async -> [IPAddressLiteral]?
    private let lookupLimits: LookupLimits
    private let questionReading: QuestionReading
    private let shuffle: @Sendable ([OpenVPNSettings.Server]) -> [OpenVPNSettings.Server]

    private var isStopping = false
    private var hasStarted = false
    private var startEnded = false
    private var startWaiters: [CheckedContinuation<Void, Never>] = []
    private var lookup: Task<[IPAddressLiteral]?, Never>?
    /// The lookup of some name took too long.
    private var hadSilentLookup = false
    private var channel: RunnerChannel?
    /// With the keys, until a runner has been started for it. A stop drops it,
    /// however long the helper takes to answer.
    private var unsent: StartHolder?
    /// The one that the channel got last. It is empty once it was sent.
    private var handedOver: StartHolder?
    private var turns = ServerTurns([])
    private var target: Target?
    /// What the user entered, as long as another start may need it. The answer
    /// to a question of the server is good for one start, whatever becomes of
    /// it.
    private var signIn = SignIn()
    /// The open question. The runner that brought it has ended, and nothing runs
    /// while it is open.
    private var prompt: ChallengePromptID?
    private var questions: UInt32 = 0
    /// A question is being read, or was read and is not dealt with yet.
    private var isReadingQuestion = false
    private var readingWaiters: [CheckedContinuation<Void, Never>] = []
    /// For tests: something of a question may be in memory.
    var mayHoldQuestion: Bool { isReadingQuestion || signIn.cookie != nil || signIn.question != nil || unsent != nil || isSendingStart }
    /// For tests: the thread that sends has a start.
    var isSendingStart: Bool { handedOver?.isInUse == true }
    /// For tests: a stop has come as far as waiting for the reading.
    var isStopWaitingForReading: Bool { !readingWaiters.isEmpty }
    /// The helper has an engine for this attempt, or may have one because its
    /// answer was lost.
    private var mayHaveEngine = false
    private var engineStop: Task<Void, Never>?
    private var polling: Task<Void, Never>?
    private var lastDiagnostics = EngineDiagnostics.empty
    /// How many lines the helper has had from the runners before this one, and
    /// from this one. It counts each start from 0, and whoever follows the
    /// lines sees one attempt. Nil when a count is not known.
    private var earlierLines: UInt64? = 0, runnerLines: UInt64? = 0
    private nonisolated let network = NetworkSnapshotBox()
    private var lastReport: EngineNetworkReport?
    /// The latest answered yes, and the one that a report was last newer than.
    private var namesAnswer: NamesAnswerID?
    private var reportedNamesAnswer: NamesAnswerID?
    nonisolated var networkSnapshot: EngineNetworkSnapshot { network.snapshot }

    init(
        profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle, profiles: ProfileStore, credentials: CredentialStore,
        lookUp: @escaping @Sendable (String) async -> [IPAddressLiteral]?,
        lookupLimits: LookupLimits = LookupLimits(),
        questionReading: QuestionReading = QuestionReading(),
        shuffle: @escaping @Sendable ([OpenVPNSettings.Server]) -> [OpenVPNSettings.Server] = { $0.shuffled() }
    ) {
        self.profile = profile
        self.attemptID = attemptID
        self.lease = lease
        self.profiles = profiles
        self.credentials = credentials
        self.lookUp = lookUp
        self.lookupLimits = lookupLimits
        self.questionReading = questionReading
        self.shuffle = shuffle
        (events, output) = AsyncStream.makeStream(of: EngineEvent.self)
    }

    // MARK: Start

    func start(credentials: borrowing AttemptCredentials) async {
        guard !hasStarted, !isStopping else { return }
        hasStarted = true
        do { try await connect(credentials) } catch let failure as Failure { fail(failure.reason) } catch { fail(.engineCrashed) }
        endStart()
    }

    private func endStart() {
        startEnded = true
        let waiters = startWaiters
        startWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    /// Returns early, without an error, when the attempt is being stopped.
    private func connect(_ credentials: borrowing AttemptCredentials) async throws {
        let record = try await usableRecord(credentials.binding, credentials.importID)
        guard let trust = OpenVPNTrustDigest(record.settings.trust) else { throw Failure(reason: .importUnusable) }
        let servers = record.settings.servers
        turns = ServerTurns(record.settings.shufflesServers ? shuffle(servers) : servers)
        guard let (server, address) = await nextServer() else {
            guard !isStopping else { return }
            throw Failure(reason: hadSilentLookup ? .nameNotAnswered : .gatewayUnreachable)
        }
        let target = Target(server: server, address: address, trust: trust, binding: credentials.binding, importID: record.importID,
            hasPassword: record.settings.asksForPassword)
        self.target = target
        signIn.password = try Self.entry(OpenVPNAdapter.password, record.settings.asksForPassword, credentials)
        signIn.code = try Self.entry(OpenVPNAdapter.code, record.settings.challenge != nil, credentials)
        signIn.keyPassphrase = try Self.entry(OpenVPNAdapter.keyPassphrase, record.clientKeyNeedsPassphrase, credentials)
        // The helper can take long to answer, and a stop drops only what is here.
        credentials.release()
        try await launch(record, target)
    }

    /// Nil when no server is left, or when the attempt is being stopped.
    private func nextServer() async -> (OpenVPNSettings.Server, IPAddressLiteral)? {
        while !isStopping, let step = turns.next() {
            switch step {
            case .connect(let server, let address): return (server, address)
            case .lookUp(let host):
                let lookup = Task { [lookUp] in await lookUp(host)?.filter { $0.family == .ipv4 } }
                self.lookup = lookup
                let limit = Task { [time = turns.hasSeveralServers ? lookupLimits.severalServers : lookupLimits.oneServer] in
                    try await Task.sleep(for: time)
                    lookup.cancel()
                }
                let addresses = await lookup.value
                limit.cancel()
                if addresses == nil { hadSilentLookup = true }
                turns.found(addresses ?? [], for: host)
            }
        }
        return nil
    }

    /// The server has not answered at all, so it has got nothing of the
    /// sign-in, and the same one goes to the next server. `reason` is what the
    /// attempt says when there is none.
    private func tryNextServer(else reason: EngineFailureReason) async {
        await waitForStart()
        guard !isStopping, let target else { return }
        channel?.hangUp()
        channel = nil
        guard let (server, address) = await nextServer() else { return fail(reason) }
        startEnded = false
        do {
            let record = try await usableRecord(target.binding, target.importID)
            let next = Target(server: server, address: address, trust: target.trust, binding: target.binding, importID: target.importID,
                hasPassword: target.hasPassword)
            self.target = next
            prepareNextStart()
            try await launch(record, next)
        } catch let failure as Failure { fail(failure.reason) } catch { fail(.engineCrashed) }
        endStart()
    }

    private func prepareNextStart() {
        lease = lease.forNextStart()
        earlierLines = linesOfAllStarts
        runnerLines = 0
    }

    private var linesOfAllStarts: UInt64? {
        guard let earlierLines, let runnerLines else { return nil }
        return earlierLines + runnerLines
    }

    /// Until the start that is under way has returned.
    private func waitForStart() async {
        if hasStarted, !startEnded { await withCheckedContinuation { startWaiters.append($0) } }
    }

    /// Has the helper start a runner and gives it the settings and `signIn`.
    private func launch(_ record: OpenVPNRecord, _ target: Target) async throws {
        let (server, address, trust) = (target.server, target.address, target.trust)
        handedOver = nil
        unsent = try await startHolder(record, server)
        guard !isStopping else { return unsent = nil }
        guard let (channel, runnerEnd) = RunnerChannel.pair() else { throw Failure(reason: .launchFailed) }
        self.channel = channel
        // Only a helper with routes applies them, so only it is told what the
        // user wants to have different.
        let policy = profile.networkPolicyExtension
        let gateways = ProfileGateways(endpoints: record.settings.endpoints, checks: [.openVPNTrust(trust)])
        // Before sending: a lost reply can still leave routes applied.
        network.markStartSent()
        mayHaveEngine = true
        let answer = await lease.startOpenVPN(
            OpenVPNStartParameters(
                server: server.endpoint, transport: server.transport, gatewayAddress: address, trustDigest: trust,
                policy: policy, gateways: gateways),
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
        handedOver = start
        polling = Task { await self.poll() }
        guard let greeting = OpenVPNGreeting(lease: lease.leaseID, attempt: lease.attemptID, number: number) else {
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

    /// The settings of the import, if it is the one that the attempt began with
    /// and the profile still has its servers. A new import can come while the
    /// user is asked. It can ask something else and have another key, also for
    /// the same server, so it gets no answer. The binding sees another user
    /// name in the same import.
    private func usableRecord(_ binding: CredentialBinding, _ importID: OpenVPNImportID?) async throws -> OpenVPNRecord {
        guard case .ready(let record)? = try? await profiles.openVPNRecord(for: profile.id), record.importID == importID,
              record.settings.endpoints == profile.endpoints, CredentialBinding(openVPNSignIn: record.settings) == binding else { throw Failure(reason: .importUnusable) }
        return record
    }

    private func startHolder(_ record: OpenVPNRecord, _ server: OpenVPNSettings.Server) async throws -> StartHolder {
        let clientKey = try await key(.client, of: record)
        // Said to nobody: a stopped attempt has no failure.
        guard !isStopping else { throw Failure(reason: .helperStopped) }
        let controlKey = try await key(.control, of: record)
        guard !isStopping else { throw Failure(reason: .helperStopped) }
        do {
            let message = try OpenVPNStartMessage(
                record, server: server, clientKey: clientKey, controlKey: controlKey,
                password: Self.copy(ofEntry: signIn.password), code: Self.copy(ofEntry: signIn.code),
                keyPassphrase: Self.copy(ofEntry: signIn.keyPassphrase), question: Self.copy(ofEntry: signIn.question),
                // The helper gets the same policy in `launch`.
                usesServerRoutes: profile.networkPolicyExtension?.usesGatewayRoutes ?? true)
            // Nothing is sent a second time unless there is another server that
            // may need it. A question still needs the passphrase.
            if questions > 0 || !turns.mayHaveMore {
                signIn.password = nil
                signIn.code = nil
                signIn.question = nil
                if target?.hasPassword != true { signIn.keyPassphrase = nil }
            }
            return StartHolder(message)
        } catch { throw Failure(reason: .importUnusable) }
    }

    /// A copy of what the attempt holds for one question of the settings.
    private static func entry(
        _ slot: CredentialSlotID, _ isAsked: Bool, _ entered: borrowing AttemptCredentials
    ) throws -> SecretBytes? {
        guard isAsked else { return nil }
        var copy: SecretBytes?
        let size: Int? = try entered.withSecret(slot) { secret in
            copy = try Self.copy(of: secret)
            return secret.count
        }
        // The attempt starts only with an answer to every question.
        guard let size, size > 0 else { throw Failure(reason: .launchFailed) }
        return copy
    }

    private static func copy(of secret: borrowing SecretBytes) throws -> SecretBytes {
        var builder = try SecretBytesBuilder(capacity: secret.count)
        try secret.withUnsafeBytes { try builder.append(contentsOf: $0) }
        return builder.finish()
    }

    private static func copy(ofEntry secret: borrowing SecretBytes?) throws -> SecretBytes? {
        switch secret {
        case .none: return nil
        case .some(let secret): return try copy(of: secret)
        }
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

    // MARK: A question of the server

    /// The runner has ended, and what the server asked is in its channel, which
    /// has room for it, so the runner did not have to wait for this. The helper
    /// has nothing left of that runner.
    private func ask() async {
        // The start that sent the password returns only now. An answer before
        // that would let it end the next start's turn. The question is read
        // afterwards, so a stop in between leaves none in memory.
        await waitForStart()
        guard !isStopping else { return }
        // It had its turn, and the answer goes without it.
        signIn.password = nil
        signIn.code = nil
        isReadingQuestion = true
        await readQuestion()
        // What was read is kept for the answer now, or dropped.
        isReadingQuestion = false
        resumeReadingWaiters()
    }

    private func readQuestion() async {
        guard let channel, target?.hasPassword == true, questions < Self.maximumQuestions,
              let id = ChallengePromptID(rawValue: questions + 1), let question = await questionReading.read(channel, questionReading.limit),
              let form = try? Self.form(question, id: id)
        else { return fail(.unsupportedForm) }
        guard !isStopping else { return }
        channel.hangUp()
        self.channel = nil
        questions += 1
        prompt = id
        signIn.cookie = question.takeCookie()
        emit(.authenticationChallenge(form))
    }

    /// For a stop, which has hung up, so the reading ends at once. The limit is
    /// for one that does not: what it still brings is dropped when it comes.
    private func waitForReading() async {
        guard isReadingQuestion else { return }
        let limit = Task { [questionReading] in
            do { try await Task.sleep(for: questionReading.limit) } catch { return }
            resumeReadingWaiters()
        }
        await withCheckedContinuation { readingWaiters.append($0) }
        limit.cancel()
    }

    private func resumeReadingWaiters() {
        let waiters = readingWaiters
        readingWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    static func form(_ question: borrowing OpenVPNQuestion, id: ChallengePromptID) throws -> GatewayAuthForm {
        var text = "", bytes = 0
        for character in question.text {
            bytes += character.utf8.count
            guard bytes <= GatewayAuthForm.maximumTextBytes else { break }
            text.append(character)
        }
        guard let formID = GatewayFormID(rawValue: GatewayAuthForm.challengeFormID) else { throw Failure(reason: .unsupportedForm) }
        return try GatewayAuthForm(
            promptID: id, formID: formID, message: text.isEmpty ? nil : text, banner: nil, errorText: nil,
            fields: [.init(name: answerField, label: "Answer", kind: question.showsAnswer ? .text : .password)])
    }

    /// An answer is good for one start, whatever becomes of it.
    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        guard !isStopping, prompt == response.promptID, let answer = Self.answer(in: response) else { return .stalePrompt }
        prompt = nil
        signIn.question = signIn.cookie.take()
        signIn.code = consume answer
        startEnded = false
        Task { await self.startWithTheAnswer() }
        return .accepted
    }

    private static func answer(in response: borrowing ChallengeResponse) -> SecretBytes? {
        guard var builder = try? SecretBytesBuilder(capacity: ChallengeResponse.maximumAnswerBytes) else { return nil }
        let found: Void?? = try? response.withText(for: answerField) { try builder.append(contentsOf: $0) }
        guard case .some(.some) = found, builder.count > 0 else { return nil }
        return builder.finish()
    }

    private func startWithTheAnswer() async {
        do { try await connectWithTheAnswer() } catch let failure as Failure { fail(failure.reason) } catch {
            fail(.engineCrashed)
        }
        endStart()
    }

    /// The same server, address and settings, and no password.
    private func connectWithTheAnswer() async throws {
        guard !isStopping, let target else { return }
        let record = try await usableRecord(target.binding, target.importID)
        guard !isStopping else { return }
        prepareNextStart()
        try await launch(record, target)
    }

    func cancelChallenge(promptID: ChallengePromptID) async {
        guard prompt == promptID else { return }
        await stop()
    }

    // MARK: Stop

    func approveNames(_ digest: DNSProposalDigest, answer: NamesAnswerID) async -> EngineCallOutcome<DNSApproveResult> {
        guard mayHaveEngine, !isStopping else { return .leaseReleased }
        let outcome = await lease.approveNames(digest)
        // Also when the reply was lost: the helper may have taken the yes.
        namesAnswer = answer
        return outcome
    }

    func stop() async {
        isStopping = true
        lookup?.cancel()
        dropSecrets()
        // The runner begins to stop at once, before the helper is asked.
        channel?.hangUp()
        polling?.cancel()
        await waitForStart()
        await stopEngine()
        // Last, so that it holds up nothing of the clean-up.
        await waitForReading()
        output.finish()
    }

    private func dropSecrets() {
        unsent = nil
        signIn = SignIn()
        prompt = nil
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
            network.record(status.network)
            if status.engineState == .exited { return }
            do { try await Task.sleep(for: .milliseconds(100)) } catch { return }
        }
    }

    // MARK: Follow

    /// For tests: returns once the helper's last answer was dealt with.
    func untilPollingEnded() async { await polling?.value }

    private func poll() async {
        var last: EngineStatusResult?
        var wasUp = false
        while !isStopping {
            // Read before the question: a status that is on its way already
            // can be older than the yes.
            let yes = namesAnswer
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
            if let yes, yes != reportedNamesAnswer, status.network != nil {
                reportedNamesAnswer = yes
                emit(.namesAnswerReported(yes))
            }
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
                    signIn = SignIn()
                }
            case .reconnecting:
                if last?.engineState != .reconnecting { emit(.reconnecting) }
            // The helper is ending it. Why, it says with "exited".
            case .stopping: break
            case .exited where !wasUp && Self.isQuestion(status):
                // Nobody is asked while something of the runner may be left.
                return status.cleanupComplete ? await ask() : fail(.engineExited)
            case .exited where Self.hasUnreadableExclusion(status):
                return fail(.exclusionUnreadable(range: await channel?.unreadableRange(within: .seconds(5))))
            // It asked before, so it has got the sign-in.
            case .exited where !wasUp && questions > 0 && Self.hadNoAnswer(status): return fail(.serverLost)
            case .exited where !wasUp && status.cleanupComplete && Self.hadNoAnswer(status):
                return await tryNextServer(else: Self.reason(status))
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

    private static func isQuestion(_ status: EngineStatusResult) -> Bool {
        status.exitReason == .sessionRejected && note(status) == .challenge
    }

    private static func hasUnreadableExclusion(_ status: EngineStatusResult) -> Bool {
        status.exitReason == .invalidMetadata && note(status) == .unreadableExclusion
    }

    /// The runner says so only when nothing at all came back.
    private static func hadNoAnswer(_ status: EngineStatusResult) -> Bool {
        status.exitReason == .gatewayUnreachable && [.noAnswer, .unreachable].contains(note(status))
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
        case (.gatewayUnreachable, .unreachable?): .gatewayUnreachable
        // Without one of these two notes the server may have got the sign-in.
        case (.gatewayUnreachable, _): .serverLost
        case (.sessionRejected, .clientCertificate?): .clientCertificate
        case (.engineExited, .keyPassphrase?): .keyPassphrase
        case (.engineExited, .noCommonCipher?): .noCommonCipher
        case (.engineExited, .serverTooOld?): .serverTooOld
        case (.engineExited, .serverCompression?): .serverCompression
        case (.engineExited, .handshake?): .handshakeFailed
        case (.engineExited, .endedByServer?): .serverEnded
        case (.engineExited, .invalidConfiguration?): .importUnusable
        // The runner compares all settings, not only the address.
        case (.ipChangedOnReconnect, _): .networkSettingsChanged
        default: EngineFailureReason(status.exitReason)
        }
    }

    private func publish(_ status: EngineStatusResult) {
        // At its highest value the count stands still and says nothing.
        runnerLines = status.diagnosticsAppended.flatMap { $0 < EngineWireLimits.diagnosticsMaximumCount ? $0 : nil }
        let diagnostics = EngineDiagnostics(
            localAppended: 0, localWindow: [], helperAppended: linesOfAllStarts, helperWindow: status.diagnostics)
        if diagnostics != lastDiagnostics {
            lastDiagnostics = diagnostics
            emit(.diagnosticsUpdated(diagnostics))
        }
        network.record(status.network)
        if let report = status.network, report != lastReport {
            lastReport = report
            emit(.networkReported(report))
        }
    }

    /// The first failure ends the stream, so a second one is not heard. From
    /// here on no greeting gets the keys any more.
    private func fail(_ reason: EngineFailureReason) { fail(.failed(reason)) }

    private func fail(_ kind: EngineEventKind) {
        dropSecrets()
        channel?.hangUp()
        polling?.cancel()
        guard !isStopping else { return }
        emit(kind)
        output.finish()
    }

    private func emit(_ kind: EngineEventKind) { output.yield(EngineEvent(attemptID: attemptID, kind: kind)) }
}

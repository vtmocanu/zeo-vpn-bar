import Foundation
import Observation
import VPNCore
import VPNRuntime

/// What a profile shows about automatic reconnect, beside its runtime state.
enum ReconnectStatus: Equatable, Sendable {
    /// Try `number` starts at `next`, or as soon as the connection settings
    /// have been checked when that time has passed.
    case waiting(number: Int, next: ContinuousClock.Instant)
    case trying(number: Int)
    case stopped(ReconnectStop)

    /// The try that waits or runs.
    var tryNumber: Int? {
        switch self {
        case .waiting(let number, _), .trying(let number): return number
        case .stopped: return nil
        }
    }

    /// Why the sequence stopped, if it did.
    var stop: ReconnectStop? {
        if case .stopped(let stop) = self { return stop }
        return nil
    }

    /// What every surface of the app shows beside `state`. The supervisor
    /// hears of an attempt's end after the runtime state changed, so a try can
    /// still be listed during teardown, cleanup, a prompt or a connection;
    /// the state wins there.
    func shown(beside state: ProfileRuntimeState) -> ReconnectStatus? {
        guard tryNumber != nil else { return self }
        switch state {
        case .disconnected, .failed, .connecting, .finalizingCredentials:
            return self
        case .waitingForAuthentication, .waitingForCredentialAccess, .connected,
             .connectedWithPersistenceWarning, .disconnecting, .cleanupPending:
            return nil
        }
    }
}

/// Why a sequence ended without a connection.
enum ReconnectStop: Equatable, Sendable {
    case policy(ReconnectPolicy.StopReason)
    /// The try waits for a credential, a sign-in answer or the Keychain. It
    /// goes on as an ordinary attempt.
    case needsUser
    case connectUnavailable(ConnectControl)
    /// The runtime refused the try before it became an attempt.
    case refused
}

/// Lets a start be withdrawn until the runtime makes it the current attempt.
/// The runtime checks it in that same step, because starting an attempt
/// suspends first and a Disconnect then finds nothing to end.
final class ReconnectPermit: @unchecked Sendable {
    private let lock = NSLock()
    private var revoked = false

    var isValid: Bool { lock.withLock { !revoked } }
    func revoke() { lock.withLock { revoked = true } }
}

/// The teardown of a withdrawn try that the runtime may already have admitted.
struct EndingTry: Sendable {
    let attemptID: AttemptID
    let task: Task<Void, Never>
}

/// Both clocks at one moment. The Mac slept between two readings when the
/// continuous clock moved further than the suspending one.
struct ReconnectClockReading: Sendable {
    var continuous: ContinuousClock.Instant
    var suspending: SuspendingClock.Instant

    static func current() -> Self { Self(continuous: .now, suspending: .now) }

    func slept(until later: Self) -> Bool {
        let elapsed = continuous.duration(to: later.continuous)
        let awake = suspending.duration(to: later.suspending)
        // The two reads are not atomic, so allow for the time between them.
        return elapsed - awake > .milliseconds(100)
    }
}

/// Runs at most one automatic reconnect sequence per profile.
///
/// Only the end report of the armed attempt can lead to a try, and every
/// surface that ends or replaces an attempt withdraws the sequence here
/// first. ``ReconnectPolicy`` decides; this type keeps the time and the state.
@MainActor
@Observable
final class ReconnectSupervisor {
    enum StartOutcome: Equatable, Sendable {
        case started
        /// Refused before an attempt existed.
        case refused
        /// Refused as well: cleanup became owed on the way to the runtime.
        case cleanupOwed
    }

    struct Dependencies {
        var isEnabled: @MainActor (ProfileID) -> Bool
        /// Nil when the profile no longer exists.
        var control: @MainActor (ProfileID) -> ConnectControl?
        var connect: @MainActor (ProfileID, AttemptID, ReconnectPermit) async -> StartOutcome
        /// Ends this one attempt; does nothing when it is not current.
        var endAttempt: @MainActor (ProfileID, AttemptID) async -> Void
        /// The sequence stopped by itself after at least one try that the
        /// runtime admitted. Not for a try that waits for the user.
        var gaveUp: @MainActor (ProfileID) -> Void = { _ in }
        var now: @MainActor () -> ReconnectClockReading = { .current() }
        var sleep: @Sendable (Duration) async throws -> Void = {
            try await Task.sleep(for: $0, clock: .continuous)
        }
    }

    private(set) var statuses: [ProfileID: ReconnectStatus] = [:]

    @ObservationIgnored private let dependencies: Dependencies
    @ObservationIgnored private var records: [ProfileID: Record] = [:]
    /// The profiles that wait to be connected after a login.
    @ObservationIgnored var loginPlan: LoginConnectPlan?
    /// What was withdrawn since the app started, also before there was a plan:
    /// the user can act while the app still reads its state.
    @ObservationIgnored var loginWithdrawn: Set<ProfileID> = []
    @ObservationIgnored var allLoginWithdrawn = false

    private struct Record {
        /// Started, but no state of it seen yet: the runtime may still refuse.
        var requested: [AttemptID: ReconnectPermit] = [:]
        /// The one of these that a login started, not the user.
        var loginStart: AttemptID?
        var armed: Armed?
        var sequence: Sequence?
        var ledger = ReconnectTryLedger()
        /// Whether the last state seen names an attempt.
        var showsAttempt = false
        /// Whether the last state seen still owes cleanup.
        var owesCleanup = false
        /// The try whose start may still write the profile's message.
        var messageOwner: AttemptID?

        /// A try that was sent to the runtime and has shown no state yet.
        var unseenTry: AttemptID? {
            guard case .trying(let id)? = sequence?.phase, requested[id] != nil else { return nil }
            return id
        }
    }

    /// The one attempt whose end may start or continue a sequence.
    private struct Armed {
        let id: AttemptID
        var ended = false
    }

    private struct Sequence {
        let permit = ReconnectPermit()
        var triesUsed: Int
        var phase: Phase
        /// Whether the runtime admitted a try since the count last started.
        var hadTry = false

        func isTrying(_ attemptID: AttemptID) -> Bool {
            if case .trying(attemptID) = phase { return true }
            return false
        }
    }

    private enum Phase {
        case waiting(Wait)
        case trying(AttemptID)
        case connected
    }

    private struct Wait {
        let id: UUID
        let number: Int
        let delay: Duration
        let since: ReconnectClockReading
        let timer: Task<Void, Never>
        /// The delay has passed; only the check of the settings is missing.
        var isDue = false
    }

    init(_ dependencies: Dependencies) {
        self.dependencies = dependencies
    }

    // MARK: What the user and the app do

    /// Call before a manual Connect checks anything. While an attempt shows as
    /// live the Connect will be refused, so nothing changes: it must not reset
    /// the count of that attempt's sequence. Otherwise the sequence ends, and
    /// so does the wait for the report of an attempt that already ended.
    ///
    /// Returns the teardown of a try the runtime may already have admitted;
    /// wait for it before connecting, or the runtime can refuse the Connect.
    @discardableResult
    func manualConnectWillStart(_ profileID: ProfileID) -> EndingTry? {
        let login = withdrawLoginStart(profileID)
        guard var record = records[profileID], !record.showsAttempt else { return login }
        if record.armed?.ended == true { record.armed = nil }
        let unseen = record.unseenTry
        if let unseen { record.requested[unseen] = nil }
        records[profileID] = record
        endSequence(profileID)
        return unseen.map { EndingTry(attemptID: $0, task: endUnseen(profileID, $0)) } ?? login
    }

    /// A manual attempt is about to be sent to the runtime under this ID. A
    /// Disconnect revokes the permit until the attempt's first state is seen.
    @discardableResult
    func manualAttemptRequested(_ profileID: ProfileID, _ attemptID: AttemptID) -> ReconnectPermit {
        let permit = ReconnectPermit()
        records[profileID, default: Record()].requested[attemptID] = permit
        records[profileID]?.messageOwner = nil
        return permit
    }

    /// Whether the start of this automatic try may write the profile's
    /// message: not once it ended, was withdrawn or a newer start began.
    func ownsMessage(_ profileID: ProfileID, _ attemptID: AttemptID) -> Bool {
        records[profileID]?.messageOwner == attemptID
    }

    /// The runtime refused that attempt before it existed.
    func manualAttemptRefused(_ profileID: ProfileID, _ attemptID: AttemptID) {
        records[profileID]?.requested[attemptID] = nil
    }

    // MARK: Starts at login

    /// A start at login is about to be sent to the runtime under this ID. Nil
    /// when the profile already has an attempt, a retry or a start on its way.
    func requestLoginStart(_ profileID: ProfileID, _ attemptID: AttemptID) -> ReconnectPermit? {
        var record = records[profileID, default: Record()]
        guard !record.showsAttempt, record.sequence == nil, record.requested.isEmpty else { return nil }
        let permit = ReconnectPermit()
        record.requested[attemptID] = permit
        record.loginStart = attemptID
        record.messageOwner = attemptID
        records[profileID] = record
        return permit
    }

    /// Whether a start at login has shown no state yet.
    func hasLoginStart(_ profileID: ProfileID) -> Bool { records[profileID]?.loginStart != nil }

    /// That start ended before it became an attempt. Returns whether it was
    /// still wanted: not once it was withdrawn or replaced.
    func loginStartSettled(_ profileID: ProfileID, _ attemptID: AttemptID) -> Bool {
        guard records[profileID]?.loginStart == attemptID else { return false }
        forgetLoginStart(profileID, attemptID)
        return true
    }

    /// The profile is not started at login any more. A start that shows no
    /// state yet is ended; an attempt, a retry and a start of the user's go on.
    @discardableResult
    func withdrawLoginStart(_ profileID: ProfileID) -> EndingTry? {
        loginWithdrawn.insert(profileID)
        loginPlan?.withdraw(profileID)
        guard let attemptID = records[profileID]?.loginStart else { return nil }
        records[profileID]?.requested[attemptID]?.revoke()
        forgetLoginStart(profileID, attemptID)
        return EndingTry(attemptID: attemptID, task: endUnseen(profileID, attemptID))
    }

    func withdrawAllLoginStarts() {
        allLoginWithdrawn = true
        loginPlan = nil
        for profileID in records.keys { withdrawLoginStart(profileID) }
    }

    private func forgetLoginStart(_ profileID: ProfileID, _ attemptID: AttemptID) {
        records[profileID]?.requested[attemptID] = nil
        records[profileID]?.loginStart = nil
        if records[profileID]?.messageOwner == attemptID { records[profileID]?.messageOwner = nil }
    }

    // MARK: Ending

    /// Ends the sequence. A live attempt goes on as an ordinary one, and its
    /// own later drop may start a new sequence.
    func endSequence(_ profileID: ProfileID) {
        if let sequence = records[profileID]?.sequence {
            sequence.permit.revoke()
            if case .waiting(let wait) = sequence.phase { wait.timer.cancel() }
            records[profileID]?.sequence = nil
        }
        statuses[profileID] = nil
    }

    /// Ends the sequence and ignores the end of the current attempt: the user
    /// wants the profile down. Starts still on their way are withdrawn. With
    /// `attempt`, only when that one is armed, and other starts go on.
    /// Returns whether this cancelled a retry that no state shows yet.
    @discardableResult
    func disarm(_ profileID: ProfileID, onlyIfArmed attempt: AttemptID? = nil) -> Bool {
        if let attempt, records[profileID]?.armed?.id != attempt { return false }
        if attempt == nil { withdrawLoginStart(profileID) }
        let unseen = records[profileID]?.unseenTry
        var waited = false
        if case .waiting? = records[profileID]?.sequence?.phase { waited = true }
        endSequence(profileID)
        records[profileID]?.armed = nil
        records[profileID]?.messageOwner = nil
        // The runtime may have admitted any of these already, with the state
        // still on its way here, so revoking the permit is not enough.
        var ending = Set([unseen].compactMap { $0 })
        if attempt == nil, let requested = records[profileID]?.requested {
            requested.values.forEach { $0.revoke() }
            ending.formUnion(requested.keys)
            records[profileID]?.requested.removeAll()
        }
        for attemptID in ending { _ = endUnseen(profileID, attemptID) }
        return waited || unseen != nil
    }

    func disarmAll() {
        withdrawAllLoginStarts()
        for profileID in records.keys { disarm(profileID) }
    }

    /// For a helper removal. Starts at login that show no state yet end too.
    func endAllSequences() {
        withdrawAllLoginStarts()
        for profileID in records.keys { endSequence(profileID) }
    }

    /// Forgets a deleted profile.
    func remove(_ profileID: ProfileID) {
        disarm(profileID)
        records[profileID] = nil
    }

    // MARK: What the runtime reports

    /// Every runtime state, in order.
    func stateChanged(_ profileID: ProfileID, _ state: ProfileRuntimeState) {
        var record = records[profileID, default: Record()]
        defer { records[profileID] = record }
        record.owesCleanup = if case .cleanupPending = state { true } else { false }
        guard let attemptID = state.attemptID else {
            // Until its first state, the owner is not what ended here.
            if record.showsAttempt { record.messageOwner = nil }
            record.showsAttempt = false
            record.armed?.ended = true
            return
        }
        record.showsAttempt = true
        if record.requested.removeValue(forKey: attemptID) != nil {
            // Its first state proves that the runtime admitted it.
            record.armed = Armed(id: attemptID)
            if record.loginStart == attemptID { record.loginStart = nil }
            if record.sequence?.isTrying(attemptID) == true { record.sequence?.hadTry = true }
        }
        switch state {
        case .finalizingCredentials, .connected, .connectedWithPersistenceWarning:
            // Also for a cancelled try: its sign-in charge must stay.
            record.ledger.markAuthenticated(attemptID)
        default:
            break
        }
        guard record.armed?.id == attemptID else { return }

        switch state {
        case .waitingForAuthentication, .waitingForCredentialAccess:
            guard record.sequence?.isTrying(attemptID) == true else { return }
            record.sequence = nil
            statuses[profileID] = .stopped(.needsUser)
        case .connected, .connectedWithPersistenceWarning:
            if record.sequence != nil { record.sequence?.phase = .connected }
            statuses[profileID] = nil
        case .connecting, .finalizingCredentials, .disconnecting, .disconnected, .cleanupPending, .failed:
            break
        }
    }

    /// The end report of an attempt, after its final state.
    func attemptEnded(_ profileID: ProfileID, _ report: AttemptEndReport) {
        guard var record = records[profileID] else { return }
        // The hourly count is settled for a cancelled try too.
        record.ledger.settle(report)
        guard record.armed?.id == report.attemptID else {
            records[profileID] = record
            return
        }
        record.armed = nil
        // The policy starts the count again too: this is a new drop.
        if let lasted = report.connectedFor, lasted >= ReconnectPolicy.stableConnection {
            record.sequence?.hadTry = false
        }
        records[profileID] = record

        guard dependencies.isEnabled(profileID) else { return endSequence(profileID) }
        let now = dependencies.now().continuous
        let decision = ReconnectPolicy.decide(
            report: report,
            triesUsed: record.sequence?.triesUsed,
            limit: { record.ledger.limit(at: now.advanced(by: $0)) }
        )
        switch decision {
        case .none: endSequence(profileID)
        case .stop(let reason): stop(profileID, .policy(reason))
        case .retry(let number, let delay): wait(profileID, number: number, delay: delay)
        }
    }

    // MARK: Waiting

    /// Call whenever this profile's readiness is published.
    func readinessChanged(_ profileID: ProfileID) {
        guard case .waiting(let wait)? = records[profileID]?.sequence?.phase, wait.isDue else { return }
        Task { await startIfPossible(profileID, wait.id) }
    }

    private func wait(_ profileID: ProfileID, number: Int, delay: Duration) {
        let since = dependencies.now()
        let sleep = dependencies.sleep
        let waitID = UUID()
        let timer = Task { [weak self] in
            do { try await sleep(delay) } catch { return }
            await self?.delayPassed(profileID, waitID)
        }
        let wait = Wait(id: waitID, number: number, delay: delay, since: since, timer: timer)
        if records[profileID]?.sequence == nil {
            records[profileID]?.sequence = Sequence(triesUsed: number - 1, phase: .waiting(wait))
        } else {
            records[profileID]?.sequence?.triesUsed = number - 1
            records[profileID]?.sequence?.phase = .waiting(wait)
        }
        statuses[profileID] = .waiting(number: number, next: since.continuous.advanced(by: delay))
    }

    private func delayPassed(_ profileID: ProfileID, _ waitID: UUID) async {
        guard case .waiting(var wait)? = records[profileID]?.sequence?.phase, wait.id == waitID else { return }
        wait.isDue = true
        records[profileID]?.sequence?.phase = .waiting(wait)
        await startIfPossible(profileID, waitID)
    }

    /// Checked when the delay has passed, so no wake notice is needed. Returns
    /// whether the delay started again from zero.
    private func restartDelayIfSlept(_ profileID: ProfileID) -> Bool {
        guard case .waiting(let wait)? = records[profileID]?.sequence?.phase,
              wait.since.slept(until: dependencies.now())
        else { return false }
        wait.timer.cancel()
        self.wait(profileID, number: wait.number, delay: wait.delay)
        return true
    }

    // MARK: Trying

    /// `waitID` names the wait that asked: a queued call must not start one
    /// that replaced it, whose own delay has not passed.
    ///
    /// Nothing suspends between the checks and the call of `connect`, so a
    /// retry withdrawn before that call is neither sent nor counted.
    private func startIfPossible(_ profileID: ProfileID, _ waitID: UUID) async {
        guard let record = records[profileID], let sequence = record.sequence,
              case .waiting(let wait) = sequence.phase, wait.id == waitID, wait.isDue, sequence.permit.isValid
        else { return }
        guard dependencies.isEnabled(profileID) else { return endSequence(profileID) }
        if restartDelayIfSlept(profileID) { return }
        // Confirmed when the wait began, but it must still hold now.
        if record.owesCleanup { return stop(profileID, .policy(.cleanupUnconfirmed)) }
        let now = dependencies.now().continuous
        if let limit = record.ledger.limit(at: now) { return stop(profileID, .policy(.hourlyLimit(limit))) }
        guard let control = dependencies.control(profileID) else { return endSequence(profileID) }
        if control == .unavailable(.checkingSettings) { return }
        guard control == .connect else { return stop(profileID, .connectUnavailable(control)) }

        let attemptID = AttemptID()
        records[profileID]?.requested[attemptID] = sequence.permit
        records[profileID]?.messageOwner = attemptID
        records[profileID]?.ledger.recordStart(attemptID, at: now)
        records[profileID]?.sequence?.triesUsed = wait.number
        records[profileID]?.sequence?.phase = .trying(attemptID)
        statuses[profileID] = .trying(number: wait.number)
        switch await dependencies.connect(profileID, attemptID, sequence.permit) {
        case .started: break
        case .refused: tryRefused(profileID, attemptID, .refused)
        case .cleanupOwed: tryRefused(profileID, attemptID, .policy(.cleanupUnconfirmed))
        }
    }

    private func tryRefused(_ profileID: ProfileID, _ attemptID: AttemptID, _ reason: ReconnectStop) {
        records[profileID]?.requested[attemptID] = nil
        records[profileID]?.ledger.removeRefused(attemptID)
        if records[profileID]?.sequence?.isTrying(attemptID) == true { stop(profileID, reason) }
    }

    private func endUnseen(_ profileID: ProfileID, _ attemptID: AttemptID) -> Task<Void, Never> {
        Task { await dependencies.endAttempt(profileID, attemptID) }
    }

    private func stop(_ profileID: ProfileID, _ reason: ReconnectStop) {
        let hadTry = records[profileID]?.sequence?.hadTry == true
        endSequence(profileID)
        statuses[profileID] = .stopped(reason)
        if hadTry { dependencies.gaveUp(profileID) }
    }
}

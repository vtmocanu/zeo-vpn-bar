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

/// Lets a try be withdrawn until the runtime makes it the current attempt.
/// The runtime checks it in that same step, because starting an attempt
/// suspends first and a Disconnect then finds nothing to end.
final class ReconnectPermit: @unchecked Sendable {
    private let lock = NSLock()
    private var revoked = false

    var isValid: Bool { lock.withLock { !revoked } }
    func revoke() { lock.withLock { revoked = true } }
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
    }

    struct Dependencies {
        var isEnabled: @MainActor (ProfileID) -> Bool
        /// Nil when the profile no longer exists.
        var control: @MainActor (ProfileID) -> ConnectControl?
        var connect: @MainActor (ProfileID, AttemptID, ReconnectPermit) async -> StartOutcome
        /// Ends this one attempt; does nothing when it is not current.
        var endAttempt: @MainActor (ProfileID, AttemptID) async -> Void
        var now: @MainActor () -> ReconnectClockReading = { .current() }
        var sleep: @Sendable (Duration) async throws -> Void = {
            try await Task.sleep(for: $0, clock: .continuous)
        }
    }

    private(set) var statuses: [ProfileID: ReconnectStatus] = [:]

    @ObservationIgnored private let dependencies: Dependencies
    @ObservationIgnored private var records: [ProfileID: Record] = [:]

    private struct Record {
        /// Started, but no state of it seen yet: the runtime may still refuse.
        var requested: Set<AttemptID> = []
        var armed: Armed?
        var sequence: Sequence?
        var ledger = ReconnectTryLedger()
        /// Whether the last state seen names an attempt.
        var showsAttempt = false

        /// A try that was sent to the runtime and has shown no state yet.
        var unseenTry: AttemptID? {
            guard case .trying(let id)? = sequence?.phase, requested.contains(id) else { return nil }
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
    func manualConnectWillStart(_ profileID: ProfileID) -> Task<Void, Never>? {
        guard var record = records[profileID], !record.showsAttempt else { return nil }
        if record.armed?.ended == true { record.armed = nil }
        let unseen = record.unseenTry
        if let unseen { record.requested.remove(unseen) }
        records[profileID] = record
        endSequence(profileID)
        return unseen.map { endUnseenTry(profileID, $0) }
    }

    /// A manual attempt is about to be sent to the runtime under this ID.
    func manualAttemptRequested(_ profileID: ProfileID, _ attemptID: AttemptID) {
        records[profileID, default: Record()].requested.insert(attemptID)
    }

    /// The runtime refused that attempt before it existed.
    func manualAttemptRefused(_ profileID: ProfileID, _ attemptID: AttemptID) {
        records[profileID]?.requested.remove(attemptID)
    }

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
    /// wants the profile down. With `attempt`, only when that one is armed.
    func disarm(_ profileID: ProfileID, onlyIfArmed attempt: AttemptID? = nil) {
        if let attempt, records[profileID]?.armed?.id != attempt { return }
        let unseen = records[profileID]?.unseenTry
        endSequence(profileID)
        records[profileID]?.armed = nil
        records[profileID]?.requested.removeAll()
        if let unseen { _ = endUnseenTry(profileID, unseen) }
    }

    func disarmAll() {
        for profileID in records.keys { disarm(profileID) }
    }

    func endAllSequences() {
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
        guard let attemptID = state.attemptID else {
            record.showsAttempt = false
            record.armed?.ended = true
            return
        }
        record.showsAttempt = true
        if record.requested.remove(attemptID) != nil {
            // Its first state proves that the runtime admitted it.
            record.armed = Armed(id: attemptID)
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

    /// Call after wake. The timer makes the same check, so a wake that is
    /// never announced restarts the delay as well.
    func systemDidWake() {
        for profileID in records.keys { restartDelayIfSlept(profileID) }
    }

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

    /// Returns whether the delay started again from zero.
    @discardableResult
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
        let now = dependencies.now().continuous
        if let limit = record.ledger.limit(at: now) { return stop(profileID, .policy(.hourlyLimit(limit))) }
        guard let control = dependencies.control(profileID) else { return endSequence(profileID) }
        if control == .unavailable(.checkingSettings) { return }
        guard control == .connect else { return stop(profileID, .connectUnavailable(control)) }

        let attemptID = AttemptID()
        records[profileID]?.requested.insert(attemptID)
        records[profileID]?.ledger.recordStart(attemptID, at: now)
        records[profileID]?.sequence?.triesUsed = wait.number
        records[profileID]?.sequence?.phase = .trying(attemptID)
        statuses[profileID] = .trying(number: wait.number)
        guard await dependencies.connect(profileID, attemptID, sequence.permit) == .refused else { return }
        tryRefused(profileID, attemptID)
    }

    private func tryRefused(_ profileID: ProfileID, _ attemptID: AttemptID) {
        records[profileID]?.requested.remove(attemptID)
        records[profileID]?.ledger.removeRefused(attemptID)
        if records[profileID]?.sequence?.isTrying(attemptID) == true { stop(profileID, .refused) }
    }

    private func endUnseenTry(_ profileID: ProfileID, _ attemptID: AttemptID) -> Task<Void, Never> {
        Task { await dependencies.endAttempt(profileID, attemptID) }
    }

    private func stop(_ profileID: ProfileID, _ reason: ReconnectStop) {
        endSequence(profileID)
        statuses[profileID] = .stopped(reason)
    }
}

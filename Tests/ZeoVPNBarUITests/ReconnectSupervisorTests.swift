import Foundation
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A supervisor with a hand-driven clock and a stub runtime. Delays end only
/// through `passDelay`, and connects are answered by `outcome`.
@MainActor
private final class Bench {
    struct Sleeper {
        let duration: Duration
        let continuation: CheckedContinuation<Void, any Error>
    }

    let id = ProfileID()
    var enabled = true
    var control: ConnectControl? = .connect
    var outcome = ReconnectSupervisor.StartOutcome.started
    /// Runs inside connect, before its answer.
    var duringConnect: (@MainActor () async -> Void)?
    private(set) var tries: [(id: AttemptID, permit: ReconnectPermit)] = []
    private(set) var ended: [AttemptID] = []
    /// How often the supervisor reported that it gave up.
    private(set) var gaveUp = 0
    private(set) var sleepers: [UUID: Sleeper] = [:]
    private var clock = ReconnectClockReading.current()
    private(set) var supervisor: ReconnectSupervisor!

    init() {
        // Weak: work the supervisor started can outlive a test.
        var dependencies = ReconnectSupervisor.Dependencies(
            isEnabled: { [weak self] _ in self?.enabled ?? false },
            control: { [weak self] _ in self?.control },
            connect: { [weak self] (_: ProfileID, attempt: AttemptID, permit: ReconnectPermit) in
                guard let self else { return .refused }
                self.tries.append((id: attempt, permit: permit))
                await self.duringConnect?()
                return self.outcome
            },
            endAttempt: { [weak self] (_: ProfileID, attempt: AttemptID) in self?.ended.append(attempt) }
        )
        dependencies.gaveUp = { [weak self] _ in self?.gaveUp += 1 }
        dependencies.now = { [weak self] in self?.clock ?? .current() }
        dependencies.sleep = { [weak self] (duration: Duration) in
            guard let self else { throw CancellationError() }
            try await self.sleep(duration)
        }
        supervisor = ReconnectSupervisor(dependencies)
    }

    var status: ReconnectStatus? { supervisor.statuses[id] }

    private func sleep(_ duration: Duration) async throws {
        let key = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                } else {
                    self.sleepers[key] = Sleeper(duration: duration, continuation: continuation)
                }
            }
        } onCancel: {
            Task { @MainActor in
                let sleeper = self.sleepers.removeValue(forKey: key)
                sleeper?.continuation.resume(throwing: CancellationError())
            }
        }
    }

    func advance(_ duration: Duration, asleep: Bool = false) {
        clock.continuous = clock.continuous.advanced(by: duration)
        if !asleep { clock.suspending = clock.suspending.advanced(by: duration) }
    }

    /// Lets every task that can run finish.
    func settle() async {
        for _ in 0..<50 { await Task.yield() }
    }

    /// The one pending delay.
    func pendingDelay() async -> Duration? {
        await settle()
        return sleepers.count == 1 ? sleepers.first?.value.duration : nil
    }

    /// Ends the pending delay on time. `asleep`: the Mac slept through it.
    func passDelay(asleep: Bool = false) async {
        await settle()
        guard sleepers.count == 1, let (key, sleeper) = sleepers.first else {
            Issue.record("expected one pending delay, found \(sleepers.count)")
            return
        }
        advance(sleeper.duration, asleep: asleep)
        sleepers[key] = nil
        sleeper.continuation.resume()
        await settle()
    }

    func state(_ state: ProfileRuntimeState) { supervisor.stateChanged(id, state) }

    /// A manual Connect the runtime admits, up to its first state.
    @discardableResult
    func manualConnect() -> AttemptID {
        let attempt = AttemptID()
        supervisor.manualConnectWillStart(id)
        supervisor.manualAttemptRequested(id, attempt)
        state(.connecting(attempt))
        return attempt
    }

    func connected(_ attempt: AttemptID) {
        state(.finalizingCredentials(attempt))
        state(.connected(attempt))
    }

    func report(
        _ attempt: AttemptID, _ cause: RuntimeFailureCause? = .gatewayUnreachable, connected: Bool,
        lasting: Duration = .seconds(1), cleanup: AttemptEndReport.Cleanup = .confirmed
    ) {
        supervisor.attemptEnded(id, AttemptEndReport(
            attemptID: attempt, cause: cause, connectedFor: connected ? lasting : nil, cleanup: cleanup
        ))
    }

    /// The final state, then the report, as the runtime sends them.
    func end(
        _ attempt: AttemptID, _ cause: RuntimeFailureCause = .gatewayUnreachable, connected: Bool,
        lasting: Duration = .seconds(1), cleanup: AttemptEndReport.Cleanup = .confirmed
    ) {
        state(.failed(cause))
        report(attempt, cause, connected: connected, lasting: lasting, cleanup: cleanup)
    }

    func manualConnectAndUp() -> AttemptID {
        let attempt = manualConnect()
        connected(attempt)
        return attempt
    }

    /// A manual connection that dropped, so try 1 waits.
    @discardableResult
    func drop() -> AttemptID {
        let attempt = manualConnect()
        connected(attempt)
        end(attempt, connected: true)
        return attempt
    }

    /// Passes the delay and admits the try it starts.
    func admitTry() async throws -> AttemptID {
        let before = tries.count
        await passDelay()
        try #require(tries.count == before + 1)
        let attempt = try #require(tries.last?.id)
        state(.connecting(attempt))
        return attempt
    }

    var isWaiting: Bool {
        if case .waiting? = status { return true }
        return false
    }

    func waitsForTry(_ number: Int) -> Bool {
        if case .waiting(number, _)? = status { return true }
        return false
    }
}

@MainActor
@Suite(.timeLimit(.minutes(1)))
struct ReconnectSupervisorTests {
    private let bench = Bench()

    // MARK: The sequence

    @Test
    func aDropStartsATryAfterTwoSecondsAndConnectingClearsTheStatus() async throws {
        bench.drop()
        #expect(bench.waitsForTry(1))
        #expect(await bench.pendingDelay() == .seconds(2))
        #expect(bench.tries.isEmpty)
        let attempt = try await bench.admitTry()
        #expect(bench.status == .trying(number: 1))
        #expect(bench.tries[0].permit.isValid)
        bench.connected(attempt)
        #expect(bench.status == nil)
    }

    @Test
    func fiveUnreachableTriesFollowTheScheduleThenGiveUp() async throws {
        bench.drop()
        var delays: [Duration?] = []
        for _ in 1...5 {
            delays.append(await bench.pendingDelay())
            bench.end(try await bench.admitTry(), connected: false)
        }
        #expect(delays == [2, 5, 15, 30, 60].map { .seconds($0) })
        #expect(bench.status == .stopped(.policy(.triesUsed)) && bench.gaveUp == 1)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func givingUpIsReportedAfterATryButNotForADropThatHadNone() async throws {
        bench.outcome = .refused
        bench.drop()
        await bench.passDelay()
        #expect(bench.status == .stopped(.refused) && bench.gaveUp == 0)
        bench.end(bench.manualConnectAndUp(), .sessionRejected, connected: true)
        #expect(bench.status == .stopped(.policy(.causeNotEligible(.sessionRejected))) && bench.gaveUp == 0)

        bench.outcome = .started
        bench.drop()
        bench.end(try await bench.admitTry(), connected: false)
        #expect(bench.gaveUp == 0)
        // Found at the check before the second try, so without a report.
        bench.control = .unavailable(.helperNotReady)
        await bench.passDelay()
        #expect(bench.status == .stopped(.connectUnavailable(.unavailable(.helperNotReady))) && bench.gaveUp == 1)
    }

    @Test(arguments: [Duration.seconds(60), ReconnectPolicy.stableConnection])
    func aRestoredConnectionThatDropsGivesUpOnlyWithinTheSameSequence(lasting: Duration) async throws {
        bench.drop()
        let attempt = try await bench.admitTry()
        bench.connected(attempt)
        bench.end(attempt, .sessionRejected, connected: true, lasting: lasting)
        #expect(bench.status == .stopped(.policy(.causeNotEligible(.sessionRejected))))
        #expect(bench.gaveUp == (lasting < ReconnectPolicy.stableConnection ? 1 : 0))
    }

    @Test
    func endingASequenceOrAPromptIsNotReportedAsGivingUp() async throws {
        bench.drop()
        bench.supervisor.disarm(bench.id)
        bench.drop()
        bench.supervisor.endSequence(bench.id)
        bench.drop()
        bench.state(.waitingForCredentialAccess(try await bench.admitTry()))
        #expect(bench.status == .stopped(.needsUser) && bench.gaveUp == 0)
    }

    @Test
    func aFirstConnectThatFailsOrADisabledOptionStartsNothing() async {
        bench.end(bench.manualConnect(), connected: false)
        #expect(bench.status == nil)
        bench.enabled = false
        bench.drop()
        #expect(bench.status == nil)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func aTunnelThatKeepsDroppingStopsAtTheSignInLimit() async throws {
        bench.drop()
        for _ in 1...2 {
            let attempt = try await bench.admitTry()
            bench.connected(attempt)
            bench.end(attempt, connected: true)
        }
        #expect(bench.status == .stopped(.policy(.hourlyLimit(.signInAttempts))))
        #expect(bench.tries.count == 2)
    }

    @Test
    func aTryThatFailsAfterSigningInKeepsItsSignInCharge() async throws {
        bench.drop()
        for _ in 1...2 {
            let attempt = try await bench.admitTry()
            bench.state(.finalizingCredentials(attempt))
            bench.end(attempt, connected: false)
        }
        #expect(bench.status == .stopped(.policy(.hourlyLimit(.signInAttempts))))
    }

    @Test
    func onlyTenMinutesUpResetTheCount() async throws {
        bench.drop()
        bench.end(try await bench.admitTry(), connected: false)
        let second = try await bench.admitTry()
        bench.connected(second)
        // The report arrives later than ten minutes after connecting, but the
        // connection itself did not last that long.
        bench.advance(.seconds(601))
        bench.end(second, connected: true, lasting: .seconds(599))
        #expect(bench.waitsForTry(3))

        let third = try await bench.admitTry()
        bench.connected(third)
        // Long enough for the sign-in limit to have room again as well.
        bench.advance(.seconds(3_600))
        bench.end(third, connected: true, lasting: .seconds(3_600))
        #expect(bench.waitsForTry(1))
    }

    // MARK: Stops

    @Test
    func anIneligibleCauseOrAnUnconfirmedCleanupStopsWithTheReason() async throws {
        bench.drop()
        bench.end(try await bench.admitTry(), .engineExited, connected: false)
        #expect(bench.status == .stopped(.policy(.causeNotEligible(.engineExited))))

        let attempt = bench.manualConnect()
        #expect(bench.status == nil)
        bench.connected(attempt)
        bench.end(attempt, connected: true, cleanup: .unconfirmed)
        #expect(bench.status == .stopped(.policy(.cleanupUnconfirmed)))
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func aFinalStateWithoutAReportStartsNothing() async {
        let attempt = bench.manualConnect()
        bench.connected(attempt)
        bench.state(.failed(.gatewayUnreachable))
        #expect(bench.status == nil)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test(arguments: [0, 1, 2])
    func aTryThatNeedsTheUserStopsAndGoesOnAsAnOrdinaryAttempt(prompt: Int) async throws {
        bench.drop()
        let attempt = try await bench.admitTry()
        switch prompt {
        case 0: bench.state(.waitingForAuthentication(attempt, .credentials([])))
        case 1: bench.state(.waitingForCredentialAccess(attempt))
        default:
            // The prompt can also follow other states of the same try.
            bench.state(.connecting(attempt))
            bench.state(.waitingForAuthentication(attempt, .credentials([])))
        }
        #expect(bench.status == .stopped(.needsUser))
        bench.state(.connecting(attempt))
        bench.end(attempt, connected: false)
        #expect(await bench.pendingDelay() == nil)
        #expect(bench.tries.count == 1)
    }

    @Test
    func aSignInAfterAStoppedRetryMayStartANewSequenceLater() async throws {
        bench.drop()
        let attempt = try await bench.admitTry()
        bench.state(.waitingForAuthentication(attempt, .credentials([])))
        bench.state(.connecting(attempt))
        bench.connected(attempt)
        #expect(bench.status == nil)
        bench.end(attempt, connected: true)
        #expect(bench.waitsForTry(1))

        // The earlier try still counts toward the hourly sign-in limit.
        let next = try await bench.admitTry()
        bench.connected(next)
        bench.end(next, connected: true)
        #expect(bench.status == .stopped(.policy(.hourlyLimit(.signInAttempts))))
    }

    @Test
    func aConnectThatIsNotOfferedStopsAndOneThatIsRefusedIsNotCounted() async throws {
        bench.drop()
        bench.control = .unavailable(.helperNotReady)
        await bench.passDelay()
        #expect(bench.status == .stopped(.connectUnavailable(.unavailable(.helperNotReady))))
        #expect(bench.tries.isEmpty)

        bench.control = .connect
        bench.outcome = .refused
        for _ in 1...3 {
            bench.drop()
            #expect(bench.waitsForTry(1))
            await bench.passDelay()
            #expect(bench.status == .stopped(.refused))
        }
    }

    // MARK: Withdrawing a retry

    @Test(arguments: ["disconnect", "manual connect", "end", "disarm all", "end all", "remove"])
    func aWithdrawnRetryNeverStarts(trigger: String) async {
        bench.drop()
        _ = await bench.pendingDelay()
        switch trigger {
        case "disconnect": bench.supervisor.disarm(bench.id)
        case "manual connect": bench.supervisor.manualConnectWillStart(bench.id)
        case "end": bench.supervisor.endSequence(bench.id)
        case "disarm all": bench.supervisor.disarmAll()
        case "end all": bench.supervisor.endAllSequences()
        default: bench.supervisor.remove(bench.id)
        }
        #expect(bench.status == nil)
        await bench.settle()
        #expect(bench.sleepers.isEmpty)
        #expect(bench.tries.isEmpty)
    }

    @Test
    func theOptionIsReadAgainWhenTheDelayEnds() async {
        bench.drop()
        bench.enabled = false
        await bench.passDelay()
        #expect(bench.tries.isEmpty)
        #expect(bench.status == nil)
    }

    @Test
    func aDisconnectWhileTheTryIsBeingStartedRevokesItAndEndsIt() async {
        bench.drop()
        bench.duringConnect = { [bench] in
            bench.supervisor.disarm(bench.id)
            #expect(bench.tries.last?.permit.isValid == false)
        }
        await bench.passDelay()
        #expect(bench.tries.count == 1)
        #expect(bench.ended == bench.tries.map(\.id))

        // Admitted all the same: its states and its end lead to nothing.
        let attempt = bench.tries[0].id
        bench.state(.connecting(attempt))
        bench.connected(attempt)
        bench.end(attempt, connected: true)
        #expect(bench.status == nil)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func aDisconnectIgnoresTheEndOfTheCurrentAttempt() async {
        let attempt = bench.manualConnect()
        bench.connected(attempt)
        bench.supervisor.disarm(bench.id, onlyIfArmed: AttemptID())
        bench.end(attempt, connected: true)
        #expect(bench.isWaiting)

        let second = bench.manualConnect()
        bench.connected(second)
        bench.supervisor.disarm(bench.id, onlyIfArmed: second)
        bench.end(second, connected: true)
        #expect(bench.status == nil)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func cancellingDoesNotResetTheHourlyCount() async throws {
        for _ in 1...2 {
            bench.drop()
            let attempt = try await bench.admitTry()
            bench.supervisor.disarm(bench.id)
            // Signed in after the cancel, so the charge must stay.
            bench.state(.finalizingCredentials(attempt))
            bench.end(attempt, connected: false)
        }
        bench.drop()
        #expect(bench.status == .stopped(.policy(.hourlyLimit(.signInAttempts))))
    }

    @Test
    func aCancelledTryThatReachedNoServerIsRefunded() async throws {
        for _ in 1...3 {
            bench.drop()
            #expect(bench.waitsForTry(1))
            let attempt = try await bench.admitTry()
            bench.supervisor.disarm(bench.id)
            bench.end(attempt, connected: false)
        }
    }

    // MARK: Manual Connect

    @Test
    func aLateReportAfterAManualConnectStartsNothing() async {
        let old = bench.manualConnect()
        bench.connected(old)
        bench.state(.failed(.gatewayUnreachable))

        let new = AttemptID()
        bench.supervisor.manualConnectWillStart(bench.id)
        bench.supervisor.manualAttemptRequested(bench.id, new)
        bench.report(old, connected: true)
        #expect(bench.status == nil)

        bench.supervisor.manualAttemptRefused(bench.id, new)
        bench.report(old, connected: true)
        #expect(bench.status == nil)
        #expect(await bench.pendingDelay() == nil)
    }

    @Test
    func ofTwoQuickConnectsTheAdmittedOneStaysArmed() {
        let first = AttemptID(), second = AttemptID()
        for attempt in [first, second] {
            bench.supervisor.manualConnectWillStart(bench.id)
            bench.supervisor.manualAttemptRequested(bench.id, attempt)
        }
        bench.state(.connecting(first))
        bench.supervisor.manualAttemptRefused(bench.id, second)
        bench.connected(first)
        bench.end(first, connected: true)
        #expect(bench.waitsForTry(1))
    }

    @Test
    func aDisconnectWithdrawsAManualConnectOnItsWayUnlessItNamesAnotherAttempt() {
        let live = bench.manualConnect()
        let next = bench.supervisor.manualAttemptRequested(bench.id, AttemptID())
        bench.supervisor.disarm(bench.id, onlyIfArmed: live)
        #expect(next.isValid)
        #expect(!bench.supervisor.disarm(bench.id))
        #expect(!next.isValid)
    }

    @Test
    func cleanupOwedOnTheWayToTheRuntimeStopsWithThatReason() async throws {
        bench.drop()
        bench.outcome = .cleanupOwed
        await bench.passDelay()
        #expect(bench.tries.count == 1)
        #expect(bench.status == .stopped(.policy(.cleanupUnconfirmed)))
    }

    @Test
    func cleanupOwedDuringTheDelayStopsTheRetry() async throws {
        bench.drop()
        let summary = CleanupSummary(scope: .leaseRelease, retryable: true, failures: [.helper(.unavailable)])
        bench.state(.cleanupPending(summary))
        await bench.passDelay()
        #expect(bench.tries.isEmpty)
        #expect(bench.status == .stopped(.policy(.cleanupUnconfirmed)))
    }

    @Test
    func aDisconnectEndsAManualConnectTheRuntimeMayHaveAdmitted() async {
        let attempt = AttemptID()
        bench.supervisor.manualConnectWillStart(bench.id)
        bench.supervisor.manualAttemptRequested(bench.id, attempt)
        // Not a retry, so there is none to report as cancelled.
        #expect(!bench.supervisor.disarm(bench.id))
        await bench.settle()
        #expect(bench.ended == [attempt])
    }

    @Test(arguments: ["prompt and cancel", "own end", "newer Connect", "disconnect"])
    func aTryStopsOwningTheMessage(because reason: String) async throws {
        bench.drop()
        let attempt = try await bench.admitTry()
        #expect(bench.supervisor.ownsMessage(bench.id, attempt))
        switch reason {
        case "prompt and cancel":
            bench.state(.waitingForCredentialAccess(attempt))
            #expect(bench.status == .stopped(.needsUser))
            #expect(bench.supervisor.ownsMessage(bench.id, attempt))
            bench.state(.failed(.userCancelled))
        case "own end": bench.state(.failed(.gatewayUnreachable))
        case "newer Connect": bench.supervisor.manualAttemptRequested(bench.id, AttemptID())
        default: bench.supervisor.disarm(bench.id)
        }
        #expect(!bench.supervisor.ownsMessage(bench.id, attempt))
    }

    @Test
    func aConnectRefusedOnAStaleLiveStateKeepsTheCount() async throws {
        bench.drop()
        for _ in 1...3 { bench.end(try await bench.admitTry(), connected: false) }
        let fourth = try await bench.admitTry()
        bench.connected(fourth)
        // It has dropped, but the final state is not here yet.
        bench.supervisor.manualConnectWillStart(bench.id)
        bench.end(fourth, connected: true)
        #expect(bench.waitsForTry(5))
        #expect(await bench.pendingDelay() == .seconds(60))
    }

    @Test
    func aManualConnectEndsATryTheRuntimeMayHaveAdmitted() async {
        bench.drop()
        await bench.passDelay()
        let teardown = bench.supervisor.manualConnectWillStart(bench.id)
        #expect(teardown != nil)
        await teardown?.task.value
        #expect(teardown?.attemptID == bench.tries[0].id)
        #expect(bench.ended == bench.tries.map(\.id))
        #expect(!bench.tries[0].permit.isValid)
        #expect(bench.status == nil)
    }

    // MARK: Sleep and readiness

    @Test
    func aDelayTheMacSleptThroughStartsAgainOnce() async throws {
        bench.drop()
        await bench.passDelay(asleep: true)
        #expect(bench.tries.isEmpty)
        #expect(await bench.pendingDelay() == .seconds(2))
        _ = try await bench.admitTry()
    }

    @Test
    func aShortSleepDuringADelayRestartsItOnceItHasPassed() async throws {
        bench.drop()
        _ = await bench.pendingDelay()
        bench.advance(.seconds(1), asleep: true)
        await bench.passDelay()
        #expect(await bench.pendingDelay() == .seconds(2))
        #expect(bench.tries.isEmpty)
        _ = try await bench.admitTry()
    }

    @Test
    func aDueTryWaitsForTheSettingsCheckAndLooksAgainAtEverything() async throws {
        bench.drop()
        bench.control = .unavailable(.checkingSettings)
        await bench.passDelay()
        #expect(bench.isWaiting)
        bench.supervisor.readinessChanged(bench.id)
        #expect(bench.tries.isEmpty)

        bench.control = .connect
        // The Mac slept meanwhile, so the delay starts again.
        bench.advance(.seconds(60), asleep: true)
        bench.supervisor.readinessChanged(bench.id)
        await bench.settle()
        #expect(bench.tries.isEmpty)
        bench.control = .unavailable(.checkingSettings)
        await bench.passDelay()
        bench.control = .connect
        bench.supervisor.readinessChanged(bench.id)
        await bench.settle()
        #expect(bench.tries.count == 1)
    }

    @Test
    func aDisconnectRightAfterTheSettingsCheckSendsNothing() async {
        bench.drop()
        bench.control = .unavailable(.checkingSettings)
        await bench.passDelay()
        bench.control = .connect
        bench.supervisor.readinessChanged(bench.id)
        bench.supervisor.disarm(bench.id)
        await bench.settle()
        #expect(bench.tries.isEmpty)
        #expect(bench.ended.isEmpty)
    }

    @Test
    func twoReadinessNoticesAfterASleepDoNotSkipTheNewDelay() async {
        bench.drop()
        bench.control = .unavailable(.checkingSettings)
        await bench.passDelay()
        bench.control = .connect
        bench.advance(.seconds(60), asleep: true)
        bench.supervisor.readinessChanged(bench.id)
        bench.supervisor.readinessChanged(bench.id)
        #expect(await bench.pendingDelay() == .seconds(2))
        #expect(bench.tries.isEmpty)
        await bench.passDelay()
        #expect(bench.tries.count == 1)
    }

    @Test
    func readinessDoesNotShortenADelay() async {
        bench.drop()
        bench.supervisor.readinessChanged(bench.id)
        await bench.settle()
        #expect(bench.tries.isEmpty)
        #expect(bench.isWaiting)
    }
}

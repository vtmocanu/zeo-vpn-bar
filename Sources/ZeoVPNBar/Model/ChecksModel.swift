import AppKit
import Foundation
import LocalChecks
import Observation
import ProfileStore
import VPNCore

/// The Checks page's state: the saved list, what runs, and the last result of
/// each check. It also runs the checks that have a schedule.
@MainActor @Observable
final class ChecksModel {
    struct LastRun: Equatable {
        /// What ran, whole: its result fits no other version.
        let check: CheckDefinition
        let result: CheckResult
    }

    enum Problem: Error, Equatable {
        /// A failed write can still have changed the file, so the texts point to
        /// the list, which was read again.
        case notSaved
        case notReset
        /// The check is not the one the user saw any more.
        case changedMeanwhile

        var text: String {
            switch self {
            case .notSaved: return "Saving did not finish. The page shows what is in the file now."
            case .notReset: return "Starting over did not finish. The page shows what is in the file now."
            case .changedMeanwhile: return "This check was changed or deleted meanwhile. The page shows what is in the file now."
            }
        }
    }

    /// Nil until the file has been read.
    private(set) var state: CheckStore.State?
    private(set) var lastRuns: [CheckID: LastRun] = [:]
    /// Checks with a run that was asked for here or by the schedule.
    private(set) var running: [CheckID: Int] = [:]
    private(set) var problem: Problem?
    /// What the form of a new check starts with, from the Settings page.
    var newCheckSchedule: CheckDefinition.Schedule?
    private var failures = CheckFailures()
    /// The checks that are failing by their scheduled runs, with or without
    /// the option to notify. Other than the last result, a run that the user
    /// asked for does not change it. Editing the check clears it.
    var failing: [CheckID: CheckFailure] { failures.failing }
    /// Called after every round of scheduled runs, and when the list was read.
    @ObservationIgnored var failuresWereCounted: @MainActor () -> Void = {}
    /// The rows of the pages that are open.
    @ObservationIgnored let rows = NSHashTable<CheckRowProbe.RowView>.weakObjects()

    @ObservationIgnored private let store: CheckStore
    @ObservationIgnored private let runner: CheckRunner
    /// When each scheduled check runs next.
    @ObservationIgnored private var due: [CheckDefinition: ContinuousClock.Instant] = [:]
    /// The last operation on the list; they run one after the other.
    @ObservationIgnored private var lastOperation: Task<Void, Never>?
    @ObservationIgnored private var isStopped = false
    @ObservationIgnored private var lastTrial: UInt64 = 0
    @ObservationIgnored private var timer: Task<Void, Never>?
    /// The scheduled rounds are handed to the runner, and counted, one after
    /// the other.
    @ObservationIgnored private var lastRequest: Task<AsyncStream<(check: CheckDefinition, outcome: CheckRunOutcome)>, Never>?
    @ObservationIgnored private var lastRound: Task<Void, Never>?
    /// The clock and the wait; tests replace them before ``start()``.
    @ObservationIgnored var now: @MainActor () -> ContinuousClock.Instant = { .now }
    @ObservationIgnored var sleep: @Sendable (ContinuousClock.Instant) async throws -> Void = {
        try await Task.sleep(until: $0, clock: .continuous)
    }

    init(store: CheckStore, runner: CheckRunner) {
        self.store = store
        self.runner = runner
    }

    /// This Mac's checks. A VPN's checks are not shown and not run yet
    /// (PRD #53).
    var checks: [CheckDefinition] {
        if case .ready(let checks)? = state { return checks.filter { $0.scope == .thisMac } }
        return []
    }

    /// The checks whose last result is failed, runs by hand included. Unlike
    /// ``failing``, one result is enough, and the next pass ends it.
    var failedChecks: Set<CheckID> { Set(lastRuns.filter { $0.value.result.verdict == .failed }.keys) }

    var canAdd: Bool {
        if case .ready? = state { return checks.count < CheckStore.maximumChecks }
        return false
    }

    // MARK: The list

    func start() async {
        await serially { await self.take(self.store.load()) }
    }

    /// Ends the schedule and every run, for good, and returns when none is left.
    func stop() async {
        isStopped = true
        timer?.cancel()
        await lastOperation?.value
        await runner.stop()
        await lastRound?.value
    }

    /// Adds a check, or puts it in the place of `original` if that is still
    /// what the file holds. Returns what went wrong with this change.
    @discardableResult
    func save(_ check: CheckDefinition, replacing original: CheckDefinition? = nil) async -> Problem? {
        await change { checks in
            guard let original else { return checks.append(check) }
            guard let index = checks.firstIndex(of: original) else { throw Problem.changedMeanwhile }
            checks[index] = check
        }
    }

    @discardableResult
    func delete(_ check: CheckDefinition) async -> Problem? {
        await change { checks in
            guard let index = checks.firstIndex(of: check) else { throw Problem.changedMeanwhile }
            checks.remove(at: index)
        }
    }

    /// Puts an unreadable file aside and begins with no checks.
    func startOver() async {
        guard !isStopped else { return }
        await serially {
            do {
                try await self.store.startOver()
                self.problem = nil
            } catch {
                self.problem = .notReset
            }
            await self.take(self.store.state)
        }
    }

    /// Restores the profiles of `profiles` from their backup, which clears the
    /// checks of every VPN first. No other change of the list runs meanwhile.
    func restoreProfiles(of profiles: ProfileStore) async throws {
        let result: Result<Void, any Error> = await serially {
            var result = Result<Void, any Error>.success(())
            do { try await profiles.restoreFromValidatedBackup(clearing: self.store) } catch { result = .failure(error) }
            await self.take(self.store.state)
            return result
        }
        try result.get()
    }

    private func change(_ edit: @escaping @Sendable (inout [CheckDefinition]) throws -> Void) async -> Problem? {
        guard !isStopped else { return .notSaved }
        return await serially {
            var problem: Problem?
            do {
                try await self.store.update(edit)
            } catch {
                problem = error as? Problem ?? .notSaved
            }
            self.problem = problem
            await self.take(self.store.state)
            return problem
        }
    }

    /// Runs after every earlier operation, so an older list never replaces a
    /// newer one here or in the runner.
    private func serially<Value: Sendable>(_ operation: @escaping @MainActor () async -> Value) async -> Value {
        let earlier = lastOperation
        let task = Task { @MainActor in
            await earlier?.value
            return await operation()
        }
        lastOperation = Task { _ = await task.value }
        return await task.value
    }

    /// Shows and runs only what the file holds.
    private func take(_ new: CheckStore.State) async {
        guard !isStopped else { return }
        state = new
        let checks = checks
        lastRuns = lastRuns.filter { checks.contains($0.value.check) }
        failures.keep(checks)
        failuresWereCounted()
        let start = now()
        var next: [CheckDefinition: ContinuousClock.Instant] = [:]
        for check in checks {
            guard let schedule = check.schedule else { continue }
            next[check] = due[check] ?? start.advanced(by: .seconds(schedule.rawValue * 60))
        }
        due = next
        await runner.use(checks)
        if !isStopped { setTimer() }
    }

    // MARK: Runs

    func run(_ check: CheckDefinition) async {
        running[check.id, default: 0] += 1
        ended(check, await runner.run(check))
    }

    func runAll() async {
        let checks = checks
        for check in checks { running[check.id, default: 0] += 1 }
        for await (check, outcome) in await runner.runAll(checks) { ended(check, outcome) }
    }

    /// A number for one test run of the form, higher than every earlier one.
    func newTrial() -> UInt64 {
        lastTrial += 1
        return lastTrial
    }

    /// Runs what the form holds, without saving it.
    func tryOut(_ draft: CheckDefinition, trial: UInt64) async -> CheckResult? {
        if case .finished(let result) = await runner.tryOut(draft, trial: trial) { return result }
        return nil
    }

    func endTrial(_ trial: UInt64) async {
        await runner.endTrial(trial)
    }

    private func ended(_ check: CheckDefinition, _ outcome: CheckRunOutcome) {
        let left = (running[check.id] ?? 1) - 1
        running[check.id] = left > 0 ? left : nil
        if case .finished(let result) = outcome { show(result, of: check) }
    }

    /// Results can arrive late: only the newest one of the saved version shows.
    func show(_ result: CheckResult, of check: CheckDefinition) {
        guard checks.contains(check), result.number > lastRuns[check.id]?.result.number ?? 0 else { return }
        lastRuns[check.id] = LastRun(check: check, result: result)
    }

    // MARK: Schedule

    /// Waits for the check that is due next. After the Mac slept, a check that
    /// missed several times runs once.
    private func setTimer() {
        timer?.cancel()
        guard let first = due.values.min() else { return timer = nil }
        timer = Task { [weak self, sleep] in
            guard (try? await sleep(first)) != nil, !Task.isCancelled else { return }
            self?.runDue()
        }
    }

    private func runDue() {
        let now = now()
        var round: [CheckDefinition] = []
        for check in checks {
            guard let schedule = check.schedule, let time = due[check], time <= now else { continue }
            due[check] = now.advanced(by: .seconds(schedule.rawValue * 60))
            round.append(check)
        }
        guard !isStopped else { return }
        if !round.isEmpty { run(round: round) }
        setTimer()
    }

    /// Shows each result at once, and counts them together when all are there:
    /// several checks that fail at the same time are one piece of news.
    private func run(round checks: [CheckDefinition]) {
        for check in checks { running[check.id, default: 0] += 1 }
        let (earlierRequest, earlierRound) = (lastRequest, lastRound)
        let request = Task { [runner] in
            _ = await earlierRequest?.value
            return await runner.runAll(checks)
        }
        lastRequest = request
        lastRound = Task {
            var results: [(check: CheckDefinition, result: CheckResult)] = []
            for await (check, outcome) in await request.value {
                ended(check, outcome)
                if case .finished(let result) = outcome { results.append((check, result)) }
            }
            await earlierRound?.value
            // A check that was changed or deleted meanwhile does not count.
            for (check, result) in results where self.checks.contains(check) { failures.count(result, of: check) }
            failuresWereCounted()
        }
    }

    // MARK: Notifications

    /// The failures to notify about.
    var failuresToNotify: Set<CheckFailure> {
        Set(checks.compactMap { $0.notifiesWhenFailing ? failing[$0.id] : nil })
    }

    /// The failures whose row the user has in full view.
    var failuresInSight: Set<CheckFailure> { Set(rows.allObjects.compactMap { $0.shown.flatMap(failure(drawnAs:)) }) }

    /// The failure a row in sight tells about: it has to have drawn the newest
    /// result, and that one failed.
    func failure(drawnAs run: LastRun) -> CheckFailure? {
        guard run.result.verdict == .failed, lastRuns[run.check.id] == run else { return nil }
        return failing[run.check.id]
    }
}

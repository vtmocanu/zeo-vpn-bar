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
    /// The VPNs' tunnels as last told; a missing one is not connected.
    private var tunnels: [ProfileID: TunnelState] = [:]
    /// Checks that a usable tunnel could not carry at their last run.
    private var skips: [CheckDefinition: Skip] = [:]
    /// Checks with a run that was asked for here or by the schedule.
    private(set) var running: [CheckID: Int] = [:]
    /// How it was when the first of the requests in ``running`` was made. All
    /// of them can share one run, also one that began before a sleep.
    @ObservationIgnored private var began: [CheckID: Calm] = [:]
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
    /// Call where a change of a tunnel is known first, with whether it broke.
    /// The number belongs to what the change then says; see ``use(_:for:breaks:)``.
    @ObservationIgnored let noteTunnel: @Sendable (_ profile: ProfileID, _ isBroken: Bool) -> UInt64
    /// When each scheduled check runs next.
    @ObservationIgnored private var due: [CheckDefinition: ContinuousClock.Instant] = [:]
    /// The last operation on the list; they run one after the other.
    @ObservationIgnored private var lastOperation: Task<Void, Never>?
    @ObservationIgnored private var isStopped = false
    @ObservationIgnored private var lastTrial: UInt64 = 0
    @ObservationIgnored private var timer: Task<Void, Never>?
    /// The runner hears of the tunnels in this order. A VPN's run waits for it,
    /// so it never starts in a state that the runner does not know yet.
    @ObservationIgnored private var lastTunnel: Task<Void, Never>?
    /// The VPNs' rounds, one VPN at a time, so that a round of this Mac waits
    /// for one of them at most.
    @ObservationIgnored private var tunnelRounds: [TunnelRound] = []
    @ObservationIgnored private var tunnelRound: Task<Void, Never>?
    /// The scheduled rounds of this Mac are handed to the runner, and counted,
    /// one after the other.
    @ObservationIgnored private var lastRequest: Task<AsyncStream<(check: CheckDefinition, outcome: CheckRunOutcome)>?, Never>?
    @ObservationIgnored private var lastRound: Task<Void, Never>?
    /// The clock and the wait; tests replace them before ``start()``.
    @ObservationIgnored var now: @MainActor () -> ContinuousClock.Instant = { .now }
    @ObservationIgnored var sleep: @Sendable (ContinuousClock.Instant) async throws -> Void = {
        try await Task.sleep(until: $0, clock: .continuous)
    }
    /// Another number after every loss of the network; nil without one. A check
    /// that failed then says nothing about what it checks.
    @ObservationIgnored var networkPeriod: @MainActor () -> UInt64? = { 0 }
    /// Whether the Mac slept since the last call; tests replace it.
    @ObservationIgnored var didSleep: @MainActor () -> Bool
    /// How often a sleep was noticed.
    @ObservationIgnored private var sleeps = 0
    /// What a VPN is called now, for a check that is skipped because of it.
    @ObservationIgnored var vpnName: @MainActor (ProfileID) -> String? = { _ in nil }
    /// Scheduled runs wait until then after a sleep.
    @ObservationIgnored private var quietUntil: ContinuousClock.Instant?

    /// The same value before and after a run: nothing disturbed it.
    private struct Calm: Equatable {
        let sleeps: Int
        let network: UInt64
    }

    private struct Skip {
        let reason: CheckSkip
        let number: UInt64
    }

    init(store: CheckStore, runner: CheckRunner) {
        self.store = store
        self.runner = runner
        noteTunnel = { [runner] in $1 ? runner.endPeriod(of: $0) : runner.breaks(of: $0) }
        let watch = SleepWatch()
        didSleep = { watch.didSleep() }
    }

    /// The checks of this Mac and of every VPN.
    var checks: [CheckDefinition] {
        if case .ready(let checks, _)? = state { return checks }
        return []
    }

    /// Kept in the file as they are; only a newer version can run them.
    private var newerChecks: [NewerCheck] {
        if case .ready(_, let newer)? = state { return newer }
        return []
    }

    func newerCount(of scope: CheckDefinition.Scope) -> Int { newerChecks.count { $0.scope == scope } }

    func checks(of scope: CheckDefinition.Scope) -> [CheckDefinition] { checks.filter { $0.scope == scope } }

    /// Why a VPN's check has no result now. Nil for a check that ran, or that
    /// can run and did not yet.
    func skip(of check: CheckDefinition) -> CheckSkip? {
        guard let profile = check.scope.profile else { return nil }
        if case .unavailable(let reason) = tunnel(of: profile) { return reason }
        return skips[check]?.reason
    }

    private func tunnel(of profile: ProfileID) -> TunnelState { tunnels[profile] ?? .unavailable(.notConnected) }

    /// The usable period of a VPN's tunnel; nil for this Mac.
    func period(of scope: CheckDefinition.Scope) -> TunnelPath.Period? {
        if let profile = scope.profile, case .usable(let path) = tunnel(of: profile) { return path.period }
        return nil
    }

    private func path(for check: CheckDefinition) -> TunnelPath? {
        if let profile = check.scope.profile, case .usable(let path) = tunnel(of: profile) { return path }
        return nil
    }

    /// The checks whose last result is failed, runs by hand included. Unlike
    /// ``failing``, one result is enough, and the next pass ends it.
    var failedChecks: Set<CheckID> { Set(lastRuns.filter { $0.value.result.verdict == .failed }.keys) }

    func canAdd(to scope: CheckDefinition.Scope) -> Bool {
        guard case .ready? = state else { return false }
        return limit(reachedBy: scope) == nil
    }

    /// The limit that keeps another check out, in words.
    func limit(reachedBy scope: CheckDefinition.Scope) -> String? {
        let newer = newerCount(of: scope)
        if checks(of: scope).count + newer >= CheckStore.maximumChecks {
            return "The list is full: at most \(CheckStore.maximumChecks) checks." + Self.including(newer)
        }
        let allNewer = newerChecks.count { $0.scope != .thisMac }
        guard scope != .thisMac, checks.count(where: { $0.scope != .thisMac }) + allNewer >= CheckStore.maximumProfileChecks else { return nil }
        return "Your VPNs have \(CheckStore.maximumProfileChecks) checks together, which is the most." + Self.including(allNewer)
    }

    private static func including(_ newer: Int) -> String {
        newer == 0 ? "" : " That includes \(newer) that \(newer == 1 ? "needs" : "need") a newer version of Zeo."
    }

    /// Nil without any.
    func newerNote(of scope: CheckDefinition.Scope) -> String? {
        switch newerCount(of: scope) {
        case 0: nil
        case 1: "1 check was made with a newer version of Zeo. This version does not run it, and keeps it as it is."
        case let count: "\(count) checks were made with a newer version of Zeo. This version does not run them, and keeps them as they are."
        }
    }

    /// Why the checks of `vpns`, which need a newer version, have no row. Nil
    /// without any.
    func note(ofNewerVPNs vpns: Set<ProfileID>) -> String? {
        let theirs = (checks.map(\.scope) + newerChecks.map(\.scope)).compactMap(\.profile).filter(vpns.contains)
        guard !theirs.isEmpty else { return nil }
        return (theirs.count == 1 ? "1 check belongs to " : "\(theirs.count) checks belong to ")
            + (Set(theirs).count == 1 ? "a VPN that needs" : "VPNs that need") + " a newer version of Zeo. "
            + (theirs.count == 1 ? "It is kept and does not run." : "They are kept and do not run.")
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
        tunnelRounds = []
        await lastTunnel?.value
        await runner.stop()
        await lastRound?.value
        await tunnelRound?.value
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

    /// Removes the checks of VPNs that do not exist any more.
    func removeChecks(of profiles: Set<ProfileID>) async {
        // The file can have more than the list here, from another copy of the app.
        guard !profiles.isEmpty else { return }
        _ = await write { try await $0.removeChecks(of: profiles) }
    }

    /// The VPNs that have checks, also those with only a newer version's.
    var profiles: Set<ProfileID> {
        Set((checks.map(\.scope) + newerChecks.map(\.scope)).compactMap(\.profile))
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
        await write { try await $0.update(edit) }
    }

    private func write(_ operation: @escaping @Sendable (CheckStore) async throws -> Void) async -> Problem? {
        guard !isStopped else { return .notSaved }
        return await serially {
            var problem: Problem?
            do {
                try await operation(self.store)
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
        // By version: a changed check was not skipped yet.
        skips = skips.filter { checks.contains($0.key) }
        failures.keep(checks)
        failuresWereCounted()
        let start = now()
        var next: [CheckDefinition: ContinuousClock.Instant] = [:]
        for check in checks {
            guard check.schedule != nil, canRun(check) else { continue }
            next[check] = due[check] ?? start.advanced(by: check.interval)
        }
        due = next
        await runner.use(checks)
        if !isStopped { setTimer() }
    }

    // MARK: Tunnels

    /// Takes the state of a VPN's tunnel. Everything about its checks is up to
    /// date when this returns; the runner hears of it right after. After every
    /// break the path has to be a new one, also for the same interface.
    ///
    /// When a period begins, the checks with a schedule run once. That run shows
    /// its result but does not count towards a failure to notify about: names
    /// and routes can need a moment.
    func use(_ state: TunnelState, for profile: ProfileID, breaks: UInt64 = 0) {
        guard !isStopped, tunnel(of: profile) != state else { return }
        tunnels[profile] = state
        let checks = checks(of: .profile(profile))
        // Nothing of the earlier period holds any more, also in a new one.
        for check in checks { forget(check) }
        failuresWereCounted()
        let earlier = lastTunnel
        lastTunnel = Task { [runner] in
            await earlier?.value
            await runner.use(state, for: profile, breaks: breaks)
        }
        if case .usable(let path) = state {
            let start = now()
            let scheduled = checks.filter { $0.schedule != nil }
            for check in scheduled { due[check] = start.advanced(by: check.interval) }
            if !scheduled.isEmpty { add(TunnelRound(path: path, checks: scheduled, counted: [])) }
        }
        setTimer()
    }

    /// The check has no result, no count and no next run.
    private func forget(_ check: CheckDefinition) {
        lastRuns[check.id] = nil
        skips[check] = nil
        due[check] = nil
        failures.forget(check.id)
    }

    /// A run of an ended period is on its way out and does not show.
    func isRunning(_ check: CheckDefinition) -> Bool { running[check.id] != nil && canRun(check) }

    private func canRun(_ check: CheckDefinition) -> Bool { check.scope == .thisMac || path(for: check) != nil }

    // MARK: Runs

    func run(_ check: CheckDefinition) async {
        let period = period(of: check.scope)
        guard canRun(check) else { return }
        willRun(check)
        if check.scope != .thisMac { await lastTunnel?.value }
        ended(check, await runner.run(check, in: period), askedIn: period)
    }

    /// Runs them all, this Mac's first.
    func runAll() async {
        let checks = checks(of: .thisMac) + checks.filter { $0.scope != .thisMac && canRun($0) }
        var periods: [ProfileID: TunnelPath.Period] = [:]
        for profile in profiles { periods[profile] = period(of: .profile(profile)) }
        for check in checks { willRun(check) }
        await lastTunnel?.value
        for await (check, outcome) in await runner.runAll(checks, in: periods) {
            ended(check, outcome, askedIn: check.scope.profile.flatMap { periods[$0] })
        }
    }

    /// A number for one test run of the form, higher than every earlier one.
    func newTrial() -> UInt64 {
        lastTrial += 1
        return lastTrial
    }

    /// Runs what the form holds, without saving it.
    func tryOut(_ draft: CheckDefinition, trial: UInt64) async -> CheckRunOutcome {
        guard let profile = draft.scope.profile else { return await runner.tryOut(draft, trial: trial) }
        guard case .usable(let path) = tunnel(of: profile) else {
            return .skipped(skip(of: draft) ?? .notReady, number: 0)
        }
        await lastTunnel?.value
        let outcome = await runner.tryOut(draft, trial: trial, in: path.period)
        // What it saw holds only while the period lasts.
        return period(of: draft.scope) == path.period && runner.isCurrent(path, of: profile) ? outcome : .skipped(skip(of: draft) ?? .notReady, number: 0)
    }

    func endTrial(_ trial: UInt64) async {
        await runner.endTrial(trial)
    }

    /// `period` is the one the run was asked for in, for a VPN's check.
    func ended(_ check: CheckDefinition, _ outcome: CheckRunOutcome, askedIn period: TunnelPath.Period? = nil) {
        let left = (running[check.id] ?? 1) - 1
        running[check.id] = left > 0 ? left : nil
        if left <= 0 { began[check.id] = nil }
        switch outcome {
        case .finished(let result): show(result, of: check)
        case .skipped(let reason, let number):
            // One of an earlier period says nothing about this one.
            guard checks.contains(check), let period, path(for: check)?.period == period else { return }
            // A later result stays on the row, but it does not count by itself.
            if isNewest(number, of: check) {
                lastRuns[check.id] = nil
                skips[check] = Skip(reason: reason, number: number)
            }
            // Skipped is never failing.
            let wasFailing = failing[check.id] != nil
            failures.skip(check, number: number)
            if wasFailing { failuresWereCounted() }
        case .busy, .cancelled: break
        }
    }

    /// Results can arrive late: only the newest one of the saved version shows,
    /// and a VPN's only while the tunnel it came through can be used.
    func show(_ result: CheckResult, of check: CheckDefinition) {
        guard isCurrent(result, of: check), isNewest(result.number, of: check) else { return }
        lastRuns[check.id] = LastRun(check: check, result: result)
        skips[check] = nil
    }

    private func isNewest(_ number: UInt64, of check: CheckDefinition) -> Bool {
        number > max(lastRuns[check.id]?.result.number ?? 0, skips[check]?.number ?? 0)
    }

    private func isCurrent(_ result: CheckResult, of check: CheckDefinition) -> Bool {
        guard checks.contains(check) else { return false }
        guard let profile = check.scope.profile else { return true }
        // The runner knows of a break before the state here changes.
        guard let path = path(for: check), result.period == path.period else { return false }
        return runner.isCurrent(path, of: profile)
    }

    // MARK: Schedule

    private func willRun(_ check: CheckDefinition) {
        if running[check.id] == nil { began[check.id] = undisturbed() }
        running[check.id, default: 0] += 1
    }

    /// Whether nothing disturbed the check's run. Ask before ``ended(_:_:askedIn:)``.
    private func wasUndisturbed(_ check: CheckDefinition) -> Bool {
        let now = undisturbed()
        return now != nil && began[check.id] == now
    }

    /// Notices a sleep. Nil shortly after one and without a network. A result
    /// counts only when the value is the same before and after its run.
    private func undisturbed() -> Calm? {
        if didSleep() {
            sleeps += 1
            quietUntil = now().advanced(by: HealthMonitor.quietAfterWake)
        }
        if let until = quietUntil, now() >= until { quietUntil = nil }
        guard quietUntil == nil, let network = networkPeriod() else { return nil }
        return Calm(sleeps: sleeps, network: network)
    }

    /// Whether the Mac woke only now: the checks then wait for their next run.
    /// Call right before the runner gets them, since they can have waited. A
    /// round that it has already goes on, and its results do not count.
    private func postpone(_ checks: [CheckDefinition]) -> Bool {
        _ = undisturbed()
        guard !isStopped, let quietUntil else { return false }
        for check in checks where due[check] != nil { due[check] = quietUntil }
        setTimer()
        return true
    }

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
        guard !isStopped else { return }
        let now = now()
        _ = undisturbed()
        if let quietUntil {
            // The network comes back a moment after the Mac. What is due waits,
            // and does not run at all in a wake that is shorter than that.
            for (check, time) in due where time < quietUntil { due[check] = quietUntil }
            return setTimer()
        }
        var round: [CheckDefinition] = []
        for check in checks {
            guard let time = due[check], time <= now else { continue }
            due[check] = now.advanced(by: check.interval)
            round.append(check)
        }
        let own = round.filter { $0.scope == .thisMac }
        if !own.isEmpty { run(round: own) }
        for (path, checks) in Dictionary(grouping: round, by: path(for:)) {
            if let path { add(TunnelRound(path: path, checks: checks, counted: Set(checks))) }
        }
        setTimer()
    }

    /// Shows each result at once, and counts them together when all are there:
    /// several checks that fail at the same time are one piece of news.
    private func run(round checks: [CheckDefinition]) {
        for check in checks { willRun(check) }
        let (earlierRequest, earlierRound) = (lastRequest, lastRound)
        let request = Task { [runner] () -> AsyncStream<(check: CheckDefinition, outcome: CheckRunOutcome)>? in
            _ = await earlierRequest?.value
            return postpone(checks) ? nil : await runner.runAll(checks)
        }
        lastRequest = request
        lastRound = Task {
            guard let outcomes = await request.value else {
                for check in checks { ended(check, .cancelled) }
                await earlierRound?.value
                return
            }
            var results: [(check: CheckDefinition, result: CheckResult)] = []
            for await (check, outcome) in outcomes {
                if case .finished(let result) = outcome, wasUndisturbed(check) { results.append((check, result)) }
                ended(check, outcome)
            }
            await earlierRound?.value
            count(results)
        }
    }

    /// A check that was changed or deleted meanwhile does not count, and
    /// neither does a VPN's whose tunnel broke.
    private func count(_ results: [(check: CheckDefinition, result: CheckResult)]) {
        for (check, result) in results where isCurrent(result, of: check) { failures.count(result, of: check) }
        failuresWereCounted()
    }

    /// Scheduled runs of one VPN's checks, in one period of its tunnel.
    private struct TunnelRound {
        let path: TunnelPath
        let checks: [CheckDefinition]
        /// Those whose results count towards a failure to notify about.
        var counted: Set<CheckDefinition>
    }

    /// The VPNs take turns in the order in which they were due. Slow rounds can
    /// last longer than an interval: a check that still waits is not added again,
    /// but its one run then counts if either of the two would have.
    private func add(_ round: TunnelRound) {
        guard !isStopped else { return }
        var new = round.checks
        for index in tunnelRounds.indices where tunnelRounds[index].path == round.path {
            let waiting = tunnelRounds[index].checks
            tunnelRounds[index].counted.formUnion(round.counted.intersection(waiting))
            new.removeAll(where: waiting.contains)
        }
        guard !new.isEmpty else { return }
        tunnelRounds.append(TunnelRound(path: round.path, checks: new, counted: round.counted.intersection(new)))
        guard tunnelRound == nil else { return }
        tunnelRound = Task {
            while !tunnelRounds.isEmpty {
                // A round of this Mac that is due goes to the runner first,
                // also when the timer did not get to it yet.
                runDue()
                _ = await lastRequest?.value
                // ``stop()`` can have emptied the list meanwhile.
                guard !tunnelRounds.isEmpty else { break }
                await run(tunnelRounds.removeFirst())
            }
            tunnelRound = nil
        }
    }

    private func run(_ round: TunnelRound) async {
        // The tunnel can have ended, and a check changed, while it waited.
        let checks = round.checks.filter { path(for: $0) == round.path && self.checks.contains($0) }
        guard !checks.isEmpty else { return }
        for check in checks { willRun(check) }
        await lastTunnel?.value
        guard !isStopped, !postpone(checks) else {
            for check in checks { ended(check, .cancelled) }
            return
        }
        let periods = Dictionary(uniqueKeysWithValues: Set(checks.compactMap(\.scope.profile)).map { ($0, round.path.period) })
        var results: [(check: CheckDefinition, result: CheckResult)] = []
        for await (check, outcome) in await runner.runAll(checks, in: periods) {
            if case .finished(let result) = outcome, wasUndisturbed(check) { results.append((check, result)) }
            ended(check, outcome, askedIn: round.path.period)
        }
        count(results.filter { round.counted.contains($0.check) })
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

/// Compares both clocks with those of the last call.
@MainActor
private final class SleepWatch {
    private var last = ReconnectClockReading.current()

    func didSleep() -> Bool {
        let now = ReconnectClockReading.current()
        defer { last = now }
        return last.slept(until: now)
    }
}

extension CheckDefinition.Scope {
    /// The VPN; nil for this Mac.
    var profile: ProfileID? {
        if case .profile(let profile) = self { return profile }
        return nil
    }
}

private extension CheckDefinition {
    /// Between two scheduled runs.
    var interval: Duration { .seconds((schedule?.rawValue ?? 0) * 60) }
}

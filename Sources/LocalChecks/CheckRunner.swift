import Dispatch
import struct Foundation.Date
import VPNCore

/// What one run of one saved version of a check saw.
public struct CheckResult: Equatable, Sendable {
    public let id: CheckID
    public let revision: CheckRevision
    public let observation: CheckObservation
    /// Nil when the check expects nothing.
    public let verdict: CheckVerdict?
    public let elapsed: Duration
    /// When the run ended, and its place among all that ended. The runner sets
    /// both, because results can reach their readers in another order.
    public internal(set) var ended = Date.distantPast
    public internal(set) var number: UInt64 = 0
    /// The usable period of the tunnel in which a VPN's check ran; nil for a
    /// check of this Mac. A result of an earlier period says nothing any more.
    public internal(set) var period: TunnelPath.Period?
}

public enum CheckRunOutcome: Equatable, Sendable {
    case finished(CheckResult)
    /// Too many requests wait for this check already.
    case busy
    /// The check was changed or removed; there is no result.
    case cancelled
    /// A VPN's check that could not use its tunnel, or not until the end.
    /// The number is its place among the results; see ``CheckResult/number``.
    case skipped(CheckSkip, number: UInt64)

    public var skip: CheckSkip? {
        if case .skipped(let reason, _) = self { return reason }
        return nil
    }
}

/// Runs the saved checks, a bounded number at a time. It knows which version of
/// each check is the saved one: only that version runs, and a run of another
/// one gives no result, however it ends. What waits is bounded by the list and
/// one draft, because each has at most one run waiting.
///
/// A VPN's check runs only inside one usable period of its tunnel. The caller
/// says when a period begins and ends; without one, the check is skipped.
public actor CheckRunner {
    public static let maximumChecks = 64
    static let maximumActive = 4
    /// Requests that may wait for one run.
    static let maximumWaiters = 16
    /// Addresses of one name that a run tries.
    static let maximumCandidates = 8

    private typealias Waiter = @Sendable (CheckRunOutcome) -> Void

    private struct Run {
        let token: UInt64
        let check: CheckDefinition
        let isDraft: Bool
        /// Nil for a check of this Mac.
        let path: TunnelPath?
        var waiters: [Waiter]
        var isCancelled = false
        var task: Task<Void, Never>?

        func answer(_ outcome: CheckRunOutcome) {
            for waiter in waiters { waiter(outcome) }
        }
    }

    private let transport: any CheckTransport
    private let tunnels = TunnelStates()
    private let tunnelSockets: @Sendable (TunnelBinding) -> any CheckSockets
    /// Nil where no real tunnel is used: the tunnel then has every address.
    private let route: (@Sendable (IPAddressLiteral) async -> SystemRoute)?
    private let clock: any Clock<Duration>
    private let date: @Sendable () -> Date
    private var isStopped = false
    private var lastEnded: UInt64 = 0
    private var saved: [CheckDefinition] = []
    /// What the open form is trying, under an ID of its own.
    private var draft: CheckDefinition?
    /// The latest trial that was started or ended.
    private var lastTrial: UInt64 = 0
    private var lastToken: UInt64 = 0
    private var queued: [Run] = []
    /// Until the transport has returned, also after a cancellation.
    private var active: [Run] = []

    public init() {
        self.init(clock: ContinuousClock())
    }

    /// The app's runner; a test gives it a clock that a busy Mac cannot run down.
    init(clock: any Clock<Duration>) {
        self.init(transport: SystemCheckTransport(), route: RouteQuestion.ask, clock: clock)
    }

    init(
        transport: any CheckTransport, tunnelSockets: @escaping @Sendable (TunnelBinding) -> any CheckSockets = { TunnelSockets(binding: $0) },
        route: (@Sendable (IPAddressLiteral) async -> SystemRoute)? = nil, clock: any Clock<Duration>, date: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.transport = transport
        self.tunnelSockets = tunnelSockets
        self.route = route
        self.clock = clock
        self.date = date
    }

    // MARK: Requests

    /// Takes the list as it was saved. Runs of a check that was changed or
    /// removed are cancelled. A list that is too long or has an ID twice is not
    /// taken at all.
    public func use(_ checks: [CheckDefinition]) {
        guard !isStopped else { return }
        let isValid = checks.count <= Self.maximumChecks && Set(checks.map(\.id)).count == checks.count
        saved = isValid ? checks : []
        cancelOutdated()
    }

    /// Takes the state of a VPN's tunnel. Whoever waits for a run of an earlier
    /// period hears at once that it was skipped, and its sockets are closed.
    /// `breaks` is the number that went with what the state was read from; a
    /// usable state from before the last break is not taken.
    public func use(_ state: TunnelState, for profile: ProfileID, breaks: UInt64 = 0) {
        tunnels.set(state, for: profile, breaks: breaks)
        cancelEnded(of: profile)
    }

    /// Ends the current period from wherever a break is known first, without
    /// waiting: no socket is used after this returns. ``use(_:for:breaks:)``
    /// begins the next one. Returns the number of breaks so far.
    public nonisolated func endPeriod(of profile: ProfileID) -> UInt64 {
        let end = tunnels.endPeriod(of: profile)
        if end.wasUsable { Task { await cancelEnded(of: profile) } }
        return end.breaks
    }

    public nonisolated func breaks(of profile: ProfileID) -> UInt64 { tunnels.breaks(of: profile) }

    /// Whether this is the tunnel's period now, with the breaks known so far.
    /// Ask before a result is taken: its period can have ended after the run.
    public nonisolated func isCurrent(_ path: TunnelPath, of profile: ProfileID) -> Bool { tunnels.path(for: profile) == path }

    /// The period can have ended before the run was cancelled, and the
    /// interface can be gone before the caller says so.
    private func isUsable(_ run: Run) -> Bool {
        guard case .profile(let profile) = run.check.scope else { return true }
        guard let path = run.path else { return false }
        return path.isPresent && isCurrent(path, of: profile)
    }

    private func cancelEnded(of profile: ProfileID) {
        let state = tunnels[profile]
        var (reason, current) = (CheckSkip.notReady, TunnelPath?.none)
        switch state {
        case .usable(let path): current = path
        case .unavailable(let known): reason = known
        }
        let isEnded = { (run: Run) in run.check.scope == .profile(profile) && run.path != current && !run.isCancelled }
        guard (active + queued).contains(where: isEnded) else { return }
        cancel(skipped(reason), where: isEnded)
        startNext()
    }

    private func skipped(_ reason: CheckSkip) -> CheckRunOutcome {
        lastEnded += 1
        return .skipped(reason, number: lastEnded)
    }

    /// Runs a saved check, or joins its run. A request for anything but the
    /// saved version, such as one that was delayed, changes nothing. With a
    /// `period`, a VPN's check runs in that one or is skipped.
    public func run(_ check: CheckDefinition, in period: TunnelPath.Period? = nil) async -> CheckRunOutcome {
        await withCheckedContinuation { continuation in
            guard saved.contains(check) else { return continuation.resume(returning: .cancelled) }
            request(check, in: period) { continuation.resume(returning: $0) }
        }
    }

    /// Runs these checks, or joins their runs, in this order as places become
    /// free. Each outcome comes as soon as it is there. As in ``run(_:in:)``, one
    /// that is not the saved version is only answered.
    public func runAll(
        _ checks: [CheckDefinition], in periods: [ProfileID: TunnelPath.Period] = [:]
    ) -> AsyncStream<(check: CheckDefinition, outcome: CheckRunOutcome)> {
        let (stream, continuation) = AsyncStream.makeStream(of: (check: CheckDefinition, outcome: CheckRunOutcome).self)
        let group = DispatchGroup()
        for check in checks {
            guard saved.contains(check) else {
                continuation.yield((check, .cancelled))
                continue
            }
            group.enter()
            var period: TunnelPath.Period?
            if case .profile(let profile) = check.scope { period = periods[profile] }
            request(check, in: period) { outcome in
                continuation.yield((check, outcome))
                group.leave()
            }
        }
        group.notify(queue: .global()) { continuation.finish() }
        return stream
    }

    /// Runs a check that is not saved, before the ones that wait. There is one
    /// at a time: a later trial, or the end of this one, cancels it. Trials are
    /// numbered upwards by the caller, so a request or an end that was delayed
    /// cannot touch a later trial, and none starts after its own end.
    public func tryOut(_ check: CheckDefinition, trial: UInt64, in period: TunnelPath.Period? = nil) async -> CheckRunOutcome {
        // An ID that no saved check has, so neither run can be the other's.
        guard trial > lastTrial, let copy = try? CheckDefinition(kind: check.kind, timeout: check.timeout, scope: check.scope) else { return .cancelled }
        lastTrial = trial
        draft = copy
        cancelOutdated()
        return await withCheckedContinuation { continuation in
            request(copy, isDraft: true, in: period) { continuation.resume(returning: $0) }
        }
    }

    /// For a form that was changed or closed.
    public func endTrial(_ trial: UInt64) {
        guard trial >= lastTrial else { return }
        lastTrial = trial
        draft = nil
        cancelOutdated()
    }

    /// Cancels every run and trial, for good, and returns when the transport has
    /// ended them.
    public func stop() async {
        isStopped = true
        saved = []
        endTrial(.max)
        for task in active.compactMap(\.task) { await task.value }
    }

    // MARK: Queue

    /// Runs that hold a place, and runs that wait for one.
    var load: (active: Int, queued: Int) { (active.count, queued.count) }

    /// Requests that wait for a check's result.
    func waiting(for id: CheckID) -> Int {
        (active + queued).filter { $0.check.id == id }.reduce(0) { $0 + $1.waiters.count }
    }

    private func request(_ check: CheckDefinition, isDraft: Bool = false, in period: TunnelPath.Period? = nil, waiter: @escaping Waiter) {
        var path: TunnelPath?
        if case .profile(let profile) = check.scope {
            switch tunnels[profile] {
            case .usable(let current):
                guard period == nil || period == current.period else { return waiter(skipped(.notReady)) }
                path = current
            case .unavailable(let reason): return waiter(skipped(reason))
            }
        }
        if let index = active.firstIndex(where: { $0.check == check && !$0.isCancelled }) {
            Self.join(&active[index], waiter)
        } else if let index = queued.firstIndex(where: { $0.check == check }) {
            Self.join(&queued[index], waiter)
        } else {
            lastToken += 1
            queued.insert(Run(token: lastToken, check: check, isDraft: isDraft, path: path, waiters: [waiter]), at: isDraft ? 0 : queued.count)
            startNext()
        }
    }

    private static func join(_ run: inout Run, _ waiter: @escaping Waiter) {
        if run.waiters.count < maximumWaiters { run.waiters.append(waiter) } else { waiter(.busy) }
    }

    /// Starts what waits, in order, one run per check and one draft at a time.
    private func startNext() {
        while active.count < Self.maximumActive,
              let index = queued.firstIndex(where: { run in !active.contains { $0.check.id == run.check.id || $0.isDraft && run.isDraft } }) {
            var run = queued.remove(at: index)
            let (token, check, clock) = (run.token, run.check, clock)
            if case .profile(let profile) = check.scope {
                guard let path = run.path else {
                    run.answer(skipped(.notReady))
                    continue
                }
                let sockets = tunnelSockets(TunnelBinding(path: path) { [tunnels] in tunnels.whileCurrent(path, of: profile, $0) })
                let compared = way(through: path, of: profile)
                run.task = Task { [weak self] in
                    let end = await CheckRun.end(of: check, sockets: sockets, clock: clock, isLeftOut: { path.leavesOut($0) }, way: compared)
                    await self?.ended(token, end)
                }
            } else {
                run.task = Task { [weak self, transport] in
                    let result = await CheckRun.result(of: check, transport: transport, clock: clock)
                    await self?.ended(token, .result(result))
                }
            }
            active.append(run)
        }
    }

    /// Compares the system's way to an address with this tunnel.
    private func way(through path: TunnelPath, of profile: ProfileID) -> @Sendable (IPAddressLiteral) async -> CheckRun.Way {
        { [route, tunnels] address in
            guard let route else { return .tunnel }
            switch await route(address) {
            case .interface(path.interfaceIndex): return .tunnel
            case .interface(let index): return .elsewhere(tunnels.owner(ofInterface: index, besides: profile))
            case .none: return .none
            case .unknown: return .unknown
            }
        }
    }

    /// Only the run with this token ends here: another one of the same check
    /// may be waiting already.
    private func ended(_ token: UInt64, _ end: CheckRun.End) {
        guard let index = active.firstIndex(where: { $0.token == token }) else { return }
        let run = active.remove(at: index)
        if !run.isCancelled {
            switch end {
            case .result(var result):
                guard isUsable(run) else {
                    run.answer(skipped(.notReady))
                    break
                }
                lastEnded += 1
                (result.ended, result.number, result.period) = (date(), lastEnded, run.path?.period)
                run.answer(.finished(result))
            case .skipped(let reason):
                run.answer(skipped(isUsable(run) ? reason : .notReady))
            }
        }
        startNext()
    }

    private func cancelOutdated() {
        cancel(.cancelled) { [saved, draft] run in run.check != draft && !saved.contains(run.check) }
    }

    /// Whoever waits hears at once; the place stays taken until the transport
    /// has returned.
    private func cancel(_ outcome: CheckRunOutcome, where isOutdated: (Run) -> Bool) {
        for run in queued where isOutdated(run) { run.answer(outcome) }
        queued.removeAll(where: isOutdated)
        for index in active.indices where !active[index].isCancelled && isOutdated(active[index]) {
            active[index].isCancelled = true
            active[index].task?.cancel()
            active[index].answer(outcome)
            active[index].waiters = []
        }
    }
}

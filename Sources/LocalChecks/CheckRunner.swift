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
}

public enum CheckRunOutcome: Equatable, Sendable {
    case finished(CheckResult)
    /// Too many requests wait for this check already.
    case busy
    /// The check was changed or removed; there is no result.
    case cancelled
}

/// Runs the saved checks, a bounded number at a time. It knows which version of
/// each check is the saved one: only that version runs, and a run of another
/// one gives no result, however it ends. What waits is bounded by the list and
/// one draft, because each has at most one run waiting.
public actor CheckRunner {
    public static let maximumChecks = 16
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
        var waiters: [Waiter]
        var isCancelled = false
        var task: Task<Void, Never>?

        func answer(_ outcome: CheckRunOutcome) {
            for waiter in waiters { waiter(outcome) }
        }
    }

    private let transport: any CheckTransport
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
        self.init(transport: SystemCheckTransport(), clock: ContinuousClock())
    }

    init(transport: any CheckTransport, clock: any Clock<Duration>, date: @escaping @Sendable () -> Date = { Date() }) {
        self.transport = transport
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

    /// Runs a saved check, or joins its run. A request for anything but the
    /// saved version, such as one that was delayed, changes nothing.
    public func run(_ check: CheckDefinition) async -> CheckRunOutcome {
        await withCheckedContinuation { continuation in
            guard saved.contains(check) else { return continuation.resume(returning: .cancelled) }
            request(check) { continuation.resume(returning: $0) }
        }
    }

    /// Runs these checks, or joins their runs, in this order as places become
    /// free. Each outcome comes as soon as it is there. As in ``run(_:)``, one
    /// that is not the saved version is only answered.
    public func runAll(_ checks: [CheckDefinition]) -> AsyncStream<(check: CheckDefinition, outcome: CheckRunOutcome)> {
        let (stream, continuation) = AsyncStream.makeStream(of: (check: CheckDefinition, outcome: CheckRunOutcome).self)
        let group = DispatchGroup()
        for check in checks {
            guard saved.contains(check) else {
                continuation.yield((check, .cancelled))
                continue
            }
            group.enter()
            request(check) { outcome in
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
    public func tryOut(_ check: CheckDefinition, trial: UInt64) async -> CheckRunOutcome {
        // An ID that no saved check has, so neither run can be the other's.
        guard trial > lastTrial, let copy = try? CheckDefinition(kind: check.kind, timeout: check.timeout) else { return .cancelled }
        lastTrial = trial
        draft = copy
        cancelOutdated()
        return await withCheckedContinuation { continuation in
            request(copy, isDraft: true) { continuation.resume(returning: $0) }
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

    private func request(_ check: CheckDefinition, isDraft: Bool = false, waiter: @escaping Waiter) {
        if let index = active.firstIndex(where: { $0.check == check && !$0.isCancelled }) {
            Self.join(&active[index], waiter)
        } else if let index = queued.firstIndex(where: { $0.check == check }) {
            Self.join(&queued[index], waiter)
        } else {
            lastToken += 1
            queued.insert(Run(token: lastToken, check: check, isDraft: isDraft, waiters: [waiter]), at: isDraft ? 0 : queued.count)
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
            let (token, check, transport, clock) = (run.token, run.check, transport, clock)
            run.task = Task { [weak self] in
                let result = await CheckRun.result(of: check, transport: transport, clock: clock)
                await self?.ended(token, result)
            }
            active.append(run)
        }
    }

    /// Only the run with this token ends here: another one of the same check
    /// may be waiting already.
    private func ended(_ token: UInt64, _ result: CheckResult) {
        guard let index = active.firstIndex(where: { $0.token == token }) else { return }
        let run = active.remove(at: index)
        if !run.isCancelled {
            lastEnded += 1
            var result = result
            (result.ended, result.number) = (date(), lastEnded)
            run.answer(.finished(result))
        }
        startNext()
    }

    /// Whoever waits hears at once; the place stays taken until the transport
    /// has returned.
    private func cancelOutdated() {
        let isCurrent = { [saved, draft] (check: CheckDefinition) in check == draft || saved.contains(check) }
        for run in queued where !isCurrent(run.check) { run.answer(.cancelled) }
        queued.removeAll { !isCurrent($0.check) }
        for index in active.indices where !isCurrent(active[index].check) && !active[index].isCancelled {
            active[index].isCancelled = true
            active[index].task?.cancel()
            active[index].answer(.cancelled)
            active[index].waiters = []
        }
    }
}

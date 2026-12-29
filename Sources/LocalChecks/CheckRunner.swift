import VPNCore

/// What one run of one saved version of a check saw.
public struct CheckResult: Equatable, Sendable {
    public let id: CheckID
    public let revision: CheckRevision
    public let observation: CheckObservation
    /// Nil when the check expects nothing.
    public let verdict: CheckVerdict?
    public let elapsed: Duration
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
/// one gives no result, however it ends. What waits is bounded by the list,
/// because a check has at most one run waiting.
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
        var waiters: [Waiter]
        var isCancelled = false
        var task: Task<Void, Never>?

        func answer(_ outcome: CheckRunOutcome) {
            for waiter in waiters { waiter(outcome) }
        }
    }

    private let transport: any CheckTransport
    private let clock: any Clock<Duration>
    private var saved: [CheckDefinition] = []
    private var lastToken: UInt64 = 0
    private var queued: [Run] = []
    /// Until the transport has returned, also after a cancellation.
    private var active: [Run] = []

    public init() {
        self.init(transport: SystemCheckTransport(), clock: ContinuousClock())
    }

    init(transport: any CheckTransport, clock: any Clock<Duration>) {
        self.transport = transport
        self.clock = clock
    }

    // MARK: Requests

    /// Takes the list as it was saved. Runs of a check that was changed or
    /// removed are cancelled. A list that is too long or has an ID twice is not
    /// taken at all.
    public func use(_ checks: [CheckDefinition]) {
        let isValid = checks.count <= Self.maximumChecks && Set(checks.map(\.id)).count == checks.count
        saved = isValid ? checks : []
        cancelOutdated()
    }

    /// Runs a saved check, or joins its run. A request for another version than
    /// the saved one, such as one that was delayed, changes nothing.
    public func run(_ id: CheckID, revision: CheckRevision) async -> CheckRunOutcome {
        await withCheckedContinuation { continuation in
            guard let check = saved.first(where: { $0.id == id && $0.revision == revision }) else {
                return continuation.resume(returning: .cancelled)
            }
            request(check) { continuation.resume(returning: $0) }
        }
    }

    /// Runs every saved check, or joins its run, in the order of the list as
    /// places become free. The outcomes are in the same order.
    public func runAll() async -> [CheckRunOutcome] {
        // All are requested before the first wait, so nothing gets in between.
        let answers = saved.map { check in
            let (stream, continuation) = AsyncStream.makeStream(of: CheckRunOutcome.self)
            request(check) { outcome in
                continuation.yield(outcome)
                continuation.finish()
            }
            return stream
        }
        var outcomes: [CheckRunOutcome] = []
        for answer in answers {
            for await outcome in answer { outcomes.append(outcome) }
        }
        return outcomes
    }

    // MARK: Queue

    /// Runs that hold a place, and runs that wait for one.
    var load: (active: Int, queued: Int) { (active.count, queued.count) }

    /// Requests that wait for a check's result.
    func waiting(for id: CheckID) -> Int {
        (active + queued).filter { $0.check.id == id }.reduce(0) { $0 + $1.waiters.count }
    }

    private func request(_ check: CheckDefinition, waiter: @escaping Waiter) {
        if let index = active.firstIndex(where: { $0.check == check && !$0.isCancelled }) {
            Self.join(&active[index], waiter)
        } else if let index = queued.firstIndex(where: { $0.check == check }) {
            Self.join(&queued[index], waiter)
        } else {
            lastToken += 1
            queued.append(Run(token: lastToken, check: check, waiters: [waiter]))
            startNext()
        }
    }

    private static func join(_ run: inout Run, _ waiter: @escaping Waiter) {
        if run.waiters.count < maximumWaiters { run.waiters.append(waiter) } else { waiter(.busy) }
    }

    /// Starts what waits, in order, one run per check at a time.
    private func startNext() {
        while active.count < Self.maximumActive,
              let index = queued.firstIndex(where: { run in !active.contains { $0.check.id == run.check.id } }) {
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
        if !run.isCancelled { run.answer(.finished(result)) }
        startNext()
    }

    /// Whoever waits hears at once; the place stays taken until the transport
    /// has returned.
    private func cancelOutdated() {
        for run in queued where !saved.contains(run.check) { run.answer(.cancelled) }
        queued.removeAll { !saved.contains($0.check) }
        for index in active.indices where !saved.contains(active[index].check) && !active[index].isCancelled {
            active[index].isCancelled = true
            active[index].task?.cancel()
            active[index].answer(.cancelled)
            active[index].waiters = []
        }
    }
}

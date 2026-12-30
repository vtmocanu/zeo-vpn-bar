#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import VPNCore
import FixtureDNSRecord

/// What a route-slice attempt's scoped DNS was authorized as, bound once at
/// DNS start (M3 D2c-2). Every later check needs a fresh read of the same
/// owner and run, an equal entry for the same subject, and the initial
/// expiry not yet reached: a replacement record never inherits a
/// publication, and nothing renews it. The expiry is also fixed on the
/// monotonic clock at binding, so a wall-clock rollback at any later point
/// (during prepare, the add, or a driver step) cannot extend it.
struct DNSAuthorization: Equatable, Sendable {
    struct Subject: Equatable, Sendable {
        let profileID: ProfileID
        let endpoint: VPNEndpoint
        let pin: ServerPin
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
    }

    /// What the authorization came from. The two never stand in for each other.
    enum Source: Equatable, Sendable {
        case fixture(owner: FixtureDNSActivation.Owner, entry: FixtureDNSActivation.Entry)
        /// One approval of the user who started the attempt.
        case pilot(grantID: UUID, uid: UInt32)
    }

    let source: Source
    let expiresAt: Int64
    let subject: Subject
    /// `expiresAt` on the monotonic clock, as of binding.
    let expiryInstant: ContinuousClock.Instant
    /// Names the pilot grant adds to the subject's own; a fixture adds none.
    var extraDomains: [DNSDomain] = []

    /// Every name this publication answers for.
    var publishedDomains: [DNSDomain] { subject.domains + extraDomains }

    /// The partners the source declares unused; a pilot grant declares none.
    var unusedPartners: Set<IPAddressLiteral> {
        if case .fixture(_, let entry) = source { entry.unusedPartners } else { [] }
    }

    var isPilot: Bool { if case .pilot = source { true } else { false } }

    static func bind(_ read: FixtureActivationRead, subject: Subject, now: Int64, at instant: ContinuousClock.Instant) -> DNSAuthorization? {
        guard case .active(let activation) = read,
              let entry = activation.authorizing(profileID: subject.profileID, endpoint: subject.endpoint, matchedPin: subject.pin,
                                                 servers: subject.servers, domains: subject.domains, now: now)
        else { return nil }
        return DNSAuthorization(source: .fixture(owner: activation.owner, entry: entry), expiresAt: activation.expiresAt, subject: subject,
                                expiryInstant: instant.advanced(by: .seconds(max(activation.expiresAt - now, 0))))
    }

    /// `uid` is the connecting client's, as the kernel reported it; nil never binds.
    static func bind(_ read: PilotGrantRead, uid: UInt32?, subject: Subject, now: Int64, at instant: ContinuousClock.Instant) -> DNSAuthorization? {
        guard case .active(let grant) = read, now < grant.expiresAt, let uid, let wanted = subject.pilotSubject,
              let extra = grant.extraDomains(for: wanted, uid: uid) else { return nil }
        return DNSAuthorization(source: .pilot(grantID: grant.id, uid: uid), expiresAt: grant.expiresAt, subject: subject,
                                expiryInstant: instant.advanced(by: .seconds(max(grant.expiresAt - now, 0))), extraDomains: extra)
    }

    /// Both clocks must be before the expiry; then a fresh read must match.
    func holds(_ read: FixtureActivationRead, now: Int64, at instant: ContinuousClock.Instant) -> Bool {
        guard case .fixture(let owner, let entry) = source, instant < expiryInstant, now < expiresAt,
              case .active(let activation) = read, activation.owner == owner, activation.expiresAt == expiresAt else { return false }
        return activation.authorizing(profileID: subject.profileID, endpoint: subject.endpoint, matchedPin: subject.pin,
                                      servers: subject.servers, domains: subject.domains, now: now) == entry
    }

    func holds(_ read: PilotGrantRead, now: Int64, at instant: ContinuousClock.Instant) -> Bool {
        guard case .pilot(let grantID, let uid) = source, instant < expiryInstant, now < expiresAt,
              case .active(let grant) = read, grant.id == grantID, grant.expiresAt == expiresAt,
              let wanted = subject.pilotSubject else { return false }
        return grant.extraDomains(for: wanted, uid: uid) == extraDomains
    }

    /// Reads only the source this authorization came from.
    func holds(fixture: () -> FixtureActivationRead, pilot: () -> PilotGrantRead, now: () -> Int64,
               at instant: () -> ContinuousClock.Instant) -> Bool {
        if isPilot {
            let read = pilot()
            return holds(read, now: now(), at: instant())
        }
        let read = fixture()
        return holds(read, now: now(), at: instant())
    }
}

extension DNSAuthorization.Subject {
    /// Nil when it is outside what a pilot grant can name.
    var pilotSubject: DNSPilotSubject? {
        DNSPilotSubject(profileID: profileID, endpoint: endpoint, serverPin: pin, servers: servers, domains: domains)
    }
}

/// One DNS driver's stop, fence, exit and cleanup claim, on a lock of its
/// own that is never held across a driver step or a cleanup (M3 D2c-2).
///
/// The driver's exit and teardown's bound resolve atomically: teardown
/// claims when the driver exited in time; otherwise the driver is fenced and
/// claims its own cleanup once its loop ends. After a claim that was not
/// verified, the supervisor may claim again (a later retry), one claimant at
/// a time and never while a fenced driver can still act. Nothing else may
/// clean the attempt's DNS until a claimant verified the cleanup.
final class DNSDriverControl: @unchecked Sendable {
    enum Claim: Equatable, Sendable {
        case teardown
        case driver
    }

    private enum State { case running, stopRequested, fenced, exited }

    private let condition = MonotonicCondition()
    private var state = State.running
    /// Bumped at each reconnect start and end: a step's evidence counts
    /// only if no reconnect began or ended since it was collected.
    private var generationValue: UInt64 = 0
    private var reconnectingValue = false
    /// A finished reconnect not yet handled: whether its DNS metadata changed.
    private var pendingReconnect: Bool?
    /// A local network holds the range of a route the DNS needs: to withdraw.
    private var pendingRouteLoss = false
    /// The fenced driver finished its own cleanup attempt.
    private var driverDone = false
    /// A supervisor-side claim is in progress.
    private var claimBusy = false
    private var verified = false

    /// True while no stop was requested and no fence set.
    var isRunning: Bool {
        condition.lock(); defer { condition.unlock() }
        return state == .running
    }

    /// Sleeps until `deadline`, a finished reconnect, a route to give up or a stop request;
    /// false once stopped. Relative waits, re-armed from the monotonic
    /// clock: a wall-clock change never delays the wakeup.
    func wait(until deadline: ContinuousClock.Instant?, now: () -> ContinuousClock.Instant) -> Bool {
        condition.lock(); defer { condition.unlock() }
        while state == .running, pendingReconnect == nil, !pendingRouteLoss {
            guard let deadline else {
                condition.wait()
                continue
            }
            let left = now().duration(to: deadline)
            guard left > .zero else { return true }
            condition.wait(for: min(left, Self.slice))
        }
        return state == .running
    }

    /// Short slices, so an injected clock is re-read promptly.
    private static let slice: Duration = .milliseconds(50)

    /// The current reconnect generation, and whether a reconnect is under way.
    var epoch: (generation: UInt64, reconnecting: Bool) {
        condition.withLock { (generationValue, reconnectingValue) }
    }

    /// The engine began a transport reconnect.
    func reconnectStarted() {
        condition.withLock {
            generationValue += 1
            reconnectingValue = true
        }
    }

    /// The engine finished a transport reconnect; wakes the driver.
    func reconnected(dnsChanged: Bool) {
        condition.withLock {
            generationValue += 1
            reconnectingValue = false
            pendingReconnect = (pendingReconnect ?? false) || dnsChanged
            condition.broadcast()
        }
    }

    /// The finished reconnect to handle, if any (whether DNS changed).
    func takeReconnect() -> Bool? {
        condition.withLock {
            defer { pendingReconnect = nil }
            return pendingReconnect
        }
    }

    /// Asks the driver to withdraw its resolver, then its guards, because a
    /// route they need has to go. Never waits: the caller holds the network
    /// section, which the driver needs for it, and looks again later.
    func giveUpRoutes() {
        condition.withLock {
            pendingRouteLoss = true
            condition.broadcast()
        }
    }

    func takeRouteLoss() -> Bool {
        condition.withLock {
            defer { pendingRouteLoss = false }
            return pendingRouteLoss
        }
    }

    func requestStop() {
        condition.lock(); defer { condition.unlock() }
        if state == .running { state = .stopRequested }
        condition.broadcast()
    }

    /// Teardown, after `requestStop`: waits for the driver's exit until
    /// `deadline`. At the deadline the driver is fenced, atomically with its
    /// own exit, so exactly one side claims the first cleanup.
    func awaitExit(until deadline: ContinuousClock.Instant, now: () -> ContinuousClock.Instant) -> Claim {
        condition.lock(); defer { condition.unlock() }
        while state != .exited {
            let left = now().duration(to: deadline)
            guard left > .zero else {
                state = .fenced
                return .driver
            }
            condition.wait(for: min(left, Self.slice))
        }
        return .teardown
    }

    /// The driver's last loop action: hands the lifecycle back to teardown,
    /// or keeps it when teardown fenced first.
    func finish() -> Claim {
        condition.lock(); defer { condition.unlock() }
        if state == .fenced { return .driver }
        state = .exited
        condition.broadcast()
        return .teardown
    }

    /// The fenced driver finished its own cleanup attempt.
    func markDriverDone(verified cleanup: Bool) {
        condition.lock(); defer { condition.unlock() }
        driverDone = true
        verified = verified || cleanup
    }

    /// A supervisor-side claim (teardown after the exit, or a later retry):
    /// only once the driver can no longer act, never while another claim
    /// runs, and never after a verified cleanup.
    func claim() -> Bool {
        condition.lock(); defer { condition.unlock() }
        guard !verified, !claimBusy, state == .exited || (state == .fenced && driverDone) else { return false }
        claimBusy = true
        return true
    }

    func endClaim(verified cleanup: Bool) {
        condition.lock(); defer { condition.unlock() }
        claimBusy = false
        verified = verified || cleanup
    }

    /// Whether a claimant verified that nothing of the attempt's DNS
    /// remains: only then may another path treat it as released.
    var cleanupVerified: Bool {
        condition.lock(); defer { condition.unlock() }
        return verified
    }
}

/// One route-slice attempt's scoped DNS after its publication (M3 D2c-2).
/// The supervisor prepares and publishes inside the apply section, then
/// hands the lifecycle here; from then on only this driver's thread touches
/// the lifecycle and the rendering reader, until `DNSDriverControl` hands
/// them back to teardown. Readiness polls run outside every network
/// section; authorization is re-read before each poll starts and again
/// before its evidence is accepted.
final class DNSDriver: @unchecked Sendable {
    struct Dependencies: Sendable {
        var now: @Sendable () -> ContinuousClock.Instant
        var wallNow: @Sendable () -> Int64
        var readActivation: @Sendable () -> FixtureActivationRead
        var readPilotGrant: @Sendable () -> PilotGrantRead = { .notArmed }
        var routes: any RouteTable
        var guardTable: any ResolverGuardTable
        /// Runs a cleanup step inside the network section, bounded; false
        /// when the section was not entered in time.
        var inSection: @Sendable (@escaping () -> Void) -> Bool
        /// A fresh store session, for recovery after a store loss.
        var makeSession: @Sendable () -> ResolverStoreSession
        /// The engine still runs this attempt: not stopping, and the journal
        /// still holds it.
        var attemptCurrent: @Sendable () -> Bool
    }

    static let pollInterval: Duration = .milliseconds(150)
    /// Configured (or ready to re-add) authorization revalidation.
    static let revalidationInterval: Duration = .seconds(15)
    /// Authorization checks while the store is lost.
    static let storeLostCheckInterval: Duration = .seconds(1)
    /// Store restart attempts: 1 s after the loss, doubling to 15 s.
    static let restartDelays: [Duration] = [.seconds(1), .seconds(2), .seconds(4), .seconds(8), .seconds(15)]
    /// The bound on draining a killed rendering child at cleanup.
    static let readerDrain: Duration = .seconds(1)

    let control = DNSDriverControl()
    let authorization: DNSAuthorization
    let tunnelIndex: UInt32
    /// The guards planned at DNS start: what other leases' plans must avoid.
    let plannedGuards: [GuardRoute]
    /// What a pilot publication depends on, rechecked with its
    /// authorization: every server and guarded partner host route, and that
    /// each address selects the tunnel. Empty for a fixture, whose partners
    /// are declared unused.
    struct RequiredPaths: Sendable {
        var routes: [RouteRequest] = []
        var addresses: [IPAddressLiteral] = []
    }
    let requiredPaths: RequiredPaths
    /// The plan this driver publishes, as the status reports it (M3 D5).
    let reportedPlan: EngineNetworkReport.DNSPlan?
    /// Owned by the driver's thread while it runs, then by the claimant.
    let lifecycle: ResolverLifecycle
    let reader: ResolverRenderingReader
    private let dependencies: Dependencies
    private let labelLock = NSLock()
    private var labelValue: ResolverLifecycle.Label
    private var diagnosisValue: EngineNetworkReport.DNSDiagnosis?
    private var releasedValue = false
    /// Polls whose evidence could not be collected; the driver's thread only.
    private var evidenceMisses = 0
    /// Polls whose collected evidence was not graded; the driver's thread only.
    private var ungradedPolls = 0
    private var nextPoll: ContinuousClock.Instant
    /// The authorization's expiry on the monotonic clock, fixed at binding.
    var expiryInstant: ContinuousClock.Instant { authorization.expiryInstant }
    private var nextRevalidation: ContinuousClock.Instant
    private var nextStoreLostCheck: ContinuousClock.Instant?
    private var nextRestart: ContinuousClock.Instant?
    private var restartAttempts = 0
    /// A revocation decided but not yet run (the section was not entered in
    /// time): retried at once until it runs or the driver stops.
    private var revokePending = false
    /// The same for an observed route loss: a later matching read never
    /// erases it.
    private var routeLossPending = false
    /// Test seam: driver steps taken, to prove an idle driver does not spin.
    private(set) var steps = 0
    /// Test seam: every label the driver publishes, on its thread.
    var onLabel: (@Sendable (ResolverLifecycle.Label) -> Void)?
    /// Test seam: runs after a poll's evidence is collected, before the
    /// authorization is re-read for it.
    var onEvidence: (@Sendable () -> Void)?

    init(lifecycle: ResolverLifecycle, authorization: DNSAuthorization, tunnelIndex: UInt32, plannedGuards: [GuardRoute],
         requiredPaths: RequiredPaths = .init(), reportedPlan: EngineNetworkReport.DNSPlan? = nil, reader: ResolverRenderingReader, dependencies: Dependencies) {
        self.lifecycle = lifecycle; self.authorization = authorization; self.tunnelIndex = tunnelIndex
        self.plannedGuards = plannedGuards; self.requiredPaths = requiredPaths; self.reportedPlan = reportedPlan
        self.reader = reader; self.dependencies = dependencies
        labelValue = lifecycle.label
        let start = dependencies.now()
        nextPoll = start
        nextRevalidation = start.advanced(by: Self.revalidationInterval)
    }

    /// The lifecycle's status label, as of the last completed step.
    var label: ResolverLifecycle.Label { labelLock.withLock { labelValue } }

    /// Whether the last step proved the resolver and every guard gone, with
    /// nothing recorded and nothing that publishes again: only then may a
    /// route they needed go. A failed label alone does not say that.
    var isReleased: Bool { labelLock.withLock { releasedValue } }

    /// The label and its diagnosis from the same completed step, so a status
    /// never mixes observations of different steps (M3 D3c).
    var snapshot: (label: ResolverLifecycle.Label, diagnosis: EngineNetworkReport.DNSDiagnosis?) {
        labelLock.withLock { (labelValue, diagnosisValue) }
    }

    /// The driver's thread body. `cleaned` runs only when the driver itself
    /// claimed the cleanup (teardown fenced it), after that cleanup.
    func run(cleaned: @escaping (_ clear: Bool) -> Void) {
        while true {
            guard control.wait(until: nextDue(), now: dependencies.now) else { break }
            steps += 1
            step()
            publishLabel()
        }
        guard control.finish() == .driver else { return }
        let clear = cleanUp()
        control.markDriverDone(verified: clear)
        cleaned(clear)
    }

    /// The claimant's cleanup: removes the resolver through the original
    /// session, releases the guards inside the network section, closes the
    /// session and drains the reader. True when nothing remains recorded.
    func cleanUp() -> Bool {
        cleanupStarted.withLock { $0 = true }
        var outcome: ResolverLifecycle.Step = .invalidInput
        let entered = dependencies.inSection { [lifecycle] in outcome = lifecycle.teardown() }
        lifecycle.closeSession()
        publishLabel()
        let limit = dependencies.now().advanced(by: Self.readerDrain)
        while !reader.reapPending(), dependencies.now() < limit { usleep(5_000) }
        guard entered, case .advanced(.tornDown) = outcome else { return false }
        return !reader.hasPendingChild
    }

    private let cleanupStarted = NSLockedFlag()

    /// Whether a claimant already ran `cleanUp`: its session is closed, so a
    /// retry recovers from the journal with a fresh session instead.
    var hasCleanedUp: Bool { cleanupStarted.withLock { $0 } }

    /// A retry's reader half: true once no reader child is pending.
    func drainReader() -> Bool {
        let limit = dependencies.now().advanced(by: Self.readerDrain)
        while !reader.reapPending(), dependencies.now() < limit { usleep(5_000) }
        return !reader.hasPendingChild
    }

    /// A pilot's route loss or lost approval seen but not yet acted on (the
    /// section is busy): already a failure with everything still to remove,
    /// never configured. A fixture's revocation shows once it runs.
    private var pendingFailure: ResolverLifecycle.Failure? {
        if revokePending, authorization.isPilot { return .activationRevoked }
        return routeLossPending ? .routeLost : nil
    }

    private func publishLabel() {
        let label = pendingFailure == nil ? lifecycle.label : .dnsFailedCleanupPending
        let diagnosis = label == .none ? nil : diagnosis()
        var released = false
        if pendingFailure == nil, lifecycle.record == nil, case .dnsFailed = lifecycle.state { released = true }
        labelLock.withLock { labelValue = label; diagnosisValue = diagnosis; releasedValue = released }
        onLabel?(label)
    }

    /// The lifecycle's diagnosis on the wire; counts clamp at the wire bound.
    private func diagnosis() -> EngineNetworkReport.DNSDiagnosis? {
        let lastPoll: EngineNetworkReport.DNSDiagnosis.LastPoll
        switch lifecycle.lastPollReasons {
        case nil: lastPoll = .none
        case let reasons? where reasons.isEmpty: lastPoll = .passed
        case let reasons?:
            let wire = Set(reasons.map(Self.wireReason))
            lastPoll = .failed(EngineNetworkReport.DNSDiagnosis.ReadinessReason.allCases.filter(wire.contains))
        }
        let bound = { (count: Int) in min(count, EngineNetworkReport.maximumCount) }
        return try? EngineNetworkReport.DNSDiagnosis(
            failure: (lifecycle.firstFailure ?? pendingFailure).map(Self.wireFailure), added: lifecycle.added,
            gradedPolls: bound(lifecycle.acceptedPolls), evidenceMisses: bound(evidenceMisses),
            ungradedPolls: bound(ungradedPolls), lastPoll: lastPoll)
    }

    static func wireFailure(_ failure: ResolverLifecycle.Failure) -> EngineNetworkReport.DNSDiagnosis.Failure {
        switch failure {
        case .foreignGuard: .foreignGuard
        case .guardUnobservable: .guardUnobservable
        case .guardNotInstalled: .guardNotInstalled
        case .commitFailed: .commitFailed
        case .publishFailed: .publishFailed
        case .notReady: .notReady
        case .guardChanged: .guardChanged
        case .storeLost: .storeLost
        case .activationRevoked: .activationRevoked
        case .interrupted: .interrupted
        case .readbackLost: .readbackLost
        case .routeLost: .routeLost
        }
    }

    static func wireReason(_ reason: DNSConfiguredCheckpoint.Reason) -> EngineNetworkReport.DNSDiagnosis.ReadinessReason {
        switch reason {
        case .keyMissing: .keyMissing
        case .keyChanged: .keyChanged
        case .notRendered: .notRendered
        case .serverRouteElsewhere: .serverRouteElsewhere
        case .guardMissing: .guardMissing
        case .guardChanged: .guardChanged
        case .unreadable: .unreadable
        }
    }

    /// The next instant a step is due; nil sleeps until a stop or a
    /// finished reconnect. Expiry is scheduled while something can still be
    /// published or re-added; never once revoked or withdrawing.
    private func nextDue() -> ContinuousClock.Instant? {
        if revokePending || routeLossPending { return dependencies.now() }
        switch lifecycle.state {
        case .published(let addedAt):
            return min(nextPoll, addedAt.advanced(by: ResolverLifecycle.deadline), expiryInstant)
        case .configured, .republishReady:
            return min(nextRevalidation, expiryInstant)
        case .storeLost(.publication):
            return [nextStoreLostCheck, nextRestart, expiryInstant].compactMap { $0 }.min()
        case .storeLost(.withdrawal), .storeLost(.dnsCleanup):
            return nextRestart
        case .withdrawing(let startedAt, let done) where done < ResolverLifecycle.cleanupChecks.count:
            return startedAt.advanced(by: ResolverLifecycle.cleanupChecks[done])
        default:
            return nil
        }
    }

    /// Runs one lifecycle mutation inside the network section, after
    /// re-checking stop and fence there (a blocking read may have outlasted
    /// either). With `generation`, a mutation derived from evidence also
    /// requires that no reconnect began or ended since it was collected.
    /// False when nothing ran.
    @discardableResult
    private func mutate(evidenceFrom generation: UInt64? = nil, _ body: @escaping () -> Void) -> Bool {
        let control = self.control
        var ran = false
        _ = dependencies.inSection {
            guard control.isRunning else { return }
            if let generation {
                let epoch = control.epoch
                guard epoch.generation == generation, !epoch.reconnecting else { return }
            }
            body()
            ran = true
        }
        return ran
    }

    /// The monotonic expiry first, then a fresh read of the activation.
    private func authorized() -> Bool {
        authorization.holds(fixture: dependencies.readActivation, pilot: dependencies.readPilotGrant, now: dependencies.wallNow, at: dependencies.now)
    }

    /// Latched until it runs: a section acquisition that timed out retries.
    private func revoke() {
        let lifecycle = self.lifecycle, now = dependencies.now
        revokePending = true
        if mutate({ _ = lifecycle.revoke(now: now()) }) { revokePending = false }
    }

    /// One step. Every lifecycle mutation runs through `mutate`: guard
    /// deletions serialize with route ownership, and none happens once a
    /// stop or fence arrived. Polls and reads run outside the section.
    private func step() {
        let lifecycle = self.lifecycle, now = dependencies.now
        // A finished reconnect: changed DNS metadata withdraws; otherwise
        // the authorization is revalidated now.
        if let dnsChanged = control.takeReconnect() {
            // Readiness starts over: no run straddles a reconnect.
            lifecycle.resetReadiness()
            if dnsChanged {
                revoke()
                return
            }
            nextRevalidation = now()
        }
        if control.takeRouteLoss() { routeLossPending = true }
        if revokePending {
            revoke()
            return
        }
        if routeLossPending {
            withdrawForRoutes()
            return
        }
        let start = now()
        switch lifecycle.state {
        case .published(let addedAt):
            let readinessDeadline = addedAt.advanced(by: ResolverLifecycle.deadline)
            guard start < readinessDeadline else {
                mutate { _ = lifecycle.deadlineReached(now: now()) }
                return
            }
            nextPoll = start.advanced(by: Self.pollInterval)
            guard authorized() else { return revoke() }
            guard routesStand() else { return withdrawForRoutes() }
            // No readiness evidence while a reconnect is under way.
            let epoch = control.epoch
            guard !epoch.reconnecting else { return }
            guard let evidence = collect(until: readinessDeadline) else {
                evidenceMisses += 1
                return
            }
            onEvidence?()
            // Collecting can block, so the routes are read again for the
            // poll they would qualify.
            guard routesStand() else {
                ungradedPolls += 1
                return withdrawForRoutes()
            }
            guard authorized() else {
                // Collected, then dropped for the revocation: never graded.
                ungradedPolls += 1
                return revoke()
            }
            // Timed inside the section, after the last authorization read and
            // any wait for the section: evidence that ends at or past the
            // deadline, or that a reconnect overtook, is never graded.
            let expiry = expiryInstant
            let graded = lifecycle.acceptedPolls
            mutate(evidenceFrom: epoch.generation) {
                let end = now()
                guard end < readinessDeadline, end < expiry else { return }
                _ = lifecycle.poll(evidence, start: start, end: end)
            }
            if lifecycle.acceptedPolls == graded { ungradedPolls += 1 }
        case .configured:
            guard start >= nextRevalidation || start >= expiryInstant else { return }
            nextRevalidation = start.advanced(by: Self.revalidationInterval)
            guard authorized() else { return revoke() }
            guard routesStand() else { return withdrawForRoutes() }
            let epoch = control.epoch
            guard !epoch.reconnecting, let read = lifecycle.readPublication() else { return }
            switch read.value {
            case .success(.entry(let present)) where present == lifecycle.entry:
                return
            case .failure(.sessionInvalid):
                // A dead session is not stale evidence: it never revives.
                lost()
            default:
                // Absent, changed or unreadable: deletion authority ends.
                mutate(evidenceFrom: epoch.generation) { _ = lifecycle.readbackLost(now: now()) }
            }
        case .republishReady:
            guard start >= nextRevalidation || start >= expiryInstant else { return }
            nextRevalidation = start.advanced(by: Self.revalidationInterval)
            if !authorized() { revoke() }
        case .storeLost(let origin):
            restartStep(origin: origin, at: start)
        case .withdrawing:
            mutate { _ = lifecycle.cleanupCheck(now: now()) }
        default:
            return
        }
    }

    /// Every required host route reads back exactly and its address selects
    /// the tunnel. An unreadable table counts as lost: the guards may be
    /// blocking a partner.
    private func routesStand() -> Bool {
        requiredPaths.addresses.isEmpty || DNSServerRoutes.stand(requiredPaths.routes, servers: requiredPaths.addresses,
                                                                 tunnelIndex: tunnelIndex, table: dependencies.routes)
    }

    /// Latched until it runs, like a revocation.
    private func withdrawForRoutes() {
        let lifecycle = self.lifecycle, now = dependencies.now
        routeLossPending = true
        if mutate({ _ = lifecycle.routeLost(now: now()) }) { routeLossPending = false }
    }

    /// The store session was lost: the restart schedule begins.
    private func lost() {
        let lifecycle = self.lifecycle
        guard mutate({ _ = lifecycle.storeLost() }) else { return }
        let now = dependencies.now()
        restartAttempts = 0
        nextRestart = now.advanced(by: Self.restartDelays[0])
        nextStoreLostCheck = now.advanced(by: Self.storeLostCheckInterval)
    }

    /// While the store is lost: authorization every second (a failure
    /// latches cleanup-only before any restart), and restart attempts with
    /// a fresh session, backing off while the store stays unavailable.
    private func restartStep(origin: ResolverLifecycle.Origin, at start: ContinuousClock.Instant) {
        let lifecycle = self.lifecycle, now = dependencies.now
        if origin == .publication, start >= (nextStoreLostCheck ?? start) || start >= expiryInstant {
            nextStoreLostCheck = start.advanced(by: Self.storeLostCheckInterval)
            if !authorized() {
                revoke()
                return
            }
        }
        guard let due = nextRestart, start >= due else { return }
        let session = dependencies.makeSession()
        var after: ResolverLifecycle.State?
        let ran = mutate { [self] in
            // Everything that can block (the new session, the section, the
            // old session's close, the route lookups) comes first; then the
            // fresh authorization read (with expiry), the attempt and the
            // stop, last before the decision. Anything that would stop a
            // re-add latches cleanup only before the restart reads the old
            // key, so the guards go once it is proven absent.
            lifecycle.closeSession()
            if case .storeLost(.publication) = lifecycle.state {
                // A pilot publication is never re-added: the user reconnects.
                let routesIntact = !authorization.isPilot && serversSelectTunnel()
                if !authorized() {
                    _ = lifecycle.revoke(now: now())
                } else if !routesIntact || !dependencies.attemptCurrent() || !control.isRunning {
                    _ = lifecycle.abandonRepublish()
                }
            }
            _ = lifecycle.storeRestarted(session: session, revalidation: .init(attemptCurrent: true, routesIntact: true))
            after = lifecycle.state
        }
        guard ran else {
            session.close()
            return
        }
        if case .storeLost = after {
            restartAttempts += 1
            let delay = Self.restartDelays[min(restartAttempts, Self.restartDelays.count - 1)]
            nextRestart = now().advanced(by: delay)
        } else {
            nextRestart = nil
            nextStoreLostCheck = nil
            nextRevalidation = now().advanced(by: Self.revalidationInterval)
        }
    }

    /// Every server's unscoped lookup selects the attempt's tunnel.
    private func serversSelectTunnel() -> Bool {
        guard let entry = lifecycle.entry else { return false }
        return entry.servers.allSatisfy { DNSServerRoutes.selectsTunnel($0, tunnelIndex: tunnelIndex, table: dependencies.routes) }
    }

    /// One poll's evidence; nil when the store session was lost (the
    /// lifecycle then holds `storeLost`).
    private func collect(until deadline: ContinuousClock.Instant) -> DNSConfiguredCheckpoint.Evidence? {
        guard let entry = lifecycle.entry, let read = lifecycle.readPublication() else { return nil }
        let publication = read.publication
        let readback: (publication: DNSConfiguredCheckpoint.Publication, value: ResolverStoreValue)?
        switch read.value {
        case .success(let value): readback = (publication, value)
        case .failure(.sessionInvalid):
            lost()
            return nil
        case .failure: readback = nil
        }
        let rendering = (try? reader.read(until: deadline).get())?.renderedResolvers.map { (publication, $0) }
        var serverRoutes: [IPAddressLiteral: DNSConfiguredCheckpoint.ServerRoute]? = [:]
        for server in entry.servers {
            let bits = server.family == .ipv4 ? 32 : 128
            guard let prefix = IPPrefix(rawValue: "\(server.rawValue)/\(bits)"),
                  let route = try? dependencies.routes.get(prefix, scope: nil) else { serverRoutes = nil; break }
            serverRoutes?[server] = route.interfaceIndex == tunnelIndex ? .tunnel(interfaceIndex: tunnelIndex) : .other
        }
        let rows = try? dependencies.guardTable.readRoutes()
        var observations: [GuardRoute: ProtectionRouteObservation]? = [:]
        for route in lifecycle.guards {
            guard let observation = GuardRouteMatcher.observe(route, in: rows) else { observations = nil; break }
            observations?[route] = observation
        }
        return DNSConfiguredCheckpoint.Evidence(
            publication: publication, expected: entry, tunnelInterfaceIndex: tunnelIndex, requiredGuards: lifecycle.guards,
            readback: readback, rendering: rendering,
            serverRoutes: serverRoutes.map { (publication, $0) }, guards: observations.map { (publication, $0) })
    }
}

/// A lock-guarded value for one driver's own bookkeeping.
final class NSLockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func withLock<T>(_ body: (inout Bool) -> T) -> T { lock.withLock { body(&value) } }
}
#endif

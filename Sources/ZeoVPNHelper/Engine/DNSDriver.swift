#if ZEOVPN_ROUTE_SLICE
import Foundation
import PrivilegedIPC
import VPNCore

/// What a route-slice attempt's scoped DNS was authorized as, bound once at
/// DNS start (M3 D2c-2). Every later check needs a fresh read of the same
/// owner and run, an equal entry for the same subject, and the initial
/// expiry not yet reached: a replacement record never inherits a
/// publication, and nothing renews it.
struct DNSAuthorization: Equatable, Sendable {
    struct Subject: Equatable, Sendable {
        let profileID: ProfileID
        let endpoint: VPNEndpoint
        let pin: ServerPin
        let servers: [IPAddressLiteral]
        let domains: [DNSDomain]
    }

    let owner: FixtureDNSActivation.Owner
    let entry: FixtureDNSActivation.Entry
    let expiresAt: Int64
    let subject: Subject

    static func bind(_ read: FixtureActivationRead, subject: Subject, now: Int64) -> DNSAuthorization? {
        guard case .active(let activation) = read,
              let entry = activation.authorizing(profileID: subject.profileID, endpoint: subject.endpoint, matchedPin: subject.pin,
                                                 servers: subject.servers, domains: subject.domains, now: now)
        else { return nil }
        return DNSAuthorization(owner: activation.owner, entry: entry, expiresAt: activation.expiresAt, subject: subject)
    }

    func holds(_ read: FixtureActivationRead, now: Int64) -> Bool {
        guard now < expiresAt, case .active(let activation) = read, activation.owner == owner,
              activation.expiresAt == expiresAt else { return false }
        return activation.authorizing(profileID: subject.profileID, endpoint: subject.endpoint, matchedPin: subject.pin,
                                      servers: subject.servers, domains: subject.domains, now: now) == entry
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

    private let condition = NSCondition()
    private var state = State.running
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

    /// Sleeps until `deadline` or a stop request; false once stopped.
    func wait(until deadline: ContinuousClock.Instant, now: () -> ContinuousClock.Instant) -> Bool {
        condition.lock(); defer { condition.unlock() }
        while state == .running {
            let left = now().duration(to: deadline)
            guard left > .zero else { return true }
            _ = condition.wait(until: Date(timeIntervalSinceNow: Self.seconds(left)))
        }
        return false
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
            _ = condition.wait(until: Date(timeIntervalSinceNow: Self.seconds(left)))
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

    private static func seconds(_ duration: Duration) -> TimeInterval {
        let (whole, attoseconds) = duration.components
        return TimeInterval(whole) + TimeInterval(attoseconds) / 1e18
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
        var routes: any RouteTable
        var guardTable: any ResolverGuardTable
        /// Runs a cleanup step inside the network section, bounded; false
        /// when the section was not entered in time.
        var inSection: @Sendable (@escaping () -> Void) -> Bool
    }

    static let pollInterval: Duration = .milliseconds(150)
    /// The bound on draining a killed rendering child at cleanup.
    static let readerDrain: Duration = .seconds(1)

    let control = DNSDriverControl()
    let authorization: DNSAuthorization
    let tunnelIndex: UInt32
    /// The guards planned at DNS start: what other leases' plans must avoid.
    let plannedGuards: [GuardRoute]
    /// Owned by the driver's thread while it runs, then by the claimant.
    let lifecycle: ResolverLifecycle
    let reader: ResolverRenderingReader
    private let dependencies: Dependencies
    private let labelLock = NSLock()
    private var labelValue: ResolverLifecycle.Label
    private var nextPoll: ContinuousClock.Instant
    /// Test seam: every label the driver publishes, on its thread.
    var onLabel: (@Sendable (ResolverLifecycle.Label) -> Void)?
    /// Test seam: runs after a poll's evidence is collected, before the
    /// authorization is re-read for it.
    var onEvidence: (@Sendable () -> Void)?

    init(lifecycle: ResolverLifecycle, authorization: DNSAuthorization, tunnelIndex: UInt32, plannedGuards: [GuardRoute],
         reader: ResolverRenderingReader, dependencies: Dependencies) {
        self.lifecycle = lifecycle; self.authorization = authorization; self.tunnelIndex = tunnelIndex
        self.plannedGuards = plannedGuards
        self.reader = reader; self.dependencies = dependencies
        labelValue = lifecycle.label
        nextPoll = dependencies.now()
    }

    /// The lifecycle's status label, as of the last completed step.
    var label: ResolverLifecycle.Label { labelLock.withLock { labelValue } }

    /// The driver's thread body. `cleaned` runs only when the driver itself
    /// claimed the cleanup (teardown fenced it), after that cleanup.
    func run(cleaned: @escaping (_ clear: Bool) -> Void) {
        while true {
            let due = nextDue() ?? dependencies.now().advanced(by: .seconds(3_600))
            guard control.wait(until: due, now: dependencies.now) else { break }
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

    private func publishLabel() {
        let label = lifecycle.label
        labelLock.withLock { labelValue = label }
        onLabel?(label)
    }

    private func nextDue() -> ContinuousClock.Instant? {
        switch lifecycle.state {
        case .published(let addedAt):
            return min(nextPoll, addedAt.advanced(by: ResolverLifecycle.deadline))
        case .withdrawing(let startedAt, let done) where done < ResolverLifecycle.cleanupChecks.count:
            return startedAt.advanced(by: ResolverLifecycle.cleanupChecks[done])
        default:
            return nil
        }
    }

    /// Runs one lifecycle mutation inside the network section, after
    /// re-checking stop and fence there (a blocking read may have outlasted
    /// either). False when nothing ran.
    @discardableResult
    private func mutate(_ body: @escaping () -> Void) -> Bool {
        let control = self.control
        var ran = false
        _ = dependencies.inSection {
            guard control.isRunning else { return }
            body()
            ran = true
        }
        return ran
    }

    private func authorized() -> Bool {
        authorization.holds(dependencies.readActivation(), now: dependencies.wallNow())
    }

    /// One step. Every lifecycle mutation runs through `mutate`: guard
    /// deletions serialize with route ownership, and none happens once a
    /// stop or fence arrived. Polls and reads run outside the section.
    private func step() {
        let lifecycle = self.lifecycle, now = dependencies.now
        let start = now()
        switch lifecycle.state {
        case .published(let addedAt):
            let readinessDeadline = addedAt.advanced(by: ResolverLifecycle.deadline)
            guard start < readinessDeadline else {
                mutate { _ = lifecycle.deadlineReached(now: now()) }
                return
            }
            nextPoll = start.advanced(by: Self.pollInterval)
            guard authorized() else {
                mutate { _ = lifecycle.revoke(now: now()) }
                return
            }
            guard let evidence = collect(until: readinessDeadline) else { return }
            onEvidence?()
            guard authorized() else {
                mutate { _ = lifecycle.revoke(now: now()) }
                return
            }
            // Timed inside the section, after the last authorization read and
            // any wait for the section: evidence that ends at or past the
            // deadline is never graded.
            mutate {
                let end = now()
                guard end < readinessDeadline else { return }
                _ = lifecycle.poll(evidence, start: start, end: end)
            }
        case .withdrawing:
            mutate { _ = lifecycle.cleanupCheck(now: now()) }
        default:
            return
        }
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
            let lifecycle = self.lifecycle
            mutate { _ = lifecycle.storeLost() }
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

import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import VPNCore
import ZeoVPNHelperLaunch
import FixtureDNSRecord

/// The answer to an engine operation: a result, or the error code to send.
enum EngineServiceAnswer<Value: Sendable>: Sendable {
    case success(Value)
    case failure(PrivilegedIPCErrorCode)

    func map<Other: Sendable>(_ transform: (Value) -> Other) -> EngineServiceAnswer<Other> {
        switch self {
        case .success(let value): .success(transform(value))
        case .failure(let code): .failure(code)
        }
    }
}

/// Supervises every engine the helper runs.
///
/// `start`, `status` and `stop` never wait: `start` registers the engine and
/// returns `starting`, and the rest runs on the engine's own thread. Staging,
/// verification, the identity and interface allocation, the launch, the
/// runner's event stream and the teardown all run there, never under the
/// supervisor lock or the lease-coordinator lock; the coordinator lock is
/// taken only by each single ledger call. Route plans, applies and releases
/// run inside the helper-wide network section (`NetworkOwnership`), entered
/// before either lock and never while holding one.
final class EngineSupervisor: @unchecked Sendable {
    private let lock = NSLock()
    /// Held through a whole decision of the user about names.
    private let decisions = NSLock()
    private var engines: [LeaseID: SupervisedEngine] = [:]
    /// Journaled engines being torn down without an in-memory record.
    private var recovering: Set<LeaseID> = []
    /// Every route-slice engine's attempt, by lease, from its admission
    /// until its journal record is cleared.
    private var routeSliceEngines: [LeaseID: AttemptID] = [:]
    /// Host addresses each engine holds, reserved when its `up` passes the
    /// cross-engine check and released at its teardown, so two engines can
    /// never both pass the check for one address.
    private var addressReservations: [ObjectIdentifier: Set<IPAddressLiteral>] = [:]
    /// A worker checks the descriptor of an OpenVPN start.
    private var checksChannel = false
    private var reports: [JournaledProcessReport] = []
    /// Staged runner generations of engines whose journal record was not
    /// cleared at teardown, released once the record is.
    private var parkedGenerations: [LeaseID: String] = [:]
    /// Leases whose journaled engine from before this helper started is
    /// not cleared yet. Unheld generations are removed once it is empty.
    private var previousHelperEngines: Set<LeaseID> = []
    /// Releases of staged generations under way, no longer in the two above.
    private var releasingGenerations = 0
    private var unrecordedReport: UnrecordedResolverReport?
    /// M3 D2c-2: each attempt's DNS driver, from DNS start until its
    /// lifecycle is confirmed clear.
    private var dnsDrivers: [LeaseID: (attempt: AttemptID, driver: DNSDriver)] = [:]
    /// Starts of names in connected attempts that have not ended yet. Such a
    /// start may still write, so nothing calls the attempt's DNS clear.
    private var namesStarts: [NetworkOwnership.Attempt: Int] = [:]
    /// Journaled attempts proven quiesced in this helper (reaped, UID swept,
    /// interface absent): the evidence recovery phase 1 requires, recorded by
    /// whichever path established it. Checked by the recovery barrier.
    private var quiesced: Set<NetworkOwnership.Attempt> = []
    let environment: EngineEnvironment
    private weak var ledgerReference: (any EngineLeaseLedger)?
    /// The helper-wide serial network section and its ownership table.
    /// Entered only from engine threads and startup recovery, never while
    /// holding the supervisor lock or inside a ledger call.
    let network: NetworkOwnership

    init(environment: EngineEnvironment) {
        self.environment = environment
        network = NetworkOwnership(repointsEnabled: environment.networkRepointsEnabled)
    }

    /// Set once by the ledger's owner, before any request is served.
    func attach(ledger: any EngineLeaseLedger) {
        lock.withLock { ledgerReference = ledger }
    }

    private var ledger: (any EngineLeaseLedger)? { lock.withLock { ledgerReference } }

    // MARK: Operations

    func start(_ request: consuming EngineStartRequest, connection: EngineConnectionToken,
               routeSlice: Bool = false) -> EngineServiceAnswer<EngineStartResult> {
        guard let ledger else { return .failure(.internalFailure) }
        let profileID = request.profileID
        let leaseID = request.leaseID
        let attemptID = request.attemptID
        let check = request.withCapabilityBytes {
            ledger.checkLease(profileID: profileID, leaseID: leaseID, capability: $0)
        }
        if let refusal = Self.refusal(of: check) { return .failure(refusal) }
        // Read before the handoff consumes the request.
        let dnsSubject = request.connectURL.endpoint.flatMap { SupervisedEngine.DNSSubject($0, .pin(request.serverPin), of: request.gateways) }
        let listed = routeSlice ? request.gateways : nil
        let leftOutRoutes = request.excludedRoutes, addedRoutes = request.includedRoutes, addedDomains = request.extraDomains
        let ownDNSServers = request.dnsServers
        let usesGatewayNames = request.usesGatewayNames, usesGatewayRoutes = request.usesGatewayRoutes
        let engine = SupervisedEngine(
            leaseID: leaseID,
            profileID: profileID,
            attemptID: attemptID,
            connection: connection,
            gatewayAddress: request.gatewayAddress,
            handoff: EngineStartHandoff(request),
            routeSlice: routeSlice,
            dnsSubject: dnsSubject,
            leftOutRoutes: leftOutRoutes,
            addedRoutes: addedRoutes,
            addedDomains: addedDomains,
            ownDNSServers: ownDNSServers,
            usesGatewayNames: usesGatewayNames,
            usesGatewayRoutes: usesGatewayRoutes
        )
        if let refusal = admit(engine, ledger: ledger, listed: listed) { return .failure(refusal) }
        guard let result = try? EngineStartResult(engineState: .starting) else { return .failure(.internalFailure) }
        return .success(result)
    }

    /// The one place for a check of a descriptor, which can hang for good.
    /// Shared by all connections, so that hanging checks never add up.
    func claimChannelCheck() -> Bool {
        lock.withLock {
            guard !checksChannel else { return false }
            checksChannel = true
            return true
        }
    }

    func releaseChannelCheck() { lock.withLock { checksChannel = false } }

    /// As `start`, always on a route-slice session, and refused unless the
    /// engine is registered before `deadline`. The engine owns `channel` once
    /// this succeeds; after a failure the caller closes it.
    func startOpenVPN(
        _ request: consuming EngineStartOpenVPNRequest, channel: RunnerChannelEnd, connection: EngineConnectionToken,
        before deadline: ContinuousClock.Instant
    ) -> EngineServiceAnswer<EngineStartOpenVPNResult> {
        guard let ledger else { return .failure(.internalFailure) }
        let (profileID, leaseID) = (request.profileID, request.leaseID)
        let check = request.withCapabilityBytes {
            ledger.checkLease(profileID: profileID, leaseID: leaseID, capability: $0)
        }
        if let refusal = Self.refusal(of: check) { return .failure(refusal) }
        // The system's generator is a cryptographic one.
        var generator = SystemRandomNumberGenerator()
        let number = (0..<EngineWireLimits.openVPNNumberBytes).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        // Read before the engine takes the request.
        let listed = request.gateways
        let engine = SupervisedEngine(
            leaseID: leaseID,
            profileID: profileID,
            attemptID: request.attemptID,
            connection: connection,
            gatewayAddress: request.gatewayAddress,
            handoff: EngineStartHandoff(),
            routeSlice: true,
            dnsSubject: SupervisedEngine.DNSSubject(request.server, .openVPNTrust(request.trustDigest), of: listed),
            leftOutRoutes: request.excludedRoutes,
            addedRoutes: request.includedRoutes,
            addedDomains: request.extraDomains,
            ownDNSServers: request.dnsServers,
            usesGatewayNames: request.usesGatewayNames,
            usesGatewayRoutes: request.usesGatewayRoutes,
            openVPN: .init(
                server: request.server, transport: request.transport, trustDigest: request.trustDigest, number: number,
                deadline: environment.now().advanced(by: environment.openVPNStartLimit), channel: channel)
        )
        if let refusal = admit(engine, ledger: ledger, listed: listed, before: deadline) { return .failure(refusal) }
        watchStartLimit(of: engine, after: environment.openVPNStartLimit)
        guard let result = try? EngineStartOpenVPNResult(engineState: .starting, number: number) else { return .failure(.internalFailure) }
        return .success(result)
    }

    /// Ends the attempt when it is not up in time. A timer can run early or,
    /// after a sleep, late: the clock decides, here and at each step.
    private func watchStartLimit(of engine: SupervisedEngine, after delay: Duration) {
        environment.scheduler.run(after: delay) { [weak self, weak engine] in
            guard let self, let engine, let openVPN = engine.openVPN else { return }
            endAfterStartLimit(engine)
            guard engine.isComingUp else { return }
            watchStartLimit(of: engine, after: max(environment.now().duration(to: openVPN.deadline), .milliseconds(100)))
        }
    }

    private func endAfterStartLimit(_ engine: SupervisedEngine) {
        carryOut(engine.requestStopAfterStartLimit(now: environment.now()), for: engine)
    }

    private static func refusal(of check: EngineLeaseCheck) -> PrivilegedIPCErrorCode? {
        switch check {
        case .notFound: .notFound
        case .unavailable, .valid(acceptingStarts: false): .quiescing
        case .valid(acceptingStarts: true): nil
        }
    }

    /// Whether the capability is the lease's.
    func holdsLease(profileID: ProfileID, leaseID: LeaseID, capability: UnsafeRawBufferPointer) -> Bool {
        guard case .valid? = ledger?.checkLease(profileID: profileID, leaseID: leaseID, capability: capability) else { return false }
        return true
    }

    /// Registers the engine, gives the lease to its connection and starts its
    /// thread. `listed` is what the profile lists, if the request says it.
    /// Returns why it was refused; nothing of it runs on then.
    private func admit(
        _ engine: SupervisedEngine, ledger: any EngineLeaseLedger, listed: ProfileGateways?, before deadline: ContinuousClock.Instant? = nil
    ) -> PrivilegedIPCErrorCode? {
        let (leaseID, profileID, attemptID, routeSlice) = (engine.leaseID, engine.profileID, engine.attemptID, engine.routeSlice)
        // Read before the lock (a ledger call); an engine journaled after
        // this read is registered in `engines` first, which the lock checks.
        let journaled = ledger.journaledEngines()
        let registered: PrivilegedIPCErrorCode? = lock.withLock {
            // After every wait, so nothing is registered too late.
            if let deadline, environment.now() >= deadline { return .internalFailure }
            // One engine per lease, and at most one live engine per profile.
            if let existing = engines[leaseID], !existing.isExited { return .conflict }
            if recovering.contains(leaseID) { return .conflict }
            if engines.values.contains(where: { $0.profileID == profileID && !$0.isExited }) { return .conflict }
            // M2: route-slice engines run beside each other, up to the lease
            // limit. Slice and other engines never mix: a slice engine is
            // refused beside a live engine of the other kind, an engine being
            // recovered, or a journaled engine this helper did not admit as a
            // slice engine; any other engine is refused while a slice engine
            // is admitted (until its journal record is cleared).
            if routeSlice {
                if engines.values.contains(where: { !$0.isExited && !$0.routeSlice }) || !recovering.isEmpty
                    || journaled.contains(where: { routeSliceEngines[$0.leaseID] != $0.attemptID }) { return .routeSliceBusy }
                routeSliceEngines[leaseID] = attemptID
            } else if !routeSliceEngines.isEmpty {
                return .conflict
            }
            engines[leaseID] = engine
            return nil
        }
        if let refusal = registered {
            engine.handoff.drop()
            return refusal
        }
        // Only an admitted start moves the lease to this connection; a start
        // refused above leaves the owner of a running engine as it was.
        environment.leaseClaimProbe?()
        guard ledger.claimLease(profileID: profileID, leaseID: leaseID, for: engine.connection) else {
            // Stopped before it runs: the pipeline launches nothing and tears
            // the registration down.
            requestStop(engine, reason: .helperStopped)
            environment.scheduler.run { [self] in run(engine) }
            return .quiescing
        }
        // Only an admitted start says what the profile lists now, and before
        // the engine runs: no DNS starts on an approval that is not shortened.
        // Without its list nothing is known to be gone from the profile.
        if let listed {
            if let uid = engine.connection.uid {
                engine.recordApprovals(areNarrowed: decisions.withLock { ledger.narrowDNSApproval(uid: uid, profileID: profileID, to: listed) })
            }
        } else {
            engine.recordApprovals(areNarrowed: true)
        }
        environment.scheduler.run { [self] in run(engine) }
        return nil
    }

    func status(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: UnsafeRawBufferPointer,
        routeSliceSession: Bool = false
    ) -> EngineServiceAnswer<EngineStatusResult> {
        switch lookUp(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability) {
        case .failure(let code):
            return .failure(code)
        case .success(let engine):
            // A route-slice engine's status, which may carry slice-only
            // values, is answered only on a route-slice session.
            guard routeSliceSession || !engine.routeSlice else { return .failure(.conflict) }
            guard let status = engine.status() else { return .failure(.internalFailure) }
            if !routeSliceSession, status.exitReason?.isRouteSliceOnly == true { return .failure(.conflict) }
            if routeSliceSession, engine.routeSlice, let ledger {
                let retained = ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID).count
                let facts = engine.networkFacts
                // Before the driver: the end of a start is never older than
                // the driver's label beside it.
                let dns = engine.dnsFacts
                // A start that is over may still be removing what it added.
                // Asked before the driver, which is registered before the
                // start is forgotten.
                let isUndoing = dns.starting == nil && hasNamesStart(leaseID: leaseID, attemptID: attemptID)
                let driver = dnsDriver(leaseID: leaseID, attemptID: attemptID)
                let snapshot = driver?.snapshot
                let label: ResolverLifecycle.Label? = if let snapshot {
                    Self.shownLabel(snapshot.label, phase: snapshot.phase, isStarting: dns.starting != nil, hasEnded: dns.lastStart != nil)
                } else {
                    isUndoing ? ResolverLifecycle.Label.cleanupPending : dns.failedAtStart ? .dnsFailed : nil
                }
                guard let report = Self.networkReport(facts.report, failure: facts.failure, metadata: facts.metadata, retained: retained,
                                                      owners: facts.owners, takeoverFailed: facts.takeoverFailed,
                                                      takeoverFailedPrefixes: facts.takeoverFailedPrefixes,
                                                      dnsLabel: label,
                                                      dnsPlan: driver?.reportedPlan, dnsDiagnosis: snapshot?.diagnosis,
                                                      dnsHold: dns.hold, dnsProposal: dns.proposal, dnsChangedSinceConnect: dns.changedSinceConnect,
                                                      dnsStarting: dns.starting, dnsLastStart: dns.lastStart,
                                                      leftOutRoutes: engine.leftOutRoutes,
                                                      addedRoutes: engine.addedRoutes, addedDomains: engine.addedDomains,
                                                      unapprovedDomains: driver?.authorization.unapprovedDomains ?? [], heldDomains: driver?.heldDomains ?? [],
                                                      publishedDomains: driver?.publishedDomains ?? [], ownDNSServers: engine.ownDNSServers,
                                                      usesGatewayNames: engine.usesGatewayNames, usesGatewayRoutes: engine.usesGatewayRoutes,
                                                      localRanges: engine.localRanges,
                                                      requestedReconnects: engine.requestedReconnects),
                      let withReport = try? EngineStatusResult(engineState: status.engineState, interfaceName: status.interfaceName,
                                                               metadata: status.metadata, exitReason: status.exitReason,
                                                               diagnostics: status.diagnostics,
                                                               diagnosticsAppended: status.diagnosticsAppended, network: report,
                                                               cleanupComplete: status.cleanupComplete)
                else { return .success(status) }
                return .success(withReport)
            }
            return .success(status)
        }
    }

    func stop(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: UnsafeRawBufferPointer
    ) -> EngineServiceAnswer<EngineStopResult> {
        switch lookUp(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability) {
        case .failure(let code):
            return .failure(code)
        case .success(let engine):
            requestStop(engine, reason: nil)
            let state: EngineState = engine.isExited ? .exited : .stopping
            guard let result = try? EngineStopResult(engineState: state) else { return .failure(.internalFailure) }
            return .success(result)
        }
    }

    /// Tells an engine that is up to make a new connection with the sign-in
    /// it has. Only a route-slice engine: no other one carries traffic whose
    /// silence could be noticed. `requested` says only that the engine will be
    /// told. That it did reconnect because of it shows in the report's count.
    func reconnect(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: UnsafeRawBufferPointer
    ) -> EngineServiceAnswer<EngineReconnectResult> {
        switch lookUp(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability) {
        case .failure(let code):
            return .failure(code)
        case .success(let engine):
            guard engine.routeSlice else { return .failure(.conflict) }
            // An OpenVPN runner has no such command; it notices silence itself.
            guard engine.kind == .openConnect else { return .success(.notNow) }
            guard let claim = engine.claimReconnect(at: environment.now()) else { return .success(.notNow) }
            // The send may block on a full socket; never on the caller. What
            // was true for the caller can be over by then.
            environment.scheduler.run {
                try? engine.channel(for: claim)?.send(.reconnect(deadline: claim.deadline))
            }
            return .success(.requested)
        }
    }

    // MARK: The user's approval of names
    //
    // One decision at a time (`decisions`, taken before every other lock and
    // never inside one), so a yes and a taking back never overlap.

    /// Keeps the yes to exactly the proposal that `digest` names, for the
    /// user of `connection`. Nothing is published here. Names of a connection
    /// that has none in place start right after; any other name comes with the
    /// next connection.
    func approveDNS(profileID: ProfileID, leaseID: LeaseID, attemptID: AttemptID, digest: DNSProposalDigest,
                    capability: UnsafeRawBufferPointer, connection: EngineConnectionToken) -> EngineServiceAnswer<DNSApproveResult> {
        decisions.lock()
        defer { decisions.unlock() }
        switch lookUp(profileID: profileID, leaseID: leaseID, attemptID: attemptID, capability: capability) {
        case .failure(let code):
            return .failure(code)
        case .success(let engine):
            // The very connection that started it, and its user.
            guard let uid = connection.uid, engine.connection == connection else { return .failure(.notFound) }
            guard let ledger else { return .failure(.internalFailure) }
            guard let waiting = engine.dnsProposal else { return .success(.notWaiting) }
            guard waiting.digest == digest, waiting.uid == uid, waiting.counts(at: environment.now()) else { return .success(.changed) }
            // Saved outside the engine's lock: it writes to the disk. A stop or
            // a reconnect meanwhile changes nothing: the yes is to exactly the
            // servers and names the user saw, for a later connection.
            let next = ledger.dnsApprovals(uid: uid, profileID: profileID, now: environment.wallSeconds())
                .adding(waiting, profileID: profileID, at: environment.wallSeconds())
            guard let approval = next.approval else { return .success(next.isFull ? .full : .notSaved) }
            let written = ledger.saveDNSApproval(approval)
            if written == .full { return .success(.full) }
            if written == .unchanged { return .success(.notSaved) }
            // What is in place passes to this approval now, not at the next check.
            dnsDriver(leaseID: leaseID, attemptID: attemptID)?.control.approvalChanged()
            // It counts, but may not last: the app must not say either.
            guard written == .saved else { return .failure(.internalFailure) }
            // Said before the answer goes out, so no status after it misses it.
            if startNames(after: digest, in: engine, ledger: ledger) { return .success(.starting) }
            engine.answerDNSProposal(digest)
            return .success(.nextConnection)
        }
    }

    /// What is approved for the connection's user, and what waits.
    func dnsApproval(profileID: ProfileID, connection: EngineConnectionToken) -> EngineServiceAnswer<DNSApprovalResult> {
        guard let uid = connection.uid, let ledger else { return .failure(.internalFailure) }
        let approvals = ledger.dnsApprovals(uid: uid, profileID: profileID, now: environment.wallSeconds())
        guard approvals.user != .unreadable else { return .failure(.internalFailure) }
        let engine = lock.withLock { engines.values.first { $0.profileID == profileID && $0.connection == connection && !$0.isExited } }
        let proposal = engine?.readDNSProposal(at: environment.now()).flatMap { waiting in
            waiting.subject.wireNames.map {
                DNSApprovalResult.Proposal(digest: waiting.digest, names: $0, gateways: waiting.gateways, reason: approvals.reason(for: waiting.subject), inUse: approvals.grantCovers(waiting.subject, uid: uid))
            }
        }
        return .success(DNSApprovalResult(approvals: approvals.shown(profileID: profileID, uid: uid, wanted: engine?.wantedDNS), proposal: proposal))
    }

    /// Takes back what the connection's user approved for the profile. Needs
    /// no lease, and can be asked again: the answer is `cleaningUp` until its
    /// names are proven gone.
    func withdrawDNS(profileID: ProfileID, connection: EngineConnectionToken) -> EngineServiceAnswer<DNSWithdrawResult> {
        decisions.lock()
        defer { decisions.unlock() }
        guard let uid = connection.uid, let ledger else { return .failure(.internalFailure) }
        let taken = ledger.takeBackDNSApproval(uid: uid, profileID: profileID, now: environment.wallSeconds())
        for engine in lock.withLock({ engines.values.filter { $0.profileID == profileID && $0.connection.uid == uid } }) {
            // Also when it is not certain to last: it may count now. If it was
            // not saved, the yes still counts, and a start of its names goes on.
            if taken != .notSaved { engine.reopenDNSProposal() }
            // Only after that: `runNames` looks for the end of its start once
            // its driver is registered, so one of the two always takes it back.
            let control = dnsDriver(leaseID: engine.leaseID, attemptID: engine.attemptID)?.control
            switch taken {
            case .takenBack, .uncertain: control?.takeBack()
            case .absent, .notSaved: control?.approvalChanged()
            }
        }
        guard taken != .notSaved, taken != .uncertain else { return .success(.notSaved) }
        // Asked after the decision is on disk. A connect that read the old
        // one had written its record before that read, so it is seen here,
        // and its driver reads the decision before its first poll.
        if ledger.hasDNSResolver(profileID: profileID) { return .success(.cleaningUp) }
        return .success(taken == .absent ? .absent : .withdrawn)
    }

    /// The lease tuple first, then (lease, attempt): another lease's attempt
    /// ID answers exactly like an unknown one.
    private func lookUp(
        profileID: ProfileID,
        leaseID: LeaseID,
        attemptID: AttemptID,
        capability: UnsafeRawBufferPointer
    ) -> EngineServiceAnswer<SupervisedEngine> {
        guard let ledger else { return .failure(.internalFailure) }
        switch ledger.checkLease(profileID: profileID, leaseID: leaseID, capability: capability) {
        case .notFound:
            return .failure(.notFound)
        case .unavailable:
            return .failure(.quiescing)
        case .valid:
            break
        }
        let engine = lock.withLock { engines[leaseID] }
        guard let engine, engine.attemptID == attemptID else { return .failure(.notFound) }
        return .success(engine)
    }

    // MARK: Stops from the helper

    /// Stops every engine the connection started. Called when it is
    /// invalidated; never waits.
    func stopEngines(startedBy connection: EngineConnectionToken) {
        let owned = lock.withLock { engines.values.filter { $0.connection == connection } }
        for engine in owned {
            requestStop(engine, reason: .helperStopped)
        }
    }

    /// Lease removal, recovery and unregister. Starts the stop of the lease's
    /// engine, or the teardown of a journaled engine the supervisor does not
    /// hold, and returns `true` while either is still in progress. Never
    /// waits and never calls the ledger, so the coordinator may call it under
    /// its lock.
    func stopForLeaseRemoval(_ leaseID: LeaseID, journaled record: LeaseJournalSnapshot.Engine?) -> Bool {
        let engine: SupervisedEngine? = lock.withLock {
            guard let engine = engines[leaseID] else { return nil }
            if engine.isExited {
                engines[leaseID] = nil
                return nil
            }
            return engine
        }
        if let engine {
            requestStop(engine, reason: .helperStopped)
            return true
        }
        guard let record else { return lock.withLock { recovering.contains(leaseID) } }
        recoverJournaledEngine(leaseID: leaseID, record: record)
        return true
    }

    /// Tears down an engine known only from the journal (after a teardown
    /// whose journal write failed), on its own thread.
    func recoverJournaledEngine(leaseID: LeaseID, record: LeaseJournalSnapshot.Engine) {
        let first = lock.withLock { recovering.insert(leaseID).inserted }
        guard first else { return }
        environment.scheduler.run { [self] in
            defer { _ = lock.withLock { recovering.remove(leaseID) } }
            guard let ledger else { return }
            tearDownJournaled(leaseID: leaseID, record: record, ledger: ledger)
        }
    }

    /// Signals the journaled process only when every recorded fact still
    /// matches, sweeps the UID whatever the process ID, unlinks
    /// `client.p12` and clears the record (quarantining the UID if the sweep
    /// found survivors).
    private func tearDownJournaled(leaseID: LeaseID, record: LeaseJournalSnapshot.Engine, ledger: any EngineLeaseLedger) {
        let quiesced = quiesceJournaled(leaseID: leaseID, record: record, ledger: ledger)
        guard quiesced.released else { return }
        finishJournaled(leaseID: leaseID, record: record, swept: quiesced.swept, ledger: ledger)
    }

    /// Recovery phase 1 for one journaled engine: signal, sweep, remove the
    /// identity file and prove the engine released (its
    /// interface absent). No protection route is touched.
    private func quiesceJournaled(leaseID: LeaseID, record: LeaseJournalSnapshot.Engine,
                                  ledger: any EngineLeaseLedger) -> (released: Bool, swept: Bool) {
        // Pending from the start: a record kept by any later failure, the
        // final clear included, already blocks admission.
        ledger.markCleanupPending(leaseID: leaseID, attemptID: record.attemptID)
        if let process = record.process {
            signalJournaledProcess(process, uid: record.engineUID)
        }
        let swept = sweep(uid: record.engineUID, gid: record.engineGID)
        _ = ledger.removeEngineIdentityFile(leaseID: leaseID)
        // An orphan from the previous helper is not this helper's child; the
        // UID sweep is its reaping proof.
        let proven = released(unit: record.interfaceUnit, reaped: true, swept: swept)
        recordQuiesced(leaseID: leaseID, attemptID: record.attemptID, proven: proven)
        return (proven, swept)
    }

    /// Recovery phase 2 for one released journaled engine: its protection
    /// routes through the network section, then the record.
    private func finishJournaled(leaseID: LeaseID, record: LeaseJournalSnapshot.Engine, swept: Bool, ledger: any EngineLeaseLedger) {
        // DNS first: the resolver, then its guards. Any doubt keeps the
        // lease cleanup pending with its protections and record untouched.
        guard releaseDNS(leaseID: leaseID, attemptID: record.attemptID, ledger: ledger) else {
            return
        }
        guard releaseProtections(leaseID: leaseID, attemptID: record.attemptID, ledger: ledger) else {
            return
        }
        guard ledger.clearEngine(leaseID: leaseID, attemptID: record.attemptID, quarantining: swept ? nil : record.engineUID) else {
            return
        }
        releaseRouteSliceEngine(leaseID: leaseID, attemptID: record.attemptID)
        let (parked, previousCleared) = lock.withLock {
            let parked = parkedGenerations.removeValue(forKey: leaseID)
            let removed = previousHelperEngines.remove(leaseID) != nil
            releasingGenerations += 1
            return (parked, removed && previousHelperEngines.isEmpty)
        }
        defer { lock.withLock { releasingGenerations -= 1 } }
        if let parked { environment.releaseStagedRunner(at: parked) }
        if previousCleared { environment.removeUnreferencedGenerations() }
    }

    /// Helper start, before any request is served: tears down every
    /// journaled engine (the previous helper's interfaces went with its
    /// descriptors), then sweeps every reserved UID that has no user or
    /// group record and no journaled engine. A lookup error skips the UID. A
    /// UID is listed first and swept only when a process runs under it; a
    /// quarantined UID found empty is released, and one that keeps
    /// survivors is quarantined.
    ///
    /// Staged runner generations no engine holds are removed once no
    /// journaled engine from before this start remains: here when every
    /// record was cleared, otherwise when the last one is.
    ///
    /// Recovery has two phases: every journaled engine is
    /// quiesced and its interface proven absent before any protection route
    /// is deleted. Tunnel routes are not journaled, so while any interface
    /// survives the helper cannot tell what it still covers: every record
    /// holding protections is kept, cleanup pending; records holding none
    /// are cleared.
    func recoverAtStartup(journaled: [(leaseID: LeaseID, record: LeaseJournalSnapshot.Engine)]) {
        guard let ledger else { return }
        lock.withLock { previousHelperEngines = Set(journaled.map(\.leaseID)) }
        let quiesced = journaled.map { (entry: $0, state: quiesceJournaled(leaseID: $0.leaseID, record: $0.record, ledger: ledger)) }
        let everyEngineReleased = quiesced.allSatisfy(\.state.released)
        for (entry, state) in quiesced where state.released {
            guard everyEngineReleased || ledger.protectionRoutes(leaseID: entry.leaseID, attemptID: entry.record.attemptID).isEmpty else {
                continue
            }
            finishJournaled(leaseID: entry.leaseID, record: entry.record, swept: state.swept, ledger: ledger)
        }
        if journaled.isEmpty { environment.removeUnreferencedGenerations() }
        sweepReservedRange(excluding: Set(ledger.journaledEngineIdentities()), ledger: ledger)
    }

    /// Helper start with a journal that cannot be trusted, or a store that
    /// cannot be opened: no record can be torn down, but the range sweep
    /// does not depend on the journal, so every reserved UID with no
    /// directory record is still swept. Nothing is quarantined, since a
    /// degraded journal is never rewritten.
    func sweepReservedRangeWhileDegraded() {
        // No trusted records, so no key can be called unrecorded.
        lock.withLock { unrecordedReport = .unavailable }
        sweepReservedRange(excluding: [], ledger: nil)
    }

    /// M3 D2a: helper resolver keys that no committed record names, checked
    /// once after startup recovery and interrupted removals. Reported, never
    /// deleted; nil until the check ran.
    enum UnrecordedResolverReport: Equatable, Sendable {
        case keys([ResolverKey])
        /// The journal, a record or the store could not be read.
        case unavailable
    }

    var unrecordedResolverKeys: UnrecordedResolverReport? { lock.withLock { unrecordedReport } }

    /// Every engine's committed records count, held ones included; a record
    /// that cannot be interpreted makes the whole check unavailable.
    func checkUnrecordedResolverKeys() {
        let report = ledger.map { Self.unrecordedKeys(ledger: $0, session: environment.resolverStore) } ?? .unavailable
        lock.withLock { unrecordedReport = report }
    }

    private static func unrecordedKeys(ledger: any EngineLeaseLedger,
                                       session makeSession: () -> any ResolverStoreSession) -> UnrecordedResolverReport {
        var records: [ResolverLifecycleRecord] = []
        for engine in ledger.journaledEngines() {
            switch ledger.dnsRecords(leaseID: engine.leaseID, attemptID: engine.attemptID) {
            case .absent: continue
            case .records(let record): records.append(record)
            case .attemptMismatch, .unmappable: return .unavailable
            }
        }
        let session = makeSession()
        defer { session.close() }
        guard let keys = try? ResolverLifecycle.unrecorded(session: session, records: records) else { return .unavailable }
        return .keys(keys)
    }

    private func sweepReservedRange(excluding held: Set<UInt32>, ledger: (any EngineLeaseLedger)?) {
        for uid in LeaseJournalSnapshot.engineIdentities where !held.contains(uid) {
            guard environment.directory.lookup(uid) == .noRecord else { continue }
            let quarantined = ledger?.isQuarantined(uid) ?? false
            if let listed = try? environment.processes.processes(ownedBy: uid), listed.isEmpty {
                if quarantined { _ = ledger?.releaseQuarantine(uid) }
                continue
            }
            if sweep(uid: uid, gid: uid) {
                if quarantined { _ = ledger?.releaseQuarantine(uid) }
            } else if !quarantined {
                _ = ledger?.quarantine(uid)
            }
        }
    }

    /// Whether any engine is still running or being torn down. Exists for
    /// tests.
    var hasActiveEngines: Bool {
        lock.withLock { !recovering.isEmpty || engines.values.contains { !$0.isExited } }
    }

    /// Whether the helper could end without losing work of an engine: none
    /// runs, is torn down or waits for its cleanup. An engine that has exited
    /// stays in `engines` until its lease is removed, and does not count.
    ///
    /// An engine of an earlier helper that is never cleared keeps this at
    /// false for good. That is intended: an old helper that runs on is safer
    /// than one that ends with something left over.
    ///
    /// The periodic look at routes and protections needs no mark of its own: it
    /// writes only inside the network section and for an engine that is not
    /// over, and a teardown enters that section before its engine has exited.
    var isIdle: Bool {
        lock.withLock {
            guard recovering.isEmpty, engines.values.allSatisfy(\.isExited), routeSliceEngines.isEmpty,
                  previousHelperEngines.isEmpty, parkedGenerations.isEmpty, releasingGenerations == 0 else { return false }
            // A start of names can come to its turn after its engine is gone,
            // and the check of a descriptor comes before there is an engine.
            return dnsDrivers.isEmpty && namesStarts.isEmpty && !checksChannel
        }
    }

    private func requestStop(_ engine: SupervisedEngine, reason: EngineExitReason?) {
        carryOut(engine.requestStop(reason), for: engine)
    }

    private func carryOut(
        _ stop: (processID: Int32?, channel: (any TunnelChannel)?, startSent: Bool)?, for engine: SupervisedEngine
    ) {
        guard let pending = stop else { return }
        guard pending.processID != nil else {
            // Not launched yet: the pipeline abandons the start at its next
            // check and launches nothing.
            return
        }
        if pending.startSent, let channel = pending.channel {
            // The send may block on a full socket; never on the caller.
            environment.scheduler.run {
                try? channel.send(.stop)
            }
        }
        environment.scheduler.run(after: environment.stopTimeout) { [environment] in
            engine.killChild(environment.processes)
        }
    }

    // MARK: The engine's thread

    private func run(_ engine: SupervisedEngine) {
        if let ledger {
            if prepareAndLaunch(engine, ledger: ledger) {
                runEventStream(engine, ledger: ledger)
            }
            tearDown(engine, ledger: ledger)
        } else {
            engine.decide(.launchFailed)
            engine.handoff.drop()
            engine.openVPN?.channel.close()
            engine.markExited()
        }
    }

    /// Staging, reservation, interface, identity file and launch. Returns
    /// whether the runner was launched; otherwise the outcome is decided.
    private func prepareAndLaunch(_ engine: SupervisedEngine, ledger: any EngineLeaseLedger) -> Bool {
        // On every way out without a launch the app sees the end of the
        // channel at once. After one the runner has its own copy.
        defer { engine.openVPN?.channel.close() }
        guard !engine.shouldAbandon else { return false }
        // The engine executes exactly the generation it was handed and
        // verified; it holds that generation until teardown.
        let executablePath: String
        do {
            executablePath = try environment.staging(of: engine.kind).stagedRunnerPath()
            engine.attach(stagedRunner: executablePath)
            try environment.staging(of: engine.kind).verifyStagedRunner(at: executablePath)
        } catch {
            engine.decide(.runnerUntrusted)
            return false
        }
        guard !engine.shouldAbandon else { return false }

        let intent: EngineIntent
        switch reserve(engine, ledger: ledger) {
        case .failure(let reason):
            engine.decide(reason)
            return false
        case .success(let reserved):
            intent = reserved
        }
        guard !engine.shouldAbandon else { return false }

        let interface: any TunnelInterface
        switch openInterface(engine, intent: intent, ledger: ledger) {
        case .failure(let reason):
            engine.decide(reason)
            return false
        case .success(let opened):
            interface = opened
        }
        guard !engine.shouldAbandon, let reservation = engine.currentReservation else { return false }

        var identityDescriptor: Int32?
        if engine.handoff.hasClientIdentity {
            do {
                identityDescriptor = try engine.handoff.withPKCS12Bytes { bytes in
                    try ledger.writeEngineIdentityFile(
                        leaseID: engine.leaseID,
                        bytes: bytes,
                        uid: reservation.uid,
                        gid: reservation.gid
                    )
                }
                engine.markIdentityFileWritten()
            } catch {
                engine.markIdentityFileWritten()
                engine.decide(.identityFileFailed)
                return false
            }
            guard identityDescriptor != nil else {
                engine.decide(.identityFileFailed)
                return false
            }
        }
        defer { if let identityDescriptor { Darwin.close(identityDescriptor) } }

        let channel: any TunnelChannel
        let runnerDescriptor: Int32
        do {
            (channel, runnerDescriptor) = try environment.channels.makeChannel()
        } catch {
            engine.decide(.launchFailed)
            return false
        }
        engine.attach(channel: channel)
        defer { Darwin.close(runnerDescriptor) }
        let tunnelDescriptor: Int32
        do {
            tunnelDescriptor = try interface.duplicateDescriptor()
        } catch {
            engine.decide(.interfaceUnavailable)
            return false
        }
        defer { Darwin.close(tunnelDescriptor) }
        guard !engine.shouldAbandon else { return false }
        // The gateway is protected (or the start refused) before the runner
        // gets anything it could send toward the gateway.
        if engine.routeSlice {
            switch admitGateway(engine, interface: interface, ledger: ledger) {
            case .abandoned:
                if !engine.shouldAbandon { engine.decide(.helperStopped) }
                return false
            case .refused(let reason):
                engine.decide(reason)
                return false
            case .admitted(let deadline):
                // Again immediately before the launch.
                guard !engine.shouldAbandon else { return false }
                guard ledger.journaledAttempt(leaseID: engine.leaseID) == engine.attemptID else {
                    engine.decide(.helperStopped)
                    return false
                }
                guard environment.now() < deadline else {
                    engine.decide(.launchFailed)
                    return false
                }
            }
        }

        endAfterStartLimit(engine)
        guard !engine.shouldAbandon else { return false }
        let processID: Int32
        do {
            var launch = TunnelLaunch(
                kind: engine.kind,
                executablePath: executablePath,
                uid: reservation.uid,
                gid: reservation.gid,
                socketDescriptor: runnerDescriptor,
                tunnelDescriptor: tunnelDescriptor,
                identityDescriptor: identityDescriptor
            )
            if let openVPN = engine.openVPN {
                let launched = try openVPN.channel.withDescriptorForLaunch { descriptor in
                    launch.channelDescriptor = descriptor
                    return try environment.processes.launchTunnel(launch)
                }
                guard let launched else { throw TunnelInterfaceError.failed(errno: EBADF) }
                processID = launched
            } else {
                processID = try environment.processes.launchTunnel(launch)
            }
        } catch {
            engine.decide(.launchFailed)
            return false
        }
        engine.openVPN?.channel.close()
        if engine.markLaunched(processID) {
            // Stopped before the runner got anything: end it now.
            engine.killChild(environment.processes)
            return true
        }

        // Journal phase 2. A process that cannot be identified or journaled
        // is ended before it receives anything.
        guard let inspected = environment.processes.inspect(processID),
              ledger.recordEngineProcess(leaseID: engine.leaseID, attemptID: engine.attemptID, process: inspected.identity)
        else {
            engine.decide(.launchFailed)
            engine.killChild(environment.processes)
            return true
        }

        endAfterStartLimit(engine)
        // Stopped after the launch and before the start: the runner never
        // receives the cookie or passphrase. A stop arriving after this
        // check is answered by markStartSent below, after the start.
        guard !engine.shouldAbandon else {
            engine.handoff.drop()
            engine.killChild(environment.processes)
            return true
        }
        do {
            if let openVPN = engine.openVPN {
                try channel.send(.openVPNStart(OpenVPNStartCommand(
                    server: openVPN.server, transport: openVPN.transport, gatewayAddress: engine.gatewayAddress, leaseID: engine.leaseID,
                    attemptID: engine.attemptID, number: openVPN.number, trustDigest: openVPN.trustDigest)))
            } else if let command = try engine.handoff.makeTunnelStart() {
                try channel.send(command)
            }
        } catch {
            // The runner is gone or unusable; the stream reports how.
        }
        engine.handoff.drop()
        if engine.markStartSent() {
            try? channel.send(.stop)
            environment.scheduler.run(after: environment.stopTimeout) { [environment] in
                engine.killChild(environment.processes)
            }
        }
        return true
    }

    private enum Step<Value> {
        case success(Value)
        case failure(EngineExitReason)
    }

    /// Chooses a UID and a unit and journals them. The directory lookups and
    /// the process check run before the ledger call, which re-checks
    /// uniqueness under the coordinator lock.
    private func reserve(_ engine: SupervisedEngine, ledger: any EngineLeaseLedger) -> Step<EngineIntent> {
        releaseSweptQuarantine(ledger: ledger)
        var occupied = ledger.occupiedEngineResources()
        var skipped: Set<UInt32> = []
        var unitRetries = 0
        while let uid = firstFreeIdentity(occupied: occupied.identities.union(skipped)) {
            guard environment.directory.lookup(uid) == .noRecord,
                  (try? environment.processes.processes(ownedBy: uid))?.isEmpty == true
            else {
                skipped.insert(uid)
                continue
            }
            guard let unit = firstFreeUnit(occupied: occupied.units) else { return .failure(.interfaceUnavailable) }
            let intent = EngineIntent(leaseID: engine.leaseID, attemptID: engine.attemptID, interfaceUnit: unit, uid: uid, gid: uid)
            switch ledger.reserveEngine(intent) {
            case .reserved:
                engine.recordReservation(intent)
                return .success(intent)
            case .identityTaken:
                skipped.insert(uid)
            case .unitTaken:
                unitRetries += 1
                guard unitRetries <= Self.maximumReservationRetries else { return .failure(.interfaceUnavailable) }
            case .leaseUnavailable:
                return .failure(.helperStopped)
            case .notWritten:
                return .failure(.launchFailed)
            }
            occupied = ledger.occupiedEngineResources()
        }
        return .failure(.identityUnavailable)
    }

    private static let maximumReservationRetries = 64

    private func firstFreeIdentity(occupied: Set<UInt32>) -> UInt32? {
        LeaseJournalSnapshot.engineIdentities.first { !occupied.contains($0) }
    }

    private func firstFreeUnit(occupied: Set<Int>) -> Int? {
        LeaseJournalSnapshot.interfaceUnits.first { !occupied.contains($0) }
    }

    /// Connects the interface at the journaled unit; after `EBUSY` the next
    /// free unit is journaled before the next connect.
    private func openInterface(
        _ engine: SupervisedEngine,
        intent: EngineIntent,
        ledger: any EngineLeaseLedger
    ) -> Step<any TunnelInterface> {
        var current = intent
        var busy: Set<Int> = []
        while true {
            do {
                let interface = try environment.interfaces.openInterface(unit: current.interfaceUnit)
                guard interface.name.rawValue == "utun\(current.interfaceUnit)" else {
                    interface.close()
                    return .failure(.interfaceUnavailable)
                }
                engine.attach(interface: interface)
                return .success(interface)
            } catch TunnelInterfaceError.unitBusy {
                busy.insert(current.interfaceUnit)
            } catch {
                return .failure(.interfaceUnavailable)
            }
            guard !engine.shouldAbandon else { return .failure(.helperStopped) }
            var reserved = false
            while !reserved {
                let occupied = ledger.occupiedEngineResources().units.subtracting([current.interfaceUnit]).union(busy)
                guard let unit = firstFreeUnit(occupied: occupied) else { return .failure(.interfaceUnavailable) }
                let next = EngineIntent(leaseID: current.leaseID, attemptID: current.attemptID, interfaceUnit: unit, uid: current.uid, gid: current.gid)
                switch ledger.reserveEngine(next) {
                case .reserved:
                    current = next
                    engine.recordReservation(next)
                    reserved = true
                case .unitTaken:
                    busy.insert(unit)
                case .identityTaken, .leaseUnavailable:
                    return .failure(.helperStopped)
                case .notWritten:
                    return .failure(.launchFailed)
                }
            }
        }
    }

    // MARK: The runner's event stream

    private func runEventStream(_ engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        guard let channel = engine.currentChannel else { return }
        var stream = TunnelStreamState(now: environment.now)
        while true {
            let event: TunnelRunnerEvent
            do {
                event = try channel.nextEvent()
            } catch RunnerProtocolError.endOfStream {
                break
            } catch {
                violation(engine)
                break
            }
            switch stream.accept(event) {
            case .violation:
                violation(engine)
                return
            case .ignore:
                continue
            case .diagnostic(let line):
                engine.appendDiagnostic(line)
            case .tlsConnected:
                _ = ledger.removeEngineIdentityFile(leaseID: engine.leaseID)
            case .up(let sent):
                if engine.kind == .openVPN {
                    endAfterStartLimit(engine)
                    // Too late: the runner has its stop and ends.
                    guard !engine.shouldAbandon else { continue }
                }
                guard sent.gatewayAddress == engine.gatewayAddress, let metadata = engine.used(sent) else {
                    violation(engine)
                    return
                }
                switch reserveAddresses(metadata, for: engine) {
                case .reserved:
                    break
                case .taken:
                    end(engine, .invalidMetadata)
                    return
                case .unreadable:
                    end(engine, .interfaceUnavailable)
                    return
                }
                guard let interface = engine.currentInterface else {
                    end(engine, .interfaceUnavailable)
                    return
                }
                do {
                    try interface.applyHostAddresses(
                        ipv4: metadata.ipv4?.address,
                        ipv6: metadata.ipv6?.address,
                        mtu: metadata.mtu
                    )
                } catch {
                    end(engine, .interfaceUnavailable)
                    return
                }
                if engine.routeSlice {
                    engine.recordNetworkMetadata(metadata)
                    var deadline = environment.now().advanced(by: environment.networkApplyTimeout)
                    // Which of the two ended the attempt, the user is told.
                    let startLimitIsFirst = engine.openVPN.map { $0.deadline <= deadline } ?? false
                    if let openVPN = engine.openVPN { deadline = min(deadline, openVPN.deadline) }
                    // Up (published inside the section) or failed with the
                    // failure recorded; a failure ends the attempt through teardown.
                    guard applyRoutes(engine, metadata: metadata, sent: sent, interface: interface, deadline: deadline, ledger: ledger) else {
                        if startLimitIsFirst, engine.networkFacts.failure == .deadline { endAfterStartLimit(engine) }
                        end(engine, .networkApplyFailed)
                        return
                    }
                    watchRoutes(of: engine, ledger: ledger)
                    continue
                }
                engine.markUp(metadata: metadata, sent: sent)
            case .requestedReconnect(let deadline):
                guard engine.requestedReconnectRan(deadline: deadline) else {
                    violation(engine)
                    return
                }
            case .reconnecting:
                engine.markReconnecting()
                // Readiness and readback evidence from before the reconnect no longer counts.
                dnsDriver(leaseID: engine.leaseID, attemptID: engine.attemptID)?.control.reconnectStarted()
            case .offered(let sent):
                guard engine.kind == .openVPN else {
                    violation(engine)
                    return
                }
                switch engine.replaceOffers(with: sent) {
                // PRD #5 M2b: an offer that goes while the traffic stands in
                // this VPN is decided here.
                case .replaced, .notNow: break
                case .different:
                    violation(engine)
                    return
                }
            case .reconnected(let sent):
                guard sent.gatewayAddress == engine.gatewayAddress, let metadata = engine.used(sent) else {
                    violation(engine)
                    return
                }
                let applied = engine.appliedPair
                guard metadata.ipv4?.address == applied?.ipv4, metadata.ipv6?.address == applied?.ipv6 else {
                    end(engine, .ipChangedOnReconnect)
                    return
                }
                // The installed plan holds only while the facts it came from do.
                if engine.routeSlice {
                    engine.recordNetworkMetadata(metadata)
                    guard let previous = engine.currentMetadata, Self.sameRoutePolicy(previous, metadata),
                          engine.networkReport != nil else {
                        engine.recordNetworkFailure(.changed)
                        end(engine, .networkApplyFailed)
                        return
                    }
                    // Up again inside the section, keeping the current report:
                    // serialized with every takeover's refresh, never writing
                    // an older report back over one.
                    let deadline = environment.now().advanced(by: environment.networkApplyTimeout), dnsChanged = !Self.sameDNSPolicy(previous, metadata)
                    // First, no range the user leaves out may be on the tunnel.
                    let up: Result<Bool, RouteSliceApplier.Failure>? = network.withSection(until: deadline, now: environment.now) { _ in
                        if let failure = leftOutFailure(engine, metadata: metadata) { return .failure(failure) }
                        return .success(engine.markRoutedUp(metadata: metadata, sent: sent, report: nil, dnsChanged: dnsChanged))
                    }
                    switch up {
                    case .success(true)?: break
                    case .success(false)?: return
                    case .failure(let failure)?:
                        engine.recordNetworkFailure(failure)
                        end(engine, .networkApplyFailed)
                        return
                    case nil:
                        engine.recordNetworkFailure(.deadline)
                        end(engine, .networkApplyFailed)
                        return
                    }
                    // The DNS the attempt was authorized for must still be what the gateway pushed.
                    dnsDriver(leaseID: engine.leaseID, attemptID: engine.attemptID)?.control
                        .reconnected(dnsChanged: dnsChanged)
                    resumeNames(of: engine, ledger: ledger)
                    continue
                }
                engine.markUp(metadata: metadata, sent: sent)
            case .exited(let code):
                engine.decide(Self.exitReason(for: code))
                return
            }
        }
    }

    /// Any protocol violation: `engineCrashed`, then the runner is killed.
    private func violation(_ engine: SupervisedEngine) {
        end(engine, .engineCrashed)
    }

    /// Applies a route-slice engine's plan and publishes it up, in one
    /// network-section transaction: the lease becomes eligible for takeovers
    /// (connected in the table) only together with its published report, so
    /// a release's refresh always finds it. Up only if no stop or outcome
    /// arrived and the deadline has not passed. Returns false on any refusal
    /// or failure (recorded as the engine's network failure, with the report
    /// when the apply itself succeeded); the caller ends the engine and its
    /// teardown removes whatever was installed.
    private func applyRoutes(_ engine: SupervisedEngine, metadata: EngineNetworkMetadata, sent: EngineNetworkMetadata, interface: any TunnelInterface,
                             deadline: ContinuousClock.Instant, ledger: any EngineLeaseLedger) -> Bool {
        guard let tunnelIndex = environment.interfacePresence.index(of: interface.name.rawValue) else {
            engine.recordNetworkFailure(.unreadable)
            return false
        }
        let hosts = [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 }
        let leaseID = engine.leaseID, attemptID = engine.attemptID
        let routes = environment.routes, snapshot = environment.networkSnapshot
        let now = environment.now
        let ownUnit = engine.currentReservation?.interfaceUnit ?? -1
        // One transaction: plan against the table, apply, commit ownership.
        // Waiting for the section counts against the deadline.
        let outcome: Result<Bool, RouteSliceApplier.Failure>? = network.withSection(until: deadline, now: now) { table in
            // Every helper tunnel (the table's, this one, and every other
            // journaled engine's present interface) and every reserved host
            // address, so no helper row is ever read as an underlying route.
            guard let tunnels = helperTunnels(table, ownIndex: tunnelIndex, ownUnit: ownUnit, ledger: ledger) else { return .failure(.unreadable) }
            let helperHosts = self.helperHosts(adding: hosts)
            let inputs = {
                // The routing table is read last, so it is the freshest input.
                let lans = snapshot.localNetworks(), resolvers = snapshot.systemResolvers(), journaled = ledger.allProtectionRoutes()
                let v4 = try? routes.routes(of: .ipv4), v6 = try? routes.routes(of: .ipv6)
                return RouteSlicePlan.Input(
                    leaseID: leaseID, metadata: metadata, leftOutRoutes: engine.leftOutRoutes, addedRoutes: engine.addedRoutes,
                    tunnelIndex: tunnelIndex, helperTunnelInterfaces: tunnels,
                    helperTunnelHosts: helperHosts, localNetworks: lans, systemResolvers: resolvers,
                    kernelRoutes: v4.flatMap { a in v6.map { a + $0 } }, journaledProtections: journaled)
            }
            var applier = RouteSliceApplier(
                leaseID: leaseID, attemptID: attemptID, table: routes, ledger: ledger, inputs: inputs,
                deadline: deadline, now: now, stopRequested: { engine.shouldAbandon })
            applier.crossLease = table.context(planning: leaseID, gateway: metadata.gatewayAddress)
            applier.repointsEnabled = network.repointsEnabled
            applier.holderAttempts = Dictionary(table.attempts.map { ($0.leaseID, $0.attemptID) }, uniquingKeysWith: { first, _ in first })
            // Revalidated after the wait and before every write.
            applier.revalidate = { ledger.journaledAttempt(leaseID: leaseID) == attemptID }
            var repointed: [RouteSliceApplier.Repoint] = []
            var protected: [RouteSlicePlan.CrossLeasePlan.PlannedProtection] = []
            do throws(RouteSliceApplier.Failure) {
                var report = try applier.apply(repointed: &repointed, protected: &protected)
                engine.recordNetworkOwners(owners(in: report.plan))
                environment.routePublicationProbe?()
                // M3 D2c-2: scoped DNS is added (or deliberately skipped)
                // before the attempt is published up, in this same section.
                let dnsStart = startDNS(engine, metadata: metadata, interface: interface, tunnelIndex: tunnelIndex, report: report,
                                        capacity: Self.dnsRouteCapacity(report), helperHosts: helperHosts, helperTunnels: tunnels,
                                        owned: table.view, deadline: deadline, ledger: ledger, stands: { !engine.shouldAbandon })
                if case .hardFailure(let left) = dnsStart {
                    // Nothing recorded: the attempt ends, its routes (and any
                    // DNS server route not proven gone) tracked for teardown
                    // like any refused publication.
                    report.dnsServerRoutes = left
                    table.trackUnpublished(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex,
                                           gateway: metadata.gatewayAddress, report: report)
                    engine.recordUnpublishedReport(report)
                    return .success(false)
                }
                var dnsDriver: DNSDriver?
                switch dnsStart {
                case .started(let driver, let routes): dnsDriver = driver; report.dnsServerRoutes = routes
                case .failed: engine.recordDNSFailedAtStart()
                case .skipped(let hold): engine.recordDNSHold(hold)
                case .hardFailure: break
                }
                // Takeover-eligible (connected) only once published; a refused
                // publication keeps what it verified tracked for teardown.
                // The ranges the user leaves out are proven off the tunnel
                // first, with every route this attempt writes in place.
                let leftOut = leftOutFailure(engine, metadata: metadata, tunnelIndex: tunnelIndex)
                guard leftOut == nil, engine.markRoutedUp(metadata: metadata, sent: sent, report: report, deadline: deadline, now: now) else {
                    // Never started: teardown claims the driver's lifecycle.
                    dnsDriver?.control.requestStop()
                    _ = dnsDriver?.control.finish()
                    table.trackUnpublished(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex,
                                           gateway: metadata.gatewayAddress, report: report)
                    engine.recordNetworkFailure(leftOut ?? (engine.shouldAbandon ? .stopped : .deadline), report: report)
                    return .success(false)
                }
                table.commitConnect(leaseID: leaseID, attemptID: attemptID, tunnelIndex: tunnelIndex, metadata: metadata,
                                    leftOutRoutes: engine.leftOutRoutes, addedRoutes: engine.addedRoutes, report: report)
                if let dnsDriver { launch(dnsDriver, for: engine, ledger: ledger) }
                return .success(true)
            } catch {
                // Verified re-points and protections stand whatever failed
                // after them: the table names them, so this engine's release
                // decides each by need (and keeps any other holder's record
                // another lease still needs).
                table.adopt(repointed: repointed, planned: false)
                table.adopt(shared: [], new: protected)
                return .failure(error)
            }
        }
        switch outcome {
        case .success(let published):
            return published
        case .failure(let failure):
            engine.recordNetworkFailure(failure)
            return false
        case nil:
            engine.recordNetworkFailure(.deadline)
            return false
        }
    }

    /// Every tunnel of this helper; nil when one could not be read. Inside
    /// the network section.
    private func helperTunnels(_ table: NetworkOwnership.Table, ownIndex: UInt32, ownUnit: Int, ledger: any EngineLeaseLedger) -> Set<UInt32>? {
        RouteSliceAdmission.helperTunnels(table: table.tunnelIndices, ownIndex: ownIndex, ownUnit: ownUnit,
                                          journaledUnits: ledger.journaledEngines().map(\.interfaceUnit), presence: environment.interfacePresence)
    }

    /// Every reserved tunnel address of this helper, with `hosts`.
    private func helperHosts(adding hosts: [IPAddressLiteral]) -> [IPAddressLiteral] {
        lock.withLock { addressReservations.values.reduce(into: Set(hosts)) { $0.formUnion($1) } }.sorted { $0.rawValue < $1.rawValue }
    }

    /// Why `engine` may not be published up: a range its user leaves out is
    /// on the tunnel, or that could not be ruled out. Inside the network section.
    private func leftOutFailure(_ engine: SupervisedEngine, metadata: EngineNetworkMetadata, tunnelIndex: UInt32? = nil) -> RouteSliceApplier.Failure? {
        guard !engine.leftOutRoutes.isEmpty else { return nil }
        guard let index = tunnelIndex ?? engine.interfaceName.flatMap({ environment.interfacePresence.index(of: $0.rawValue) })
        else { return .unreadable }
        return LeftOutRoutes(ranges: engine.leftOutRoutes, tunnelIndex: index,
                             hosts: [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 }).failure(table: environment.routes)
    }

    /// Reads the connected attempt's split routes back every
    /// `routeCheckInterval` until it ends, inside the network section, so no
    /// takeover, release or reconnect overlaps a read. A route that a new
    /// local network holds is taken out first, and comes back when that
    /// network is gone. The protections follow the Mac to another router,
    /// also while the transport reconnects: it needs them to get through.
    /// A loss of a split route is never
    /// repaired: the attempt ends as after a changed route policy, and its
    /// teardown removes the resolver, guards and protections as always.
    private func watchRoutes(of engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        environment.scheduler.run(after: environment.routeCheckInterval) { [weak self, weak engine] in
            guard let self, let engine else { return }
            switch engine.routeCheck {
            case .over: return
            case .skipped: break
            case .due: checkRoutes(of: engine, ledger: ledger)
            }
            followNetwork(beside: engine, ledger: ledger)
            watchRoutes(of: engine, ledger: ledger)
        }
    }

    private func checkRoutes(of engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        let routes = environment.routes, processes = environment.processes, snapshot = environment.networkSnapshot
        _ = network.withSection { table in
            guard let restorable = provenRoutes(of: engine, table: &table) else { return }
            let facts = NetworkOwnership.ReleaseFacts(ledger: ledger, routes: routes, snapshot: snapshot)
            guard let restored = table.restore(restorable, leaseID: engine.leaseID, attemptID: engine.attemptID, facts: facts) else { return }
            // One that wrote nothing leaves the report as it was: not back
            // yet. What was verified before a failed write is reported.
            if !restored.report.failed || !restored.report.added.isEmpty {
                engine.refreshNetworkReport(restored.report, owners: restored.report.plan.map(owners(in:)) ?? [:], released: engine.leaseID)
                engine.recordRestored(restorable.subtracting(table.lease(engine.leaseID)?.withheld ?? []))
            }
            if restored.unproven, engine.claimEnd(unproven: restored.report.leftOut ?? .routesUnverified) { engine.killChild(processes) }
        }
    }

    /// Lost once the name is free or names another interface.
    private static func interfaceStanding(
        _ name: TunnelInterfaceName?, index: UInt32, presence: any InterfacePresenceObserver
    ) -> RouteStanding {
        guard let name else { return .lost }
        if let current = presence.index(of: name.rawValue) { return current == index ? .standing : .lost }
        return presence.observe(name.rawValue) == .absent ? .lost : .unreadable
    }

    /// Points the protections of every VPN at the Mac's present way out, in a
    /// transaction of its own. `engine` only gives the moment: the other
    /// VPNs' looks find nothing left to do.
    private func followNetwork(beside engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        let routes = environment.routes, processes = environment.processes, snapshot = environment.networkSnapshot
        _ = network.withSection { table in
            guard engine.routeCheck != .over, let lease = table.lease(engine.leaseID), lease.attemptID == engine.attemptID,
                  let tunnels = helperTunnels(table, ownIndex: lease.tunnelIndex, ownUnit: engine.currentReservation?.interfaceUnit ?? -1,
                                              ledger: ledger) else { return }
            let facts = NetworkOwnership.ReleaseFacts(ledger: ledger, routes: routes, snapshot: snapshot, repointsEnabled: network.repointsEnabled)
            let followed = table.follow(facts: facts, helperTunnels: tunnels, observer: .init(leaseID: engine.leaseID, attemptID: engine.attemptID))
            if let holder = followed.unresolvedHolder { ledger.markCleanupPending(leaseID: holder.leaseID, attemptID: holder.attemptID) }
            guard !followed.unproven.isEmpty else { return }
            let affected = lock.withLock { engines.values.filter { followed.unproven.contains($0.leaseID) } }
            for engine in affected where engine.claimEnd(unproven: .routesUnverified) { engine.killChild(processes) }
        }
    }

    /// One look at the connected attempt's routes, inside the network section.
    /// Nil when they were not all proven in place, or the engine is not up;
    /// what that means for the attempt is done. Otherwise the ranges that a
    /// local network gave back.
    private func provenRoutes(of engine: SupervisedEngine, table: inout NetworkOwnership.Table) -> Set<IPPrefix>? {
        let routes = environment.routes, processes = environment.processes, snapshot = environment.networkSnapshot
        // Asked again: the wait for the section can be long.
        guard engine.routeCheck == .due else { return nil }
        var restorable: Set<IPPrefix> = []
        func look(_ localNetworks: [LocalNetwork]?, deletes: Bool = true) -> RouteStanding? {
            let settlement = table.settleLocalNetworks(
                leaseID: engine.leaseID, attemptID: engine.attemptID,
                localNetworks: localNetworks, yields: snapshot.yields, deletes: deletes, table: routes)
            if let settlement { engine.recordLocalNetworks(settlement) }
            restorable = settlement?.restorable ?? []
            guard let owned = table.splitRoutes(leaseID: engine.leaseID, attemptID: engine.attemptID),
                  let lease = table.lease(engine.leaseID) else { return nil }
            let leftOut = LeftOutRoutes(ranges: lease.leftOutRoutes, tunnelIndex: lease.tunnelIndex, hosts: lease.hosts)
            return (settlement ?? .init()).standing(owned, leftOut: leftOut, tunnels: table.tunnelIndices, table: routes)
        }
        let localNetworks = snapshot.attachedNetworks()
        guard var standing = look(localNetworks) else { return nil }
        // A local network that arrives between the two reads takes its
        // range as if the route were lost: one more look with it known,
        // which deletes nothing.
        if standing == .lost, let now = snapshot.attachedNetworks(), localNetworks.map(Set.init) != Set(now) {
            guard let again = look(now, deletes: false) else { return nil }
            standing = again
        }
        // An OpenVPN server can push no route at all, and then nothing else
        // shows that the tunnel is gone.
        if engine.kind == .openVPN, standing == .standing || standing == .unreadable, let lease = table.lease(engine.leaseID) {
            switch Self.interfaceStanding(engine.interfaceName, index: lease.tunnelIndex, presence: environment.interfacePresence) {
            case .standing: break
            case let other: standing = other
            }
        }
        if engine.claimEnd(after: standing) { engine.killChild(processes) }
        guard standing == .standing, engine.routeCheck == .due else { return nil }
        return restorable
    }

    /// Admission of a route-slice engine, in one network-section
    /// transaction before its launch: the lease becomes a connecting, live
    /// gateway in the table; if a helper route covers its gateway (another
    /// lease's tunnel route, or any row on a helper tunnel), the gateway's
    /// protection is installed under this lease, or an identical installed
    /// one referenced. Returns the refusal when the gateway cannot be
    /// protected (`gatewayRouteUnusable`); the earlier leases' routes are
    /// never touched. Anything written is released by this engine's teardown.
    enum Admission {
        /// Admitted; the launch must still happen before `deadline`.
        case admitted(deadline: ContinuousClock.Instant)
        case refused(EngineExitReason)
        /// A stop arrived (or the attempt is no longer its record's): the
        /// start is abandoned like any other stopped start.
        case abandoned
    }

    private func admitGateway(_ engine: SupervisedEngine, interface: any TunnelInterface, ledger: any EngineLeaseLedger) -> Admission {
        let leaseID = engine.leaseID, attemptID = engine.attemptID, gateway = engine.gatewayAddress
        let routes = environment.routes, presence = environment.interfacePresence, now = environment.now
        let ownIndex = presence.index(of: interface.name.rawValue)
        let ownUnit = engine.currentReservation?.interfaceUnit ?? -1
        let deadline = now().advanced(by: environment.networkApplyTimeout)
        // Stop, attempt identity and deadline: on entry, after the reads
        // (before any write) and after the writes.
        func current() -> Admission? {
            if engine.shouldAbandon || ledger.journaledAttempt(leaseID: leaseID) != attemptID { return .abandoned }
            return now() < deadline ? nil : .refused(.launchFailed)
        }
        let outcome: Admission? = network.withSection(until: deadline, now: now) { table in
            if let stale = current() { return stale }
            table.admit(.init(leaseID: leaseID, attemptID: attemptID, tunnelIndex: ownIndex, gateway: gateway))
            guard let tunnels = RouteSliceAdmission.helperTunnels(
                table: table.tunnelIndices, ownIndex: ownIndex, ownUnit: ownUnit,
                journaledUnits: ledger.journaledEngines().map(\.interfaceUnit), presence: presence) else { return .refused(.gatewayRouteUnusable) }
            let v4 = try? routes.routes(of: .ipv4), v6 = try? routes.routes(of: .ipv6)
            let input = RouteSliceAdmission.Input(
                leaseID: leaseID, gateway: gateway, helperTunnelInterfaces: tunnels, kernelRoutes: v4.flatMap { a in v6.map { a + $0 } },
                journaledProtections: ledger.allProtectionRoutes(), ownership: table.view)
            // An unknown read cannot show the gateway uncovered: refuse.
            guard let decision = try? RouteSliceAdmission.decide(input) else { return .refused(.gatewayRouteUnusable) }
            if let stale = current() { return stale }
            switch decision {
            case .notCovered, .reusesForeignHost:
                return .admitted(deadline: deadline)
            case .share(let existing):
                // The holder's own record, applied, as the table names it.
                guard let holderAttempt = table.attempt(of: existing.holder),
                      ledger.protectionRoutes(leaseID: existing.holder, attemptID: holderAttempt).contains(existing.record) else {
                    return .refused(.gatewayRouteUnusable)
                }
                table.reference(existing.record, by: leaseID)
                return .admitted(deadline: deadline)
            case .unprotectable:
                return .refused(.gatewayRouteUnusable)
            case .install(let record):
                guard NetworkOwnership.install(record, holder: .init(leaseID: leaseID, attemptID: attemptID), ledger: ledger, routes: routes) else {
                    // The record is this attempt's own and nothing depends on
                    // it yet: the guarded cleanup prunes it at once (an
                    // ambiguous one is kept for teardown, fail closed).
                    let held = ledger.protectionRoutes(leaseID: leaseID, attemptID: attemptID)
                    _ = ProtectionCleanup.run(held, keys: [record.key], table: routes) {
                        ledger.updateProtectionRoutes(leaseID: leaseID, attemptID: attemptID, routes: $0)
                    }
                    return .refused(.gatewayRouteUnusable)
                }
                // Applied and journaled: tracked before any later check, so
                // the normal release removes it whatever happens next.
                var applied = record
                applied.phase = .applied
                table.view.protections.append(.init(holder: leaseID, record: applied, references: [leaseID]))
                return current() ?? .admitted(deadline: deadline)
            }
        }
        // The section stayed busy past the deadline.
        return outcome ?? .refused(.launchFailed)
    }

    /// The wire report for a route-slice engine: the current plan (the
    /// connect apply, refreshed by each takeover), what this attempt
    /// installed (zero if applying never succeeded), the first failure (or
    /// else a failed takeover), and the DNS facts of the latest pushed
    /// metadata. Nil before any metadata arrived and while applying has
    /// neither succeeded nor failed. An owner skip names the owner's profile
    /// from `owners`; one whose owner is not there (a table entry with no
    /// engine, which only tests make) is omitted. A prefix this attempt
    /// installed is never listed as skipped.
    static func networkReport(_ report: RouteSliceApplier.Report?, failure: RouteSliceApplier.Failure?,
                              metadata: EngineNetworkMetadata?, retained: Int, owners: [LeaseID: ProfileID] = [:],
                              takeoverFailed: Bool = false, takeoverFailedPrefixes: Set<IPPrefix> = [],
                              dnsLabel: ResolverLifecycle.Label? = nil, dnsPlan: EngineNetworkReport.DNSPlan? = nil,
                              dnsDiagnosis: EngineNetworkReport.DNSDiagnosis? = nil,
                              dnsHold: EngineNetworkReport.DNSHold? = nil, dnsProposal: DNSProposalDigest? = nil, dnsChangedSinceConnect: Bool = false,
                              dnsStarting: DNSProposalDigest? = nil, dnsLastStart: EngineNetworkReport.DNSLastStart? = nil, leftOutRoutes: [IPPrefix] = [],
                              addedRoutes: [IPPrefix] = [], addedDomains: [DNSDomain] = [],
                              unapprovedDomains: [DNSDomain] = [], heldDomains: [DNSDomain] = [], publishedDomains: [DNSDomain] = [],
                              ownDNSServers: [IPAddressLiteral] = [], usesGatewayNames: Bool = true, usesGatewayRoutes: Bool = true, localRanges: [IPPrefix: LocalRange] = [:],
                              requestedReconnects: Int = 0) -> EngineNetworkReport? {
        guard let metadata, report != nil || failure != nil else { return nil }
        let dns = RouteSlicePlan.dnsNotApplied(metadata)
        let requested = RouteSliceDNSPlan.domains(metadata, added: addedDomains), skippedDomains = requested.skipped
        let dnsState: EngineNetworkReport.DNSState?
        if let dnsLabel {
            // A driver still proving readiness shows nothing.
            dnsState = Self.dnsState(dnsLabel)
        } else if report != nil, failure == nil, !metadata.dnsServers.isEmpty || !requested.isEmpty || !skippedDomains.isEmpty {
            // M3 D2b/D5: from the apply outcome and the names alone, so
            // takeovers and rebuilds keep it. Held: something could be
            // published; not applied: no server, or every domain skipped.
            dnsState = !metadata.dnsServers.isEmpty && !requested.isEmpty ? .publicationHeld : .notApplied
        } else {
            dnsState = nil
        }
        let shownPlan: EngineNetworkReport.DNSPlan? = switch dnsState {
        case .configured?, .failed?, .failedCleanupPending?, .cleanupPending?: dnsPlan
        case .publicationHeld?, .notApplied?, nil: nil
        }
        var all: [EngineNetworkReport.Skipped] = []
        if let report {
            all = report.plan.skipped.map { .init(prefix: $0.prefix, reason: wireReason($0.reason)) }
            // A key the plan found held by a foreign row is the same skip as
            // an add refused with EEXIST.
            for skip in report.plan.crossLease?.skipped ?? [] {
                switch skip.reason {
                case .foreignRoute: all.append(.init(prefix: skip.prefix, reason: .foreignRoute))
                case .ownedByOtherProfile(let owner):
                    if takeoverFailedPrefixes.contains(skip.prefix) {
                        all.append(.init(prefix: skip.prefix, reason: .takeoverFailed))
                    } else if let profile = owners[owner] {
                        all.append(.owned(skip.prefix, by: profile))
                    }
                }
            }
            all += report.foreignRoutes.map { .init(prefix: $0.prefix, reason: .foreignRoute) }
            let installed = Set(report.installed.map(\.prefix))
            all.removeAll { installed.contains($0.prefix) || localRanges[$0.prefix] != nil }
            // One that is still installed is listed too: the local network
            // cannot be reached.
            all = localRanges.sorted { $0.key.rawValue < $1.key.rawValue }
                .map { .init(prefix: $0.key, reason: $0.value.skipReason) } + all
        }
        // Those that may be outside the VPN because of a local network come
        // first: the app warns while it sees one, so a full list must not
        // hide them all.
        let isLocal = { (skip: EngineNetworkReport.Skipped) in
            [.localNetwork, .localNetworkUnreachable, .localNetworkGone].contains(skip.reason)
        }
        // One reason per name, and none for a published one: the approval
        // itself can hold a name that the profile's list had no room for. With
        // such names the list could pass the wire's limit; that never costs
        // the report.
        var leftNames: [EngineNetworkReport.SkippedDNSDomain] = heldDomains.map { .init(domain: $0, reason: .heldByOtherVPN) }
        leftNames += skippedDomains.map { .init(domain: $0.domain, reason: wireDomainReason($0.reason)) }
        leftNames += unapprovedDomains.map { .init(domain: $0, reason: .notApproved) }
        var listed = Set(publishedDomains)
        leftNames.removeAll { !listed.insert($0.domain).inserted }
        // Names that only the approval has come last. The app takes a name that
        // it asked for as published when it is not listed, and those all fit.
        let asked = Set(requested.pushed + skippedDomains.map(\.domain) + addedDomains)
        leftNames = leftNames.filter { asked.contains($0.domain) } + leftNames.filter { !asked.contains($0.domain) }
        // One that waits for the user comes first, before the held ones: the
        // app asks while it sees one, so a full list must not hide them all.
        if let waiting = leftNames.firstIndex(where: { $0.reason == .notApproved }) { leftNames.insert(leftNames.remove(at: waiting), at: 0) }
        leftNames = Array(leftNames.prefix(EngineNetworkReport.maximumDNSDomains))
        let shown = Array((all.filter(isLocal) + all.filter { !isLocal($0) }).prefix(EngineNetworkReport.maximumSkipped))
        return try? EngineNetworkReport(
            installedRouteCount: report.map { $0.installed.count + $0.dnsServerRoutes.count } ?? 0,
            // Cumulative over the attempt's takeovers, so clamped at the wire
            // bound: an over-bound count never costs the whole report.
            protectionRouteCount: min(report?.installedProtectionCount ?? 0, EngineNetworkReport.maximumCount),
            reusedHostRouteCount: report?.plan.reusedHostRoutes.count ?? 0, retainedProtectionCount: retained,
            skipped: shown, skippedOverflow: all.count - shown.count,
            dnsServersNotApplied: dns.servers, dnsDomainsNotApplied: dns.domains,
            failure: failure.map(wireFailure) ?? (takeoverFailed ? .takeoverFailed : nil),
            dns: dnsState, dnsPlan: shownPlan,
            dnsSkippedDomains: dnsState == nil ? [] : leftNames,
            // Only beside a lifecycle state: the apply-derived states and a
            // driver still proving readiness carry none.
            dnsDiagnosis: dnsLabel.flatMap(Self.dnsState) == nil ? nil : dnsDiagnosis,
            dnsHold: dnsState == .publicationHeld ? dnsHold : nil, dnsProposal: dnsState == nil || dnsChangedSinceConnect ? nil : dnsProposal,
            dnsChangedSinceConnect: dnsState != nil && dnsChangedSinceConnect,
            dnsStarting: dnsState == nil ? nil : dnsStarting, dnsLastStart: dnsState == nil ? nil : dnsLastStart, leftOutRoutes: leftOutRoutes,
            addedRoutes: addedRoutes, addedDomains: addedDomains, ownDNSServers: ownDNSServers,
            usesGatewayNames: usesGatewayNames, usesGatewayRoutes: usesGatewayRoutes, requestedReconnects: min(requestedReconnects, Int(UInt16.max)))
    }

    /// M3 D5: the published plan as the status reports it. Nil only if it
    /// breaks the wire bounds, which metadata bounds rule out (tested).
    static func reportedPlan(_ plan: RouteSliceDNSPlan.Plan) -> EngineNetworkReport.DNSPlan? {
        try? EngineNetworkReport.DNSPlan(
            servers: plan.servers, matchDomainCount: plan.matchDomains.count, firstMatchDomain: plan.matchDomains.first,
            skippedServers: plan.skippedServers.map { .init(server: $0.server, reason: wireServerReason($0.reason)) })
    }

    static func wireServerReason(_ reason: RouteSliceDNSPlan.ServerReason) -> EngineNetworkReport.DNSServerSkipReason {
        switch reason {
        case .familyUnavailable: .familyUnavailable
        case .linkLocal: .linkLocal
        case .specialPurpose: .specialPurpose
        case .systemResolver: .systemResolver
        case .excluded: .excluded
        case .localNetwork: .localNetwork
        case .gateway: .gateway
        case .helperHost: .helperHost
        case .protected: .protected
        case .routedElsewhere: .routedElsewhere
        case .noUsableRoute: .noUsableRoute
        case .overCap: .overCap
        }
    }

    static func wireDomainReason(_ reason: RouteSliceDNSPlan.DomainReason) -> EngineNetworkReport.DNSDomainSkipReason {
        switch reason {
        case .specialPurpose: .specialPurpose
        case .requiresVPNWideDNS: .requiresVPNWideDNS
        case .tooMany: .tooMany
        case .serversUnreachable: .serversUnreachable
        }
    }

    /// A driver's label as the status shows it. A start of names is told until
    /// its end, so while its driver proves readiness it is shown as before the
    /// driver (nil). Once it is over, names without a label are on their way
    /// out. A driver of the connect shows nothing in either phase.
    static func shownLabel(_ label: ResolverLifecycle.Label, phase: DNSDriver.Phase, isStarting: Bool, hasEnded: Bool) -> ResolverLifecycle.Label? {
        guard label == .none, phase != .other, isStarting || hasEnded else { return label }
        return isStarting && phase == .proving ? nil : .cleanupPending
    }

    /// M3 D2c-2: a DNS driver's lifecycle label on the wire. Nothing is
    /// shown while a publication is still proving readiness.
    static func dnsState(_ label: ResolverLifecycle.Label) -> EngineNetworkReport.DNSState? {
        switch label {
        case .none: nil
        case .dnsConfigured: .configured
        case .dnsFailed: .failed
        case .dnsFailedCleanupPending: .failedCleanupPending
        case .cleanupPending: .cleanupPending
        }
    }

    static func wireReason(_ reason: RouteSlicePlan.SkipReason) -> EngineNetworkReport.SkipReason {
        switch reason {
        case .requiresFullTunnel: .requiresFullTunnel
        case .specialPurpose: .specialPurpose
        case .excluded: .excluded
        case .localNetwork: .localNetwork
        case .familyUnavailable: .familyUnavailable
        case .unprotectable: .unprotectable
        case .overCap: .overCap
        }
    }

    static func wireFailure(_ failure: RouteSliceApplier.Failure) -> EngineNetworkReport.Failure {
        switch failure {
        case .refused(let refusal):
            switch refusal {
            case .localNetworksUnknown: .localNetworksUnknown
            case .resolversUnknown: .resolversUnknown
            case .routesUnknown: .routesUnknown
            case .metadataOverflow: .metadataOverflow
            case .invalidInput: .invalidInput
            case .tooManyProtections: .tooManyProtections
            case .limitExceeded: .limitExceeded
            }
        case .changed: .changed
        case .deadline: .deadline
        case .stopped: .stopped
        case .journalWrite: .journalWrite
        case .routeWrite: .routeWrite
        case .unreadable: .unreadable
        case .routesLost: .routesLost
        case .routesUnverified: .routesUnverified
        case .leftOutRouted: .leftOutRouted
        }
    }

    /// The metadata a scoped DNS authorization depends on (M3 D2c-2). Search
    /// names that are not used, and their mark, are only shown: a server that
    /// sends them at one reconnect and not at the next changes no name in use.
    static func sameDNSPolicy(_ a: EngineNetworkMetadata, _ b: EngineNetworkMetadata) -> Bool {
        Set(a.dnsServers) == Set(b.dnsServers) && Set(a.splitDNSDomains) == Set(b.splitDNSDomains)
            && a.defaultDomain == b.defaultDomain
            && a.overflow.subtracting(.searchDomains) == b.overflow.subtracting(.searchDomains)
    }

    /// Whether two metadata values would yield the same route plan inputs
    /// (includes, excludes, assignments, gateway, route truncation). DNS-only
    /// changes, DNS overflow included, are not route-affecting.
    static func sameRoutePolicy(_ a: EngineNetworkMetadata, _ b: EngineNetworkMetadata) -> Bool {
        Set(a.ipv4SplitInclude) == Set(b.ipv4SplitInclude) && Set(a.ipv4SplitExclude) == Set(b.ipv4SplitExclude)
            && Set(a.ipv6SplitInclude) == Set(b.ipv6SplitInclude) && Set(a.ipv6SplitExclude) == Set(b.ipv6SplitExclude)
            && a.ipv4 == b.ipv4 && a.ipv6 == b.ipv6 && a.gatewayAddress == b.gatewayAddress
            && a.overflow.contains(.routePrefixes) == b.overflow.contains(.routePrefixes)
    }

    private func end(_ engine: SupervisedEngine, _ reason: EngineExitReason) {
        engine.decide(reason)
        engine.killChild(environment.processes)
    }

    private enum AddressCheck {
        case reserved
        /// Another engine holds it, another interface carries it, or it is
        /// a DNS server or router of this Mac.
        case taken
        /// The interface table or the network settings could not be read.
        case unreadable
    }

    /// The addresses to apply must not be another engine's, another
    /// interface's, the pinned gateway of this or any other live engine, or
    /// a DNS server or router of this Mac.
    /// The check and the reservation happen under the supervisor lock
    /// together.
    private func reserveAddresses(_ metadata: EngineNetworkMetadata, for engine: SupervisedEngine) -> AddressCheck {
        let addresses = Set([metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 })
        guard let onInterfaces = environment.addresses.assignedAddresses(excluding: engine.interfaceName) else {
            return .unreadable
        }
        let services: Set<IPAddressLiteral>
        do {
            services = try environment.networkServices.addresses()
        } catch {
            // Names the kind of entry, so that the cause can be found.
            if let line = EngineDiagnosticLine(rawValue: error.diagnostic) { engine.appendDiagnostic(line) }
            return .unreadable
        }
        guard services.isDisjoint(with: addresses) else { return .taken }
        return lock.withLock {
            let key = ObjectIdentifier(engine)
            let held = addressReservations.filter { $0.key != key }.values.reduce(into: Set<IPAddressLiteral>()) { $0.formUnion($1) }
            let gateways = Set(engines.values.filter { !$0.isExited }.map(\.gatewayAddress)).union([engine.gatewayAddress])
            guard held.isDisjoint(with: addresses), onInterfaces.isDisjoint(with: addresses), gateways.isDisjoint(with: addresses) else {
                return .taken
            }
            addressReservations[key] = addresses
            return .reserved
        }
    }

    private func releaseAddresses(of engine: SupervisedEngine) {
        _ = lock.withLock { addressReservations.removeValue(forKey: ObjectIdentifier(engine)) }
    }

    /// A.13: every runner code maps to the wire reason of the same name.
    static func exitReason(for code: TunnelExitCode) -> EngineExitReason {
        switch code {
        case .pinMismatch: .pinMismatch
        case .gatewayUnreachable: .gatewayUnreachable
        case .gatewayRouteUnusable: .gatewayRouteUnusable
        case .sessionRejected: .sessionRejected
        case .identityFileFailed: .identityFileFailed
        case .invalidMetadata: .invalidMetadata
        case .ipChangedOnReconnect: .ipChangedOnReconnect
        case .engineExited: .engineExited
        }
    }

    // MARK: Teardown

    /// Reap (after the stop timeout, SIGKILL), sweep the UID, remove the
    /// applied addresses, close the interface, unlink `client.p12`, clear
    /// the journal record, and only then report `exited`.
    private func tearDown(_ engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        engine.closeStartPermit()
        if engine.currentReservation != nil {
            ledger.markCleanupPending(leaseID: engine.leaseID, attemptID: engine.attemptID)
        }
        engine.handoff.drop()
        let resources = engine.takeResources()
        // Parked from the start: whichever path clears the record (this
        // teardown, a fenced DNS driver's finish, a later recovery) releases
        // it, exactly once.
        if let stagedRunner = resources.stagedRunner {
            lock.withLock { parkedGenerations[engine.leaseID] = stagedRunner }
        }
        resources.channel?.close()
        if engine.hasUnreapedChild {
            var exit = waitForExit(engine, timeout: environment.reapTimeout)
            if exit == nil {
                engine.killChild(environment.processes)
                exit = waitForExit(engine, timeout: environment.reapTimeout)
            }
            if let exit, !engine.hasDecidedOutcome {
                engine.decide(Self.isShimFailure(exit) ? .launchFailed : .engineCrashed)
            }
        }
        var swept = true
        if let reservation = engine.currentReservation {
            swept = sweep(uid: reservation.uid, gid: reservation.gid)
        }
        resources.interface?.removeHostAddresses()
        resources.interface?.close()
        releaseAddresses(of: engine)
        if resources.identityFileWritten {
            _ = ledger.removeEngineIdentityFile(leaseID: engine.leaseID)
        }
        var cleared = true
        // DNS before routes: a driver still able to act keeps every record.
        // A start of names has registered its driver or undone everything first.
        let dnsClear = passNamesStarts(leaseID: engine.leaseID, attemptID: engine.attemptID)
            && stopDNS(leaseID: engine.leaseID, attemptID: engine.attemptID, ledger: ledger)
        if let reservation = engine.currentReservation {
            // The helper's own descriptors are closed above, so the interface
            // can disappear before its absence is checked.
            cleared = dnsClear && releaseNetwork(leaseID: engine.leaseID, attemptID: engine.attemptID, unit: reservation.interfaceUnit,
                                     reaped: !engine.hasUnreapedChild, swept: swept, ledger: ledger)
                && ledger.clearEngine(leaseID: engine.leaseID, attemptID: engine.attemptID, quarantining: swept ? nil : reservation.uid)
        }
        // `cleared` has asked for the absent interface already. The second look
        // costs little, and the app starts the next runner on this answer.
        var isProven = engine.openVPN != nil && cleared && swept && !engine.hasUnreapedChild
        if isProven, let reservation = engine.currentReservation { isProven = interfaceAbsent(unit: reservation.interfaceUnit) }
        if cleared { releaseRouteSliceEngine(leaseID: engine.leaseID, attemptID: engine.attemptID) }
        // Still journaled: the generation stays parked until the record is cleared.
        if cleared, let parked = lock.withLock({ parkedGenerations.removeValue(forKey: engine.leaseID) }) {
            environment.releaseStagedRunner(at: parked)
        }
        engine.markExited(cleanupComplete: isProven)
    }

    private func releaseRouteSliceEngine(leaseID: LeaseID, attemptID: AttemptID) {
        lock.withLock {
            if routeSliceEngines[leaseID] == attemptID { routeSliceEngines[leaseID] = nil }
        }
    }

    /// Whether an engine's record may be cleared: its protection routes are
    /// removed by the guarded cleanup, and only once
    /// the helper's child is reaped, the UID sweep found no survivors and
    /// the interface is proven absent.
    /// Otherwise the record is kept (with whatever routes remain committed)
    /// and marked cleanup pending; a later removal or startup retries.
    /// Route I/O runs here, outside the coordinator lock.
    private func releaseNetwork(leaseID: LeaseID, attemptID: AttemptID, unit: Int, reaped: Bool, swept: Bool,
                                ledger: any EngineLeaseLedger) -> Bool {
        let proven = released(unit: unit, reaped: reaped, swept: swept)
        recordQuiesced(leaseID: leaseID, attemptID: attemptID, proven: proven)
        guard proven else {
            ledger.markCleanupPending(leaseID: leaseID, attemptID: attemptID)
            return false
        }
        return releaseProtections(leaseID: leaseID, attemptID: attemptID, ledger: ledger)
    }

    /// The child reaped, the UID swept and the interface
    /// proven absent, polled here, before the network section is entered.
    private func released(unit: Int, reaped: Bool, swept: Bool) -> Bool {
        return reaped && swept && interfaceAbsent(unit: unit)
    }

    /// Records or withdraws phase-1 evidence for one attempt.
    private func recordQuiesced(leaseID: LeaseID, attemptID: AttemptID, proven: Bool) {
        let attempt = NetworkOwnership.Attempt(leaseID: leaseID, attemptID: attemptID)
        _ = lock.withLock { proven ? quiesced.insert(attempt).inserted : quiesced.remove(attempt) != nil }
    }

    /// M3 D1d: recovers one journaled engine's resolver and guard records
    /// (`ResolverLifecycle.recover`: the resolver is never deleted, only
    /// pruned once proven absent; guards are released only after it). True
    /// only when the matching attempt is confirmed to hold none afterwards.
    private func releaseDNS(leaseID: LeaseID, attemptID: AttemptID, ledger: any EngineLeaseLedger) -> Bool {
        // One that has not ended may still write a record.
        guard !hasNamesStart(leaseID: leaseID, attemptID: attemptID) else { return false }
        // A live driver's lifecycle (and its original session) owns this
        // attempt's DNS: only a claim on it may clean, never a fresh session.
        if let driver = dnsDriver(leaseID: leaseID, attemptID: attemptID) {
            if driver.control.cleanupVerified {
                forgetDNSDriver(leaseID: leaseID, attemptID: attemptID)
            } else {
                return claimDNSCleanup(driver, leaseID: leaseID, attemptID: attemptID, ledger: ledger)
            }
        }
        return recoverDNSRecords(leaseID: leaseID, attemptID: attemptID, ledger: ledger)
    }

    /// Journal-only DNS recovery through a fresh session: clears only on
    /// proven absence of the resolver and every guard.
    private func recoverDNSRecords(leaseID: LeaseID, attemptID: AttemptID, ledger: any EngineLeaseLedger) -> Bool {
        switch ledger.dnsRecords(leaseID: leaseID, attemptID: attemptID) {
        case .absent: return true
        case .attemptMismatch, .unmappable: return false
        case .records(let record):
            struct CommitRefused: Error {}
            let session = environment.resolverStore()
            defer { session.close() }
            // Guard deletions serialize with route ownership.
            let now = environment.now, guardTable = environment.guardTable
            let outcome = network.withSection(until: now().advanced(by: environment.networkApplyTimeout), now: now) { _ in
                ResolverLifecycle.recover(record, session: session, guardTable: guardTable) { next in
                    let members = ResolverJournalMapping.journal(next)
                    guard ledger.updateDNSRecords(leaseID: leaseID, attemptID: attemptID, resolvers: members.resolvers, guards: members.guards)
                    else { throw CommitRefused() }
                }
            }
            guard outcome == .cleared else { return false }
            return ledger.dnsRecords(leaseID: leaseID, attemptID: attemptID) == .absent
        }
    }

    // MARK: Scoped DNS (M3 D2c-2)

    private func dnsDriver(leaseID: LeaseID, attemptID: AttemptID) -> DNSDriver? {
        lock.withLock { dnsDrivers[leaseID].flatMap { $0.attempt == attemptID ? $0.driver : nil } }
    }

    /// Begins the start of the names that the user just approved, in the
    /// connection that is up. False when it has names in place or had some:
    /// one lifecycle for each attempt.
    private func startNames(after digest: DNSProposalDigest, in engine: SupervisedEngine, ledger: any EngineLeaseLedger) -> Bool {
        guard dnsDriver(leaseID: engine.leaseID, attemptID: engine.attemptID) == nil else { return false }
        return scheduleNames(of: engine, ledger: ledger) { engine.beginNamesStart(digest) }
    }

    /// A start that a reconnect stopped goes on, once, with the same DNS.
    private func resumeNames(of engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        _ = scheduleNames(of: engine, ledger: ledger) { engine.resumeNamesStart() }
    }

    /// Counted before it may write, so a teardown that closes the engine's
    /// permit afterwards sees it.
    private func scheduleNames(of engine: SupervisedEngine, ledger: any EngineLeaseLedger, _ begin: () -> SupervisedEngine.NamesStart?) -> Bool {
        let attempt = NetworkOwnership.Attempt(leaseID: engine.leaseID, attemptID: engine.attemptID)
        lock.withLock { namesStarts[attempt, default: 0] += 1 }
        guard let start = begin() else {
            forgetNamesStart(attempt)
            return false
        }
        environment.scheduler.run { [self] in
            let now = environment.now, deadline = now().advanced(by: environment.networkApplyTimeout)
            let entered: Void? = network.withSection(until: deadline, now: now) { table in
                runNames(start, of: engine, table: &table, deadline: deadline, ledger: ledger)
            }
            if entered == nil { engine.end(start, .held(nil)) }
            forgetNamesStart(attempt)
        }
        return true
    }

    private func forgetNamesStart(_ attempt: NetworkOwnership.Attempt) {
        lock.withLock {
            let left = (namesStarts[attempt] ?? 0) - 1
            namesStarts[attempt] = left > 0 ? left : nil
        }
    }

    private func hasNamesStart(leaseID: LeaseID, attemptID: AttemptID) -> Bool {
        lock.withLock { namesStarts[.init(leaseID: leaseID, attemptID: attemptID)] != nil }
    }

    /// Teardown, after the permit is closed: passes once through the network
    /// section when a start of names could be inside. A later one writes
    /// nothing. False when the section did not get free in time.
    private func passNamesStarts(leaseID: LeaseID, attemptID: AttemptID) -> Bool {
        guard hasNamesStart(leaseID: leaseID, attemptID: attemptID) else { return true }
        let now = environment.now
        return network.withSection(until: now().advanced(by: environment.networkApplyTimeout + environment.reapTimeout), now: now) { _ in true } ?? false
    }

    /// Puts the approved names in place in a connection that is up, inside the
    /// network section: as at a connect, but from the routes, networks and
    /// limits of this moment. The VPN stays as it was when that fails, unless
    /// a route is not proven gone.
    private func runNames(_ start: SupervisedEngine.NamesStart, of engine: SupervisedEngine, table: inout NetworkOwnership.Table,
                          deadline: ContinuousClock.Instant, ledger: any EngineLeaseLedger) {
        let leaseID = engine.leaseID, attemptID = engine.attemptID
        guard let connection = engine.connection(for: start) else { return engine.interrupt(start) }
        // An earlier yes, taken back meanwhile, had added its names already.
        // They go, and these come with the next connection.
        guard dnsDriver(leaseID: leaseID, attemptID: attemptID) == nil else { return engine.end(start, .held(nil)) }
        guard ledger.journaledAttempt(leaseID: leaseID) == attemptID, provenRoutes(of: engine, table: &table) != nil,
              let lease = table.lease(leaseID), let owned = table.splitRoutes(leaseID: leaseID, attemptID: attemptID),
              let interface = engine.currentInterface, let metadata = engine.currentMetadata, let current = engine.networkFacts.report,
              let tunnels = helperTunnels(table, ownIndex: lease.tunnelIndex, ownUnit: engine.currentReservation?.interfaceUnit ?? -1, ledger: ledger)
        else { return engine.stands(start, in: connection) ? engine.end(start, .held(nil)) : engine.interrupt(start) }
        let report = RouteSliceApplier.Report(plan: current.plan, installed: owned, foreignRoutes: current.foreignRoutes,
                                              installedProtectionCount: current.installedProtectionCount)
        let result = startDNS(engine, metadata: metadata, interface: interface, tunnelIndex: lease.tunnelIndex, report: report,
                              capacity: Self.dnsRouteCapacity(of: leaseID, in: table.view, journaled: ledger.allProtectionRoutes().count),
                              helperHosts: helperHosts(adding: lease.hosts), helperTunnels: tunnels, owned: table.view,
                              deadline: deadline, ledger: ledger, start: start, stands: { engine.stands(start, in: connection) })
        let processes = environment.processes
        switch result {
        case .started(let driver, let routes):
            table.addDNSServerRoutes(routes, leaseID: leaseID, attemptID: attemptID)
            engine.recordDNSServerRoutes(routes)
            // Names that are withdrawn before they were configured have failed.
            driver.onLabel = { [weak engine, weak driver] label in
                engine?.namesReport(driver?.snapshot.phase == .withdrawing ? .cleanupPending : Self.dnsState(label), of: start)
            }
            // The driver is registered. A reconnect counts first and looks for
            // the driver then, so one of the two always tells it.
            if engine.hasReconnected(since: connection) { driver.control.reconnectStarted() }
            if let failure = leftOutFailure(engine, metadata: metadata, tunnelIndex: lease.tunnelIndex), engine.claimEnd(unproven: failure) {
                engine.killChild(processes)
            }
            // The same with a take-back: it ends the start before it looks for
            // the driver. A new yes to the same names does not save these.
            if !engine.isCurrent(start) { driver.control.takeBack() }
            // One that failed already may never take a step.
            engine.namesReport(Self.dnsState(driver.label), of: start)
            if engine.startPermitClosed {
                // Never started: teardown claims the driver's lifecycle.
                driver.control.requestStop()
                _ = driver.control.finish()
            } else {
                launch(driver, for: engine, ledger: ledger)
            }
        case .hardFailure(let left) where !left.isEmpty:
            table.addDNSServerRoutes(left, leaseID: leaseID, attemptID: attemptID)
            engine.recordDNSServerRoutes(left)
            if engine.claimEnd(unproven: .routesUnverified) { engine.killChild(processes) }
        // Nothing is recorded and every route is proven gone.
        case .failed, .hardFailure:
            if engine.stands(start, in: connection) { engine.end(start, .failed) } else { engine.interrupt(start) }
        case .skipped(let hold):
            if engine.stands(start, in: connection) { engine.end(start, .held(hold)) } else { engine.interrupt(start) }
        }
    }

    /// Inside the connect apply's network section, after its routes, or in
    /// that of a start in a connected attempt (`start`): binds
    /// the fixture authorization, plans the guards, installs them and adds
    /// the resolver, re-reading the authorization before the add. Nil when
    /// DNS is deliberately skipped (no match, a held plan, any unreadable
    /// input): the report then shows publication held. Otherwise the driver
    /// is registered, owning whatever the lifecycle recorded, and is
    /// launched only once the attempt is published up.
    private func startDNS(_ engine: SupervisedEngine, metadata: EngineNetworkMetadata, interface: any TunnelInterface,
                          tunnelIndex: UInt32, report: RouteSliceApplier.Report, capacity: Int, helperHosts: [IPAddressLiteral],
                          helperTunnels: Set<UInt32>, owned: RouteSlicePlan.OwnershipView, deadline: ContinuousClock.Instant,
                          ledger: any EngineLeaseLedger, start: SupervisedEngine.NamesStart? = nil, stands: @escaping () -> Bool) -> DNSStart {
        let leaseID = engine.leaseID, attemptID = engine.attemptID
        let wall = environment.wallSeconds, probe = environment.fixtureOwnerProbe
        guard let subject = engine.dnsSubject, !metadata.dnsServers.isEmpty,
              !RouteSliceDNSPlan.domains(metadata, added: engine.addedDomains).isEmpty
        else { return .skipped(nil) }
        let uid = engine.connection.uid, profileID = engine.profileID
        let serverCheck = subject.serverCheck
        let readApprovals: @Sendable () -> DNSApprovals = { ledger.dnsApprovals(uid: uid, profileID: profileID, now: wall()).applying(to: serverCheck) }
        guard engine.approvalsAreNarrowed else { return .skipped(.approvalUnreadable) }
        // Nothing that could authorize or be approved: no further system read
        // in this section.
        guard Self.mayAuthorize(ledger.fixtureActivation(now: wall(), probe: probe), readApprovals())
        else { return .skipped(.approvalUnreadable) }
        guard let v4 = try? environment.routes.routes(of: .ipv4), let v6 = try? environment.routes.routes(of: .ipv6),
              let subnets = environment.networkSnapshot.attachedSubnets(), let resolvers = environment.networkSnapshot.systemResolvers(),
              let localAddresses = environment.addresses.assignedAddresses(excluding: nil),
              let loopback = environment.interfacePresence.index(of: "lo0")
        else { return .skipped(nil) }
        let yields = environment.networkSnapshot.yields, lans = subnets.filter(yields)
        let ownProtected = report.plan.protections.compactMap { IPAddressLiteral(rawValue: $0.destination) } + report.plan.reusedHostRoutes
        guard let pushedPlan = try? RouteSliceDNSPlan.make(.init(
                  metadata: metadata, addedDomains: engine.addedDomains, leftOutRoutes: engine.leftOutRoutes, tunnelIndex: tunnelIndex, tunnelRoutes: report.installed, protectedAddresses: ownProtected,
                  helperTunnelHosts: helperHosts, systemResolvers: resolvers, localNetworks: lans, kernelRoutes: v4 + v6,
                  helperTunnelInterfaces: helperTunnels,
                  remainingRouteCapacity: capacity))
        else { return .skipped(nil) }
        // The approval names the servers in use, so a list of the user's is
        // used whole or not at all: no part of it passes for the whole.
        guard engine.ownDNSServers.isEmpty
                || Set(pushedPlan.servers) == Set(engine.ownDNSServers) && pushedPlan.serverRoutes.isEmpty
        else { return .skipped(.ownServerUnusable) }
        // Only servers this attempt's routes already carry: a host route over
        // the default route is not installed in this slice.
        guard pushedPlan.publishes, pushedPlan.serverRoutes.isEmpty
        else { return .skipped(nil) }
        let authorizationSubject = DNSAuthorization.Subject(profileID: engine.profileID, endpoint: subject.endpoint, serverCheck: subject.serverCheck,
                                                            servers: pushedPlan.servers, domains: pushedPlan.matchDomains,
                                                            profileDomains: pushedPlan.profileDomains)
        let approvals = readApprovals()
        let bound = DNSAuthorization.bind(ledger.fixtureActivation(now: wall(), probe: probe),
                                          subject: authorizationSubject, now: wall(), at: environment.now())
            ?? DNSAuthorization.bind(approvals, uid: uid, subject: authorizationSubject, now: wall(), at: environment.now())
        // Unauthorized: planned on only to propose it.
        guard bound != nil || approvals.approvable else { return .skipped(.approvalUnreadable) }
        let mayPin = bound?.isPilot ?? true
        // Without an approval: what a proposal would name, the gateway's and
        // the profile's names.
        let wantedPlan = pushedPlan.adding(bound?.extraDomains ?? pushedPlan.profileDomains)
        let otherDrivers = lock.withLock { dnsDrivers.filter { $0.key != leaseID } }
        let others = otherDrivers.map(\.value.driver)
        // Domains are reserved by the network section this runs in, then by
        // the driver and the journal record: a lease keeps its names until
        // its entry and guards are proven gone, not until it disconnects. A
        // record with no driver that holds names (a cleanup left from an
        // earlier run or attempt) names no domain, so it holds every
        // name. The approval was matched above with every name, so leaving
        // out the ones another VPN publishes never looks like a change of it.
        // One inside or around another VPN's name is left out like the same
        // name: which of the two resolvers macOS asks then is not measured.
        let taken = Set(others.filter(\.holdsNames).flatMap(\.publishedDomains))
        let held = wantedPlan.matchDomains.filter { mine in taken.contains { DNSDomainOverlap.overlaps(mine, $0) } }
        let plan = wantedPlan.without(held)
        // Asked for only after the proposal: what the user can approve does
        // not depend on which VPN is on.
        let namesFree = ledger.dnsResolverLeases(excludingLease: leaseID).allSatisfy({ lease, attempt in
            otherDrivers[lease].map { $0.attempt == attempt && $0.driver.holdsNames } ?? false
        })
            && !plan.matchDomains.isEmpty
            // Nothing is left of these above; asked again of what goes in.
            && !taken.contains(where: { theirs in plan.matchDomains.contains { DNSDomainOverlap.overlaps($0, theirs) } })
        // Asked of the user's list itself, before any pin or guard, whichever
        // way a server or a partner would otherwise be admitted.
        func isLeftOut(_ address: IPAddressLiteral) -> Bool { engine.leftOutRoutes.contains { $0.contains(address) } }
        guard !plan.servers.contains(where: isLeftOut) else { return .skipped(nil) }
        guard !plan.servers.compactMap(ResolverGuardPlan.partner(of:)).contains(where: isLeftOut) else { return .skipped(.neighbourNotRouted) }
        // Only the user's approval lets a partner be pinned; a fixture declares its own.
        func carrier(installed installedPins: [RouteRequest]) -> ResolverGuardPlan.Carrier? {
            mayPin ? .init(tunnelIndex: tunnelIndex, tunnelRoutes: report.installed, installedPins: installedPins,
                                          remainingCapacity: capacity - plan.pinnedRoutes.count) : nil
        }
        func facts(subnets: [IPPrefix], addresses: [IPAddressLiteral], resolvers: [IPAddressLiteral], rows: [KernelRoute],
                   pins: [RouteRequest] = []) -> ResolverGuardPlan.Facts { .init(
            declaredUnused: bound?.unusedPartners ?? [], localNetworks: subnets.filter(yields), attachedSubnets: subnets, localAddresses: addresses,
            gateway: metadata.gatewayAddress, systemResolvers: resolvers,
            protectedAddresses: ledger.allProtectionRoutes().compactMap { IPAddressLiteral(rawValue: $0.destination) },
            helperTunnelHosts: helperHosts, otherLeaseServers: others.flatMap(\.authorization.subject.servers),
            otherLeaseGuards: others.flatMap { $0.plannedGuards.map(\.prefix) } + ledger.dnsGuardPrefixes(excludingLease: leaseID),
            kernelRoutes: rows, carrier: carrier(installed: pins)) }
        let planned = ResolverGuardPlan.make(servers: plan.servers, loopbackIndex: loopback,
                                             facts: facts(subnets: subnets, addresses: Array(localAddresses), resolvers: resolvers, rows: v4))
        guard case .ready(let guards, let partnerPins) = planned else {
            guard mayPin, case .held(.skipped(let skips)) = planned,
                  skips.contains(where: { [.partnerRoutedElsewhere, .partnerInUse].contains($0.reason) }) else { return .skipped(nil) }
            return .skipped(.neighbourNotRouted)
        }
        // The dump predicted the tunnel; the kernel's own lookup must agree
        // before anything is proposed, or a pin can hide a disagreement.
        guard partnerPins.allSatisfy({
            DNSServerRoutes.selectsTunnel($0.prefix.address, tunnelIndex: tunnelIndex, table: environment.routes)
        }) else { return .skipped(.neighbourNotRouted) }
        if let uid, let wanted = authorizationSubject.pilotSubject {
            // Everything but the approval is in place, of all names or of
            // some of the profile's: the user can approve exactly this. The
            // app also asks while an administrator's grant still covers it.
            let isMissing = bound?.unapprovedDomains.isEmpty != true
            if bound == nil || bound?.isPilot == true {
                engine.recordDNSProposal(WaitingDNSProposal(subject: wanted, gateways: subject.gateways, isUnlisted: subject.isUnlisted, uid: uid, leaseID: leaseID, attemptID: attemptID,
                                                            isAnswered: !isMissing && bound?.expiresAt == nil, at: environment.now()), for: start)
            }
            // For the administrator's command, where its folder exists.
            if isMissing {
                if let proposal = DNSPilotProposal(uid: uid, proposedAt: wall(), subject: wanted) { _ = ledger.proposePilot(proposal) }
            } else if bound?.isPilot == true {
                // Nothing is asked for any more. An older request may name
                // more than the profile does now; it would stop a renewal.
                ledger.withdrawPilotProposal(uid: uid, profileID: wanted.profileID)
            }
        }
        guard namesFree else { return .skipped(.namesHeld) }
        guard let authorization = bound else {
            return .skipped(approvals.hold(wanted: authorizationSubject.pilotSubject, uid: uid))
        }
        struct CommitRefused: Error {}
        let lifecycle = ResolverLifecycle(
            attempt: attemptID, tunnelIndex: tunnelIndex, session: environment.resolverStore(), guardTable: environment.guardTable,
            commit: { next in
                let members = ResolverJournalMapping.journal(next)
                guard ledger.updateDNSRecords(leaseID: leaseID, attemptID: attemptID, resolvers: members.resolvers, guards: members.guards)
                else { throw CommitRefused() }
            },
            now: environment.now)
        // Before every guard write and right before the add: no stop, the
        // apply deadline not reached, the same authorization still held.
        let now = environment.now
        // Asked after each intent commit (which can block), immediately
        // before the write it guards.
        // The fresh activation read and owner probe first (they can block),
        // then the exact journal attempt (a ledger read, which can block),
        // the stop, and last both monotonic bounds: the deadline and the
        // authorization's expiry.
        let proceed = {
            guard let standing = authorization.current(fixture: { ledger.fixtureActivation(now: wall(), probe: probe) },
                                                       approvals: readApprovals, now: wall, at: now),
                  ledger.dnsRecords(leaseID: leaseID, attemptID: attemptID) != .attemptMismatch, stands()
            else { return false }
            let instant = now()
            return instant < deadline && !standing.hasEnded(at: instant)
        }
        /// Why the start did not go on. An approval that was taken back after
        /// it was read here can have come before the proposal was there to
        /// reopen: then it waits for the user now, with the reason.
        func interrupted() -> DNSStart {
            guard authorization.isPilot, stands() else { return .skipped(nil) }
            let fresh = readApprovals()
            guard DNSAuthorization.bind(fresh, uid: uid, subject: authorizationSubject, now: wall(), at: now()) == nil else { return .skipped(nil) }
            if start == nil { engine.reopenDNSProposal() }
            return .skipped(fresh.hold(wanted: authorizationSubject.pilotSubject, uid: uid))
        }
        // Each guard would also take its server's healthy path from the pushed
        // route, so the servers' own host routes, and those of partners only
        // this tunnel carries, come first.
        let journaled = ledger.allProtectionRoutes().compactMap { $0.request?.prefix } + owned.protections.compactMap { $0.record.request?.prefix }
        let pinned = plan.pinnedRoutes + partnerPins, table = environment.routes
        let carried = plan.servers + partnerPins.map(\.prefix.address)
        switch DNSServerRoutes.install(pinned, servers: carried, tunnelIndex: tunnelIndex,
                                       heldKeys: Set(owned.tunnelRoutes.map(\.route.prefix) + journaled), table: table, proceed: proceed) {
        case .ready: break
        case .interrupted: lifecycle.closeSession(); return interrupted()
        case .failed: lifecycle.closeSession(); return .failed
        case .unresolved(let left): lifecycle.closeSession(); return .hardFailure(left)
        }
        /// Ends the start with nothing recorded, the host routes taken back.
        func end(_ start: DNSStart) -> DNSStart {
            lifecycle.closeSession()
            let left = DNSServerRoutes.remove(pinned, table: table)
            return left.isEmpty ? start : .hardFailure(left)
        }
        // The host may have changed since the plan: the guards must still be
        // the ones a fresh read allows.
        guard let subnetsNow = environment.networkSnapshot.attachedSubnets(), let resolversNow = environment.networkSnapshot.systemResolvers(),
              let addressesNow = environment.addresses.assignedAddresses(excluding: nil), let rowsNow = try? table.routes(of: .ipv4),
              ResolverGuardPlan.make(servers: plan.servers, loopbackIndex: loopback,
                                     facts: facts(subnets: subnetsNow, addresses: Array(addressesNow), resolvers: resolversNow, rows: rowsNow,
                                                   pins: partnerPins)) == planned
        else { return end(.failed) }
        var hostRoutesLost = false
        if case .advanced(.guardsReady) = lifecycle.prepare(plan: plan, guards: guards, proceed: proceed) {
            // The guards stand now, so a server whose host route went
            // meanwhile would select the loopback: checked right before the
            // add, ahead of the checks that must come last.
            _ = lifecycle.publish(proceed: {
                hostRoutesLost = !DNSServerRoutes.stand(pinned, servers: carried, tunnelIndex: tunnelIndex, table: table)
                return !hostRoutesLost && proceed()
            })
        }
        switch lifecycle.state {
        case .published, .dnsFailedCleanupPending:
            break
        case .dnsFailed(.interrupted) where lifecycle.record == nil && hostRoutesLost:
            return end(.failed)
        case .dnsFailed(.interrupted) where lifecycle.record == nil:
            return end(interrupted())
        case .dnsFailed where lifecycle.record == nil:
            return end(.hardFailure([]))
        default:
            // Not prepared (refused input) and nothing recorded.
            guard lifecycle.record != nil else { return end(.skipped(nil)) }
        }
        // Pushed host routes at a server's own key count like the ones added here.
        let serverKeys = Set(plan.servers.map { "\($0.rawValue)/\($0.bitWidth)" })
        let required = authorization.isPilot ? DNSDriver.RequiredPaths(
            routes: pinned + report.installed.filter { serverKeys.contains($0.prefix.rawValue) }, addresses: carried) : .init()
        let network = self.network, timeout = environment.networkApplyTimeout, makeSession = environment.resolverStore
        let driver = DNSDriver(
            lifecycle: lifecycle, authorization: authorization, tunnelIndex: tunnelIndex, plannedGuards: guards,
            requiredPaths: required, reportedPlan: Self.reportedPlan(plan), publishedDomains: plan.matchDomains, heldDomains: held, reader: environment.renderingReader(),
            dependencies: .init(
                now: now, wallNow: wall, readActivation: { ledger.fixtureActivation(now: wall(), probe: probe) },
                readApprovals: readApprovals,
                routes: environment.routes, guardTable: environment.guardTable,
                inSection: { work in network.withSection(until: now().advanced(by: timeout), now: now) { _ in work() } != nil },
                makeSession: makeSession,
                attemptCurrent: { [weak engine] in
                    guard let engine, !engine.shouldAbandon else { return false }
                    return ledger.dnsRecords(leaseID: leaseID, attemptID: attemptID) != .attemptMismatch
                }))
        lock.withLock { dnsDrivers[leaseID] = (attemptID, driver) }
        return .started(driver, pinned)
    }

    /// Whether planning DNS can lead anywhere: an active fixture, or the
    /// user's approval, which is proposed when it is missing.
    private static func mayAuthorize(_ fixture: FixtureActivationRead, _ approvals: DNSApprovals) -> Bool {
        if case .active = fixture { return true }
        return approvals.approvable
    }

    /// What DNS start did inside the apply section.
    enum DNSStart {
        /// Deliberately not published: the report shows publication held,
        /// with the reason when it is one the user can act on.
        case skipped(EngineNetworkReport.DNSHold?)
        /// A server host route could not be added or verified, was lost
        /// before the add, or the host changed under the plan. Rolled back; the attempt stays up without
        /// scoped DNS and reports it failed.
        case failed
        /// Published, or recorded with an uncertain outcome: the driver owns
        /// it. The server host routes stay until the interface closes, also
        /// after the driver withdraws.
        case started(DNSDriver, [RouteRequest])
        /// A guard write or the add failed with nothing recorded, or a server
        /// host route (the ones named) is not proven gone: the attempt ends
        /// `networkApplyFailed`.
        case hardFailure([RouteRequest])
    }

    /// Host routes the lease can still add under its own cap and the
    /// helper's, protections counted.
    private static func dnsRouteCapacity(_ report: RouteSliceApplier.Report) -> Int {
        let lease = max(report.plan.crossLease?.routeCount ?? 0, report.installed.count)
        return max(0, min(RouteSlicePlan.maximumTunnelRoutes - lease,
                          RouteSlicePlan.maximumHelperRoutes - (report.plan.crossLease?.helperRouteCount ?? 0)))
    }

    /// The same for an attempt that is up, from what the leases own now.
    /// Every protection counts against its own cap too: never too much room.
    static func dnsRouteCapacity(of leaseID: LeaseID, in view: RouteSlicePlan.OwnershipView, journaled: Int) -> Int {
        let protections = max(view.protections.count, journaled)
        let lease = view.tunnelRoutes.count { $0.owner == leaseID } + protections
        return max(0, min(RouteSlicePlan.maximumTunnelRoutes - lease,
                          RouteSlicePlan.maximumHelperRoutes - view.tunnelRoutes.count - protections))
    }

    /// One supervisor-side cleanup claim on a driver whose loop can no
    /// longer act, one claimant at a time. The first cleanup runs through
    /// the driver's original session and closes it; a retry drains the
    /// reader and recovers from the journal with a fresh session (the closed
    /// session's temporary value is gone, so absence is provable). True when
    /// verified; the driver is then forgotten. Otherwise it stays registered.
    private func claimDNSCleanup(_ driver: DNSDriver, leaseID: LeaseID, attemptID: AttemptID, ledger: any EngineLeaseLedger) -> Bool {
        guard driver.control.claim() else { return false }
        let verified = driver.hasCleanedUp
            ? driver.drainReader() && recoverDNSRecords(leaseID: leaseID, attemptID: attemptID, ledger: ledger)
            : driver.cleanUp()
        driver.control.endClaim(verified: verified)
        if verified { forgetDNSDriver(leaseID: leaseID, attemptID: attemptID) }
        return verified
    }

    /// Starts a published attempt's driver on its own thread. A driver that
    /// claims its own cleanup (teardown fenced it) finishes the attempt's
    /// release when that cleanup confirmed nothing remains.
    private func launch(_ driver: DNSDriver, for engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        let leaseID = engine.leaseID, attemptID = engine.attemptID
        environment.scheduler.run { [self] in
            driver.run { [self] clear in
                guard clear else { return }
                forgetDNSDriver(leaseID: leaseID, attemptID: attemptID)
                finishAfterFencedDNS(engine, ledger: ledger)
            }
        }
    }

    private func forgetDNSDriver(leaseID: LeaseID, attemptID: AttemptID) {
        lock.withLock { if dnsDrivers[leaseID]?.attempt == attemptID { dnsDrivers[leaseID] = nil } }
    }

    /// Teardown's DNS step: stops the driver and, if it exits within the
    /// reap bound, cleans up through the lifecycle and its original
    /// session. True when no DNS record remains; false keeps the attempt
    /// cleanup pending (a fenced driver cleans up itself and then finishes).
    private func stopDNS(leaseID: LeaseID, attemptID: AttemptID, ledger: any EngineLeaseLedger) -> Bool {
        guard let driver = dnsDriver(leaseID: leaseID, attemptID: attemptID) else { return true }
        driver.control.requestStop()
        let now = environment.now
        guard driver.control.awaitExit(until: now().advanced(by: environment.reapTimeout), now: now) == .teardown else { return false }
        return claimDNSCleanup(driver, leaseID: leaseID, attemptID: attemptID, ledger: ledger)
    }

    /// After a fenced driver's own cleanup confirmed nothing remains: the
    /// release teardown skipped, for the same attempt, if it is still the
    /// journaled one.
    private func finishAfterFencedDNS(_ engine: SupervisedEngine, ledger: any EngineLeaseLedger) {
        let leaseID = engine.leaseID, attemptID = engine.attemptID
        guard let reservation = engine.currentReservation, ledger.journaledAttempt(leaseID: leaseID) == attemptID else { return }
        let swept = sweep(uid: reservation.uid, gid: reservation.gid)
        guard releaseNetwork(leaseID: leaseID, attemptID: attemptID, unit: reservation.interfaceUnit,
                             reaped: !engine.hasUnreapedChild, swept: swept, ledger: ledger),
              ledger.clearEngine(leaseID: leaseID, attemptID: attemptID, quarantining: swept ? nil : reservation.uid)
        else { return }
        releaseRouteSliceEngine(leaseID: leaseID, attemptID: attemptID)
        let parked = lock.withLock {
            releasingGenerations += 1
            return parkedGenerations.removeValue(forKey: leaseID)
        }
        defer { lock.withLock { releasingGenerations -= 1 } }
        if let parked { environment.releaseStagedRunner(at: parked) }
    }

    /// Drops the engine's ownership and releases its protection routes in
    /// one network-section transaction; anything kept marks cleanup pending,
    /// for this attempt and for any other the release left unresolved.
    ///
    /// Every path that cleans an engine (live teardown, startup, a later
    /// retry) comes here, so the recovery barrier in
    /// `NetworkOwnership.release` applies to all of them: tunnel routes are
    /// not journaled, so an engine not proven quiesced may still cover what a
    /// protection record holds.
    private func releaseProtections(leaseID: LeaseID, attemptID: AttemptID, ledger: any EngineLeaseLedger) -> Bool {
        let facts = NetworkOwnership.ReleaseFacts(ledger: ledger, routes: environment.routes, snapshot: environment.networkSnapshot)
        let evidence: NetworkOwnership.Evidence? = .init(quiesced: { [self] in lock.withLock { quiesced } },
                                                         interfaceAbsent: { [self] in interfaceAbsent(unit: $0) })
        return network.release(leaseID: leaseID, attemptID: attemptID, facts: facts, evidence: evidence) { [self] reports in
            refreshReports(released: leaseID, reports)
        }.clean
    }

    /// The profile of every lease `plan` names as an owner, while each is
    /// live (called inside the network section).
    private func owners(in plan: RouteSlicePlan.Plan) -> [LeaseID: ProfileID] {
        var named: Set<LeaseID> = []
        for skip in plan.crossLease?.skipped ?? [] {
            if case .ownedByOtherProfile(let owner) = skip.reason { named.insert(owner) }
        }
        guard !named.isEmpty else { return [:] }
        return lock.withLock {
            var owners: [LeaseID: ProfileID] = [:]
            for owner in named { if let engine = engines[owner] { owners[owner] = engine.profileID } }
            return owners
        }
    }

    /// Inside the release's transaction: each remaining connected lease's
    /// report follows its takeover; a live slice engine whose plan still
    /// names the released lease as an owner but got no takeover (the release
    /// was refused or stopped first) keeps its plan, marked failed.
    private func refreshReports(released: LeaseID, _ reports: [NetworkOwnership.TakeoverReport]) {
        let live = lock.withLock { engines.values.filter { $0.routeSlice && !$0.isExited && $0.leaseID != released } }
        for report in reports {
            guard let engine = live.first(where: { $0.leaseID == report.leaseID }) else { continue }
            engine.refreshNetworkReport(report, owners: report.plan.map(owners(in:)) ?? [:], released: released)
            if let failure = report.leftOut, engine.claimEnd(unproven: failure) { engine.killChild(environment.processes) }
        }
        let refreshed = Set(reports.map(\.leaseID))
        for engine in live where !refreshed.contains(engine.leaseID) && engine.reportNames(owner: released) {
            engine.refreshNetworkReport(.notRun(engine.leaseID), owners: [:], released: released)
        }
    }

    /// Polls for the interface's absence until the reap timeout. A present
    /// name or an unknown result at the deadline is not absence.
    private func interfaceAbsent(unit: Int) -> Bool {
        let deadline = environment.now().advanced(by: environment.reapTimeout)
        while true {
            if environment.interfacePresence.observe("utun\(unit)") == .absent { return true }
            guard environment.now() < deadline else { return false }
            Thread.sleep(forTimeInterval: Self.pollInterval)
        }
    }

    /// A child that ended with one of the launch shim's fixed statuses
    /// never loaded the runner.
    static func isShimFailure(_ exit: ChildExit) -> Bool {
        guard case .exited(let status) = exit else { return false }
        return Self.shimStatuses.contains(status)
    }

    static let shimStatuses = Int32(ZEOVPN_CHILD_STATUS_SIGNALS)...Int32(ZEOVPN_CHILD_STATUS_SWEEP)

    private func waitForExit(_ engine: SupervisedEngine, timeout: Duration) -> ChildExit? {
        let deadline = environment.now().advanced(by: timeout)
        while true {
            if let exit = engine.pollExit(environment.processes) { return exit }
            guard engine.hasUnreapedChild, environment.now() < deadline else { return nil }
            Thread.sleep(forTimeInterval: Self.pollInterval)
        }
    }

    private static let pollInterval = 0.01

    /// The UID-wide sweep. Returns `true` when no process remains under the
    /// UID.
    func sweep(uid: UInt32, gid: UInt32) -> Bool {
        var sweeperCompleted = false
        if let sweeper = try? environment.processes.launchSweeper(uid: uid, gid: gid) {
            let deadline = environment.now().advanced(by: environment.reapTimeout)
            var exit: ChildExit?
            while exit == nil {
                exit = environment.processes.pollExit(sweeper)
                if exit == nil {
                    if environment.now() >= deadline {
                        environment.processes.killChild(sweeper)
                    }
                    Thread.sleep(forTimeInterval: Self.pollInterval)
                }
            }
            sweeperCompleted = exit == .exited(0)
        }
        guard var survivors = try? environment.processes.processes(ownedBy: uid) else { return false }
        if survivors.isEmpty, sweeperCompleted { return true }
        // Fallback from the helper's own context. Each process is read when
        // listed and re-read just before the signal; it is signalled only if
        // its start time is unchanged (the same process, not a reused ID)
        // and it is still under the UID. The residual is a reuse between the
        // re-read and the signal.
        let listed = survivors.compactMap { environment.processes.inspect($0) }
        for first in listed where first.effectiveUID == uid || first.realUID == uid {
            guard let current = environment.processes.inspect(first.identity.processID),
                  current.identity == first.identity,
                  current.effectiveUID == uid || current.realUID == uid
            else {
                continue
            }
            environment.processes.kill(first.identity.processID)
        }
        guard let remaining = try? environment.processes.processes(ownedBy: uid) else { return false }
        survivors = remaining
        return survivors.isEmpty
    }

    /// Signals a journaled process from the helper's context only when its
    /// process ID, start time, a UID inside the range equal to the journaled
    /// one, and an executable path naming a staged runner generation all
    /// match.
    private func signalJournaledProcess(_ process: EngineProcessIdentity, uid: UInt32) {
        // A process that is gone matches nothing and is not worth a report.
        guard let inspected = environment.processes.inspect(process.processID) else { return }
        var mismatched: [JournaledProcessReport.Fact] = []
        if inspected.identity != process { mismatched.append(.startTime) }
        if !LeaseJournalSnapshot.engineIdentities.contains(inspected.effectiveUID) || inspected.effectiveUID != uid {
            mismatched.append(.uid)
        }
        if !(inspected.executablePath.map(environment.isStagedRunnerPath) ?? false) { mismatched.append(.executablePath) }
        guard mismatched.isEmpty else {
            // Not signalled; reported instead (PRD "Stop and teardown").
            record(JournaledProcessReport(processID: process.processID, mismatched: mismatched))
            return
        }
        environment.processes.kill(process.processID)
    }

    private func record(_ report: JournaledProcessReport) {
        lock.withLock {
            reports.append(report)
            if reports.count > Self.maximumReports { reports.removeFirst(reports.count - Self.maximumReports) }
        }
    }

    private static let maximumReports = 16

    /// Journaled processes that matched only some recorded facts and were
    /// not signalled, newest last, at most 16. Kept in memory for the helper
    /// to surface; no operation reports them on the wire yet.
    var journaledProcessReports: [JournaledProcessReport] { lock.withLock { reports } }

    /// A quarantined UID returns to the pool once a sweep finds it empty.
    private func releaseSweptQuarantine(ledger: any EngineLeaseLedger) {
        let occupied = ledger.occupiedEngineResources().identities
        let held = Set(lock.withLock { engines.values.compactMap { $0.isExited ? nil : $0.currentReservation?.uid } })
        for uid in occupied.subtracting(held) where ledger.isQuarantined(uid) {
            if sweep(uid: uid, gid: uid) {
                _ = ledger.releaseQuarantine(uid)
            }
        }
    }
}


/// A journaled process ID that matched only some of the recorded facts, so
/// the helper did not signal it.
struct JournaledProcessReport: Equatable, Sendable {
    enum Fact: Equatable, Sendable {
        case startTime
        case uid
        case executablePath
    }

    let processID: Int32
    let mismatched: [Fact]
}

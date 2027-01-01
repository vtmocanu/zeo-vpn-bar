import EngineRunnerProtocol
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
import RunnerTrust
import VPNCore

/// Identifies the connection whose router started an engine.
public struct EngineConnectionToken: Hashable, Sendable {
    private let id = UUID()
    /// The client's effective user, as the kernel reported it for the
    /// accepted connection; nil when unknown.
    let uid: UInt32?

    init(uid: UInt32? = nil) { self.uid = uid }
}

/// One engine's state. Mutable fields sit behind `lock`; the supervisor's
/// lock, when both are needed, is always taken first.
final class SupervisedEngine: @unchecked Sendable {
    enum Stage: Equatable {
        /// Staging, reservation, interface, identity file and launch.
        case preparing
        /// Launched; not yet up.
        case launched
        case up
        case reconnecting
        case exited
    }

    /// What only an OpenVPN engine has. No key and no password: those go from
    /// the app to the runner.
    struct OpenVPNStart: Sendable {
        let server: VPNEndpoint
        let transport: OpenVPN.Transport
        let trustDigest: OpenVPNTrustDigest
        /// The app was told the same number.
        let number: [UInt8]
        /// The attempt is up before this or it ends.
        let deadline: ContinuousClock.Instant
        /// The engine's own, closed after the launch or when there is none.
        let channel: RunnerChannelEnd
    }

    let openVPN: OpenVPNStart?
    var kind: RunnerKind { openVPN == nil ? .openConnect : .openVPN }
    let leaseID: LeaseID
    let profileID: ProfileID
    let attemptID: AttemptID
    let connection: EngineConnectionToken
    /// The gateway address `engine.start` pinned. Runner metadata must
    /// report exactly this one.
    let gatewayAddress: IPAddressLiteral
    let handoff: EngineStartHandoff

    private let lock = NSLock()
    private var stage = Stage.preparing
    private var cleanupComplete = false
    private var stopRequested = false
    /// The first decided outcome wins; `.some(nil)` is a requested stop.
    private var decided: EngineExitReason??
    private var interface: (any TunnelInterface)?
    /// The staged runner generation this engine holds.
    private var stagedRunner: String?
    private var channel: (any TunnelChannel)?
    private var processID: Int32?
    private var reaped = false
    private var startSent = false
    private var reservation: EngineIntent?
    private var identityFileWritten = false
    private var metadata: EngineNetworkMetadata?
    private var applied: (ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?)?
    private var diagnostics: [EngineDiagnosticLine] = []
    /// Every line of this attempt, up to the wire's highest count.
    private var diagnosticsAppended: UInt64 = 0
    /// Fixed at creation from the starting session's negotiated mode.
    let routeSlice: Bool
    /// The start request's endpoint and what the runner accepts the server
    /// by: an approval of its DNS must match both. Kept apart from the handoff, which is wiped once the runner starts.
    struct DNSSubject: Equatable, Sendable {
        let endpoint: VPNEndpoint
        let serverCheck: ServerCheck
        /// What an approval in the app is for: all that the profile lists, or
        /// this connection alone when it is on a port that is not listed.
        let gateways: ProfileGateways
        let isUnlisted: Bool

        /// `profile` is what the start request says of the profile. Nil
        /// when an approval cannot name the server.
        init?(_ endpoint: VPNEndpoint, _ serverCheck: ServerCheck, of profile: ProfileGateways?) {
            guard let alone = ProfileGateways(endpoints: [endpoint], checks: [serverCheck]) else { return nil }
            let listed = profile.flatMap { $0.covers(endpoint, serverCheck) ? $0 : nil }
            self.endpoint = endpoint; self.serverCheck = serverCheck
            gateways = listed ?? alone; isUnlisted = listed == nil
        }
    }
    let dnsSubject: DNSSubject?
    /// The ranges the start request leaves out, for the attempt's whole life:
    /// an edit of the profile takes effect at the next connect.
    let leftOutRoutes: [IPPrefix]
    let addedRoutes: [IPPrefix]
    /// The names it adds, by the same rule.
    let addedDomains: [DNSDomain]
    /// The DNS servers it sets in place of the gateway's, by the same rule.
    let ownDNSServers: [IPAddressLiteral]
    /// Whether it uses the names, and the routes, that the gateway reports, by
    /// the same rule.
    let usesGatewayNames: Bool
    let usesGatewayRoutes: Bool
    /// What the gateway sent, of the same moment as `metadata`: the status
    /// shows this, everything else uses the other. They differ only when
    /// `ownDNSServers` took the place of the gateway's, or the gateway's names
    /// or routes are not used.
    private var sentMetadata: EngineNetworkMetadata?
    private var networkReportValue: RouteSliceApplier.Report?
    /// What the route plan installed in this attempt, refreshed by every
    /// takeover. Kept once applying succeeded, even if publication or a
    /// later reconnect then failed.
    var networkReport: RouteSliceApplier.Report? { lock.withLock { networkReportValue } }
    private var networkMetadataValue: EngineNetworkMetadata?
    private var networkFailureValue: RouteSliceApplier.Failure?
    /// The profile of each lease the current plan names as an owner, taken
    /// while that lease was live (when the plan was made).
    private var networkOwnersValue: [LeaseID: ProfileID] = [:]
    /// The latest takeover for this attempt failed or did not run; cleared
    /// by the next one that succeeds.
    private var takeoverFailedValue = false
    /// Prefixes the kept plan skips as owned by a lease that has since been
    /// released, whose takeover failed or did not run: reported as
    /// `takeoverFailed`, never as still used by that profile.
    private var takeoverFailedPrefixesValue: Set<IPPrefix> = []

    /// The ranges a local network concerns (`LocalNetworkSettlement.ranges`).
    private var localRangesValue: [IPPrefix: LocalRange] = [:]
    var localRanges: [IPPrefix: LocalRange] { lock.withLock { localRangesValue } }

    /// Ranges whose routes came back: nothing to say about them any more.
    func recordRestored(_ prefixes: Set<IPPrefix>) {
        lock.withLock { for prefix in prefixes { localRangesValue[prefix] = nil } }
    }

    /// One look at the local networks: routes it took out are no longer
    /// installed. Inside the network section, as every takeover's refresh.
    func recordLocalNetworks(_ settlement: LocalNetworkSettlement) {
        lock.withLock {
            guard stage != .exited else { return }
            localRangesValue = settlement.ranges
            guard !settlement.withdrawn.isEmpty, let current = networkReportValue else { return }
            networkReportValue = .init(plan: current.plan, installed: current.installed.filter { !settlement.withdrawn.contains($0) },
                                       foreignRoutes: current.foreignRoutes, installedProtectionCount: current.installedProtectionCount)
            networkReportValue?.dnsServerRoutes = current.dnsServerRoutes.filter { !settlement.withdrawn.contains($0) }
        }
    }

    /// The report facts, read together: the current report, the first
    /// network failure, the latest metadata pushed to the plan, the owners'
    /// profiles, whether the latest takeover failed, and the prefixes it
    /// left unrouted.
    var networkFacts: (report: RouteSliceApplier.Report?, failure: RouteSliceApplier.Failure?, metadata: EngineNetworkMetadata?,
                       owners: [LeaseID: ProfileID], takeoverFailed: Bool, takeoverFailedPrefixes: Set<IPPrefix>) {
        lock.withLock {
            (networkReportValue, networkFailureValue, networkMetadataValue, networkOwnersValue, takeoverFailedValue, takeoverFailedPrefixesValue)
        }
    }

    /// The owners' profiles for the report the connect apply is about to
    /// publish (recorded inside the network section, before `markRoutedUp`).
    func recordNetworkOwners(_ owners: [LeaseID: ProfileID]) {
        lock.withLock { networkOwnersValue = owners }
    }

    /// M2: a takeover's result for this attempt after `released` left,
    /// inside the network section. A planned takeover that succeeded
    /// replaces the report with its plan and adds what it installed. One
    /// that failed or did not run keeps the current plan, adds what it
    /// verified, marks the takeover failed, and reports every prefix the
    /// plan skips as owned by `released` as `takeoverFailed`. The report is
    /// published (or the attempt failed with one) inside the section before
    /// the lease can take anything over, so no takeover is ever dropped.
    func refreshNetworkReport(_ takeover: NetworkOwnership.TakeoverReport, owners: [LeaseID: ProfileID], released: LeaseID) {
        lock.withLock {
            guard let current = networkReportValue, stage != .exited else { return }
            let installed = current.installed + takeover.added.filter { !current.installed.contains($0) }
            let protections = current.installedProtectionCount + takeover.protections
            if !takeover.failed, let plan = takeover.plan {
                networkReportValue = .init(plan: plan, installed: installed, foreignRoutes: takeover.foreign,
                                           installedProtectionCount: protections)
                networkReportValue?.dnsServerRoutes = current.dnsServerRoutes
                networkOwnersValue = owners
                takeoverFailedValue = false
                takeoverFailedPrefixesValue = []
            } else {
                let foreign = current.foreignRoutes + takeover.foreign.filter { !current.foreignRoutes.contains($0) }
                networkReportValue = .init(plan: current.plan, installed: installed, foreignRoutes: foreign,
                                           installedProtectionCount: protections)
                networkReportValue?.dnsServerRoutes = current.dnsServerRoutes
                networkOwnersValue.merge(owners) { kept, _ in kept }
                takeoverFailedValue = true
                for skip in current.plan.crossLease?.skipped ?? [] where skip.reason == .ownedByOtherProfile(released) {
                    takeoverFailedPrefixesValue.insert(skip.prefix)
                }
            }
        }
    }

    /// Whether the current plan skips a prefix because `owner` holds it.
    func reportNames(owner: LeaseID) -> Bool {
        lock.withLock {
            networkReportValue?.plan.crossLease?.skipped.contains { $0.reason == .ownedByOtherProfile(owner) } ?? false
        }
    }

    /// The latest metadata the server pushed (at up or reconnect), recorded
    /// before it is checked, so a failure still reports its DNS facts.
    /// M3 D2c-2: the apply's report for an attempt that ends before up
    /// without a route failure (a proven-clean DNS add failure).
    func recordUnpublishedReport(_ report: RouteSliceApplier.Report) {
        lock.withLock { networkReportValue = report; dnsFailedAtStartValue = true }
    }

    /// The attempt stays up, but its scoped DNS could not start and was
    /// rolled back.
    func recordDNSFailedAtStart() { lock.withLock { dnsFailedAtStartValue = true } }

    /// DNS failed before any driver existed: the attempt ended with it, or
    /// stayed up without scoped DNS.
    private var dnsFailedAtStartValue = false
    /// Why the connect apply deliberately did not publish DNS.
    func recordDNSHold(_ hold: EngineNetworkReport.DNSHold?) { lock.withLock { dnsHoldValue = hold } }
    private var dnsHoldValue: EngineNetworkReport.DNSHold?

    private var dnsProposalValue: WaitingDNSProposal?

    /// What the connect apply found to be approvable, in place of an earlier
    /// one. A start of names that is over replaces nothing.
    func recordDNSProposal(_ proposal: WaitingDNSProposal?, for start: NamesStart? = nil) {
        lock.withLock { if start == nil || namesStart == start { dnsProposalValue = proposal } }
    }

    /// What the connection asks for, answered or not.
    var wantedDNS: DNSPilotSubject? { lock.withLock { stage == .up && !stopRequested ? dnsProposalValue?.subject : nil } }

    /// Kept approvals hold for no server or key that the profile no longer
    /// lists. Without that proof none counts.
    var approvalsAreNarrowed: Bool { lock.withLock { approvalsAreNarrowedValue } }
    func recordApprovals(areNarrowed: Bool) { lock.withLock { approvalsAreNarrowedValue = areNarrowed } }
    private var approvalsAreNarrowedValue = false

    /// Since a reconnect, and until the attempt ends.
    private var dnsChangedValue = false

    /// What waits for the user, while the attempt is up: during a reconnect
    /// the gateway may just be sending something else.
    var dnsProposal: WaitingDNSProposal? {
        lock.withLock { stage != .up || stopRequested || dnsProposalValue?.isAnswered == true ? nil : dnsProposalValue }
    }

    /// The same, for the app to show.
    func readDNSProposal(at now: ContinuousClock.Instant) -> WaitingDNSProposal? {
        lock.withLock {
            guard stage == .up, !stopRequested, dnsProposalValue?.isAnswered == false else { return nil }
            dnsProposalValue?.read(at: now)
            return dnsProposalValue
        }
    }

    /// The user took their decision back: it waits again. A start of names
    /// that its yes began is over in the same step, for good.
    func reopenDNSProposal() {
        lock.withLock {
            endStart(.held(.notApproved))
            dnsProposalValue?.isAnswered = false
            dnsProposalValue?.renew()
        }
    }

    /// One yes answers it.
    func answerDNSProposal(_ digest: DNSProposalDigest) {
        lock.withLock { if dnsProposalValue?.digest == digest { dnsProposalValue?.isAnswered = true } }
    }

    // MARK: Names started while connected
    //
    // One yes begins at most one start, and one start has at most one end. A
    // start is over when its names are configured or failed, when nothing was
    // put in place, or when the user took the yes back.

    /// One start of names, tied to the yes that began it: the same names
    /// approved again make another one.
    struct NamesStart: Equatable, Sendable {
        fileprivate let id: UInt64
        fileprivate let digest: DNSProposalDigest
    }

    private var namesStartsBegun: UInt64 = 0
    private var namesStart: NamesStart?
    private var namesLastStart: EngineNetworkReport.DNSLastStart?
    /// The start was stopped by a reconnect with nothing left behind, and goes
    /// on once after it.
    private var namesStartWaits = false
    private var namesStartResumed = false
    /// Closed for good when the teardown begins: no start writes after it.
    private var startPermitIsClosed = false

    /// Everything a status says about names, except what a driver knows.
    struct DNSFacts {
        let hold: EngineNetworkReport.DNSHold?
        let proposal: DNSProposalDigest?
        let changedSinceConnect: Bool
        let failedAtStart: Bool
        let starting: DNSProposalDigest?
        let lastStart: EngineNetworkReport.DNSLastStart?
    }

    var dnsFacts: DNSFacts {
        lock.withLock {
            DNSFacts(hold: dnsHoldValue, proposal: stage != .up || stopRequested || dnsProposalValue?.isAnswered == true ? nil : dnsProposalValue?.digest,
                     changedSinceConnect: dnsChangedValue, failedAtStart: dnsFailedAtStartValue,
                     starting: isEnding ? nil : namesStart?.digest, lastStart: namesLastStart)
        }
    }

    /// Under the lock.
    private var isEnding: Bool { stopRequested || decided != nil || stage == .exited }

    /// Answers the proposal and begins the start of its names, in one step;
    /// nil, with nothing changed, when this connection can begin none.
    func beginNamesStart(_ digest: DNSProposalDigest) -> NamesStart? {
        lock.withLock {
            guard !startPermitIsClosed, stage == .up, !isEnding, namesStart == nil, dnsProposalValue?.digest == digest else { return nil }
            dnsProposalValue?.isAnswered = true
            namesStartsBegun += 1
            let start = NamesStart(id: namesStartsBegun, digest: digest)
            namesStart = start
            namesLastStart = nil
            namesStartWaits = false
            namesStartResumed = false
            dnsHoldValue = nil
            dnsFailedAtStartValue = false
            return start
        }
    }

    /// The connection that `start` may write in, as the count of reconnects;
    /// nil when it may not write now.
    func connection(for start: NamesStart) -> UInt64? {
        lock.withLock { mayWrite(start) ? reconnectsSeen : nil }
    }

    /// Asked right before each write.
    func stands(_ start: NamesStart, in connection: UInt64) -> Bool {
        lock.withLock { mayWrite(start) && reconnectsSeen == connection }
    }

    /// Under the lock.
    private func mayWrite(_ start: NamesStart) -> Bool {
        !startPermitIsClosed && stage == .up && !isEnding && namesStart == start
    }

    /// Whether a reconnect began since `connection`.
    func hasReconnected(since connection: UInt64) -> Bool { lock.withLock { reconnectsSeen != connection } }

    /// `start` could not write and left nothing behind. After a reconnect it
    /// waits for its end, once; otherwise it is over. Inside the network
    /// section, so the end of the reconnect comes after it.
    func interrupt(_ start: NamesStart) {
        lock.withLock {
            guard namesStart == start else { return }
            if stage == .reconnecting, !namesStartResumed { namesStartWaits = true } else { endStart(.held(nil)) }
        }
    }

    /// The start that waited for the reconnect that is over now.
    func resumeNamesStart() -> NamesStart? {
        lock.withLock {
            guard namesStartWaits, !startPermitIsClosed, stage == .up, !isEnding else { return nil }
            namesStartWaits = false
            namesStartResumed = true
            return namesStart
        }
    }

    /// Ends `start` before any driver existed.
    func end(_ start: NamesStart, _ end: EngineNetworkReport.DNSLastStart.End) {
        lock.withLock { if namesStart == start { endStart(end) } }
    }

    /// Whether `start` was not taken back or ended otherwise.
    func isCurrent(_ start: NamesStart) -> Bool { lock.withLock { namesStart == start } }

    /// What the driver that `start` registered says. The first word on how the
    /// names stand ends the start, and never another one.
    func namesReport(_ state: EngineNetworkReport.DNSState?, of start: NamesStart) {
        lock.withLock {
            guard namesStart == start else { return }
            switch state {
            case nil, .publicationHeld?, .notApplied?: break
            case .configured?: endStart(.configured, hasDriver: true)
            case .failed?, .failedCleanupPending?, .cleanupPending?: endStart(.failed, hasDriver: true)
            }
        }
    }

    /// Under the lock. A connection that ends says nothing about its start.
    private func endStart(_ end: EngineNetworkReport.DNSLastStart.End, hasDriver: Bool = false) {
        guard let start = namesStart else { return }
        namesStart = nil
        namesStartWaits = false
        guard !isEnding else { return }
        namesLastStart = .init(digest: start.digest, end: end)
        guard !hasDriver else { return }
        switch end {
        case .configured: break
        case .failed: dnsFailedAtStartValue = true
        case .held(let hold): dnsHoldValue = hold
        }
    }

    /// The start of names added these host routes. Inside the network section.
    func recordDNSServerRoutes(_ routes: [RouteRequest]) {
        lock.withLock { networkReportValue?.dnsServerRoutes = routes }
    }

    func closeStartPermit() { lock.withLock { startPermitIsClosed = true } }
    var startPermitClosed: Bool { lock.withLock { startPermitIsClosed } }

    func recordNetworkMetadata(_ metadata: EngineNetworkMetadata) {
        lock.withLock { networkMetadataValue = metadata }
    }

    /// Records why applying or keeping the route plan failed; the first
    /// failure wins. A report, when given, is kept as the historical result.
    func recordNetworkFailure(_ failure: RouteSliceApplier.Failure, report: RouteSliceApplier.Report? = nil) {
        lock.withLock {
            if networkFailureValue == nil { networkFailureValue = failure }
            if let report { networkReportValue = report }
        }
    }

    init(
        leaseID: LeaseID,
        profileID: ProfileID,
        attemptID: AttemptID,
        connection: EngineConnectionToken,
        gatewayAddress: IPAddressLiteral,
        handoff: EngineStartHandoff,
        routeSlice: Bool = false,
        dnsSubject: DNSSubject? = nil,
        leftOutRoutes: [IPPrefix] = [],
        addedRoutes: [IPPrefix] = [],
        addedDomains: [DNSDomain] = [],
        ownDNSServers: [IPAddressLiteral] = [],
        usesGatewayNames: Bool = true,
        usesGatewayRoutes: Bool = true,
        openVPN: OpenVPNStart? = nil
    ) {
        self.openVPN = openVPN
        self.routeSlice = routeSlice
        self.dnsSubject = dnsSubject
        self.leftOutRoutes = leftOutRoutes
        self.addedRoutes = addedRoutes
        self.addedDomains = addedDomains
        self.ownDNSServers = ownDNSServers
        self.usesGatewayNames = usesGatewayNames
        self.usesGatewayRoutes = usesGatewayRoutes
        self.leaseID = leaseID
        self.profileID = profileID
        self.attemptID = attemptID
        self.connection = connection
        self.gatewayAddress = gatewayAddress
        self.handoff = handoff
    }

    // MARK: Reading

    var isExited: Bool { lock.withLock { stage == .exited } }

    var shouldAbandon: Bool { lock.withLock { stopRequested } }

    var currentReservation: EngineIntent? { lock.withLock { reservation } }

    var interfaceName: TunnelInterfaceName? { lock.withLock { interface?.name } }

    var currentInterface: (any TunnelInterface)? { lock.withLock { interface } }

    var currentChannel: (any TunnelChannel)? { lock.withLock { channel } }

    var currentMetadata: EngineNetworkMetadata? { lock.withLock { metadata } }

    /// The settings this attempt uses, from what the gateway sent. Never the
    /// gateway's DNS servers when the user set others: nil then ends it.
    /// Without its names or routes if the user does not use them.
    func used(_ sent: EngineNetworkMetadata) -> EngineNetworkMetadata? {
        try? sent.using(dnsServersOf: ownDNSServers, gatewayRoutes: usesGatewayRoutes, gatewayNames: usesGatewayNames)
    }

    enum OfferOutcome: Equatable {
        case replaced
        /// A stop is asked for, or the attempt is over.
        case notNow
        /// Something else than the offers differs from what the gateway sent.
        case different
    }

    /// Another offer of all traffic without a reconnect. Nothing else moves: no
    /// stage, applied address, route, DNS or report.
    func replaceOffers(with sent: EngineNetworkMetadata) -> OfferOutcome {
        let used = used(sent)
        return lock.withLock {
            guard !stopRequested, decided == nil, stage != .exited else { return .notNow }
            guard let previous = sentMetadata, previous.withoutOffers() == sent.withoutOffers(), let used else { return .different }
            metadata = used
            sentMetadata = sent
            if networkMetadataValue != nil { networkMetadataValue = used }
            return .replaced
        }
    }

    /// The wire status. Never waits.
    func status() -> EngineStatusResult? {
        lock.withLock {
            let state: EngineState
            switch stage {
            case .exited: state = .exited
            case _ where stopRequested: state = .stopping
            case .preparing, .launched: state = .starting
            case .up: state = .up
            case .reconnecting: state = .reconnecting
            }
            let reason: EngineExitReason? = state == .exited ? (decided ?? nil) : nil
            return try? EngineStatusResult(
                engineState: state,
                interfaceName: interface?.name,
                metadata: state == .starting ? nil : sentMetadata,
                exitReason: reason,
                diagnostics: diagnostics,
                diagnosticsAppended: diagnosticsAppended,
                cleanupComplete: state == .exited && cleanupComplete
            )
        }
    }

    // MARK: Outcome

    /// Records the outcome unless one is already decided.
    func decide(_ reason: EngineExitReason?) {
        lock.withLock {
            if decided == nil { decided = .some(reason) }
        }
    }

    var hasDecidedOutcome: Bool { lock.withLock { decided != nil } }

    /// Marks a stop requested and decides `reason` if nothing is decided.
    /// Returns the process to act on and whether the runner already has its
    /// start, or nil when the engine is exited or a stop was already
    /// requested.
    func requestStop(_ reason: EngineExitReason?) -> (processID: Int32?, channel: (any TunnelChannel)?, startSent: Bool)? {
        lock.withLock {
            guard stage != .exited else { return nil }
            if decided == nil { decided = .some(reason) }
            guard !stopRequested else { return nil }
            stopRequested = true
            return (reaped ? nil : processID, channel, startSent)
        }
    }

    /// As ``requestStop(_:)`` for an OpenVPN attempt whose time to come up is
    /// over. Nil when it is up, has time left, or ends already. In the same
    /// locked step as an "up", so a late one never revives the attempt.
    func requestStopAfterStartLimit(
        now: ContinuousClock.Instant
    ) -> (processID: Int32?, channel: (any TunnelChannel)?, startSent: Bool)? {
        lock.withLock {
            guard let openVPN, now >= openVPN.deadline, stage == .preparing || stage == .launched, !stopRequested, decided == nil else {
                return nil
            }
            decided = .some(.gatewayUnreachable)
            stopRequested = true
            return (reaped ? nil : processID, channel, startSent)
        }
    }

    /// Whether the time limit of the start still counts.
    var isComingUp: Bool {
        lock.withLock { openVPN != nil && !stopRequested && decided == nil && (stage == .preparing || stage == .launched) }
    }

    /// The shortest time between two reconnects that the app asks for. The
    /// app waits for three minutes of silence; this holds for any caller.
    static let reconnectSpacing = Duration.seconds(150)
    /// After this time the runner drops the command, wherever it waited.
    static let reconnectDelivery = UInt64(5_000_000_000)
    private var lastReconnectRequest: ContinuousClock.Instant?
    /// How many reconnects of any kind the runner has reported.
    private var reconnectsSeen: UInt64 = 0
    /// The commands that the runner may still say it carried out, oldest
    /// first, by their deadlines. One that was dropped stays until a later one
    /// is carried out: at most one in each `reconnectSpacing`.
    private var reconnectsOutstanding: [UInt64] = []
    /// How many of the commands sent the runner has carried out.
    private var reconnectsRun = 0

    var requestedReconnects: Int { lock.withLock { reconnectsRun } }

    /// False when the runner names a command that it did not get, or one that
    /// it has named before. It carries them out in order, so none before this
    /// one can follow.
    func requestedReconnectRan(deadline: UInt64) -> Bool {
        lock.withLock {
            guard let place = reconnectsOutstanding.firstIndex(of: deadline) else { return false }
            reconnectsOutstanding.removeSubrange(...place)
            reconnectsRun += 1
            return true
        }
    }

    /// Allows one reconnect command for the connection that stood when it was
    /// made, and for no later one.
    struct ReconnectClaim: Sendable {
        fileprivate let connection: UInt64
        let deadline: UInt64
    }

    /// Nil when the engine is not up, is about to end, or was asked a short
    /// time ago.
    func claimReconnect(at now: ContinuousClock.Instant) -> ReconnectClaim? {
        lock.withLock {
            guard stage == .up, !stopRequested, decided == nil, channel != nil else { return nil }
            if let last = lastReconnectRequest, last.duration(to: now) < Self.reconnectSpacing { return nil }
            lastReconnectRequest = now
            return ReconnectClaim(connection: reconnectsSeen, deadline: RunnerClock.nanoseconds + Self.reconnectDelivery)
        }
    }

    /// The channel right before the send; nil when the claimed connection no
    /// longer stands undisturbed. The runner checks once more, because its
    /// own repair can begin before this helper hears of it.
    func channel(for claim: ReconnectClaim) -> (any TunnelChannel)? {
        lock.withLock {
            guard stage == .up, !stopRequested, decided == nil, claim.connection == reconnectsSeen, let channel else { return nil }
            reconnectsOutstanding.append(claim.deadline)
            return channel
        }
    }

    // MARK: Pipeline steps

    func recordReservation(_ intent: EngineIntent) {
        lock.withLock { reservation = intent }
    }

    func attach(stagedRunner path: String) {
        lock.withLock { stagedRunner = path }
    }

    func attach(interface: any TunnelInterface) {
        lock.withLock { self.interface = interface }
    }

    func attach(channel: any TunnelChannel) {
        lock.withLock { self.channel = channel }
    }

    func markIdentityFileWritten() {
        lock.withLock { identityFileWritten = true }
    }

    /// Records the launched process. Returns whether a stop was requested
    /// before it was recorded.
    func markLaunched(_ processID: Int32) -> Bool {
        lock.withLock {
            self.processID = processID
            stage = .launched
            return stopRequested
        }
    }

    /// Records that `tunnelStart` was sent. Returns whether a stop was
    /// requested meanwhile.
    func markStartSent() -> Bool {
        lock.withLock {
            startSent = true
            return stopRequested
        }
    }

    /// `sent` is what the gateway sent, when `metadata` is not exactly that.
    func markUp(metadata: EngineNetworkMetadata, sent: EngineNetworkMetadata? = nil) {
        lock.withLock {
            self.metadata = metadata
            sentMetadata = sent ?? metadata
            applied = (metadata.ipv4?.address, metadata.ipv6?.address)
            if stage != .exited { stage = .up }
        }
    }

    /// Publishes a route-slice engine as up with its report, atomically with
    /// the stop, outcome and deadline checks: refused (false) once a stop was
    /// requested, an outcome decided, or `deadline` (when given) passed. A
    /// nil report (a reconnect) keeps the current one, which a takeover may
    /// have refreshed: it is never written back from an older read.
    func markRoutedUp(metadata: EngineNetworkMetadata, sent: EngineNetworkMetadata? = nil, report: RouteSliceApplier.Report?,
                      dnsChanged: Bool = false,
                      deadline: ContinuousClock.Instant? = nil, now: () -> ContinuousClock.Instant = { ContinuousClock.now }) -> Bool {
        lock.withLock {
            guard !stopRequested, decided == nil, stage != .exited else { return false }
            guard report != nil || networkReportValue != nil else { return false }
            if let deadline, now() >= deadline { return false }
            self.metadata = metadata
            sentMetadata = sent ?? metadata
            applied = (metadata.ipv4?.address, metadata.ipv6?.address)
            if let report { networkReportValue = report }
            // What waits for the user names the old servers or names.
            // So does a yes whose names are still being put in place.
            if dnsChanged { dnsProposalValue = nil; dnsChangedValue = true; endStart(.held(nil)) }
            stage = .up
            return true
        }
    }

    func markReconnecting() {
        lock.withLock {
            if stage != .exited { stage = .reconnecting }
            reconnectsSeen += 1
            unreadableRouteChecks = 0
        }
    }

    /// Unreadable route checks in a row; a readable one or a reconnect
    /// starts over.
    private var unreadableRouteChecks = 0

    enum RouteCheck { case due, skipped, over }

    /// Whether the split routes are to be read now: only while up. Over once
    /// a stop was requested or an outcome decided.
    var routeCheck: RouteCheck {
        lock.withLock {
            guard !stopRequested, decided == nil, stage != .exited else { return .over }
            return stage == .up ? .due : .skipped
        }
    }

    /// Counts one check and, when it must end the attempt, claims the end in
    /// the same step: a proven loss at once, an unreadable table the second
    /// time in a row. True only when this call decided the outcome, with its
    /// cause recorded; the caller then kills the runner. Nothing counts and
    /// nothing is claimed when a reconnect, stop or outcome came first.
    func claimEnd(after standing: RouteStanding) -> Bool {
        lock.withLock {
            guard !stopRequested, decided == nil, stage == .up else { return false }
            let failure: RouteSliceApplier.Failure
            switch standing {
            case .standing:
                unreadableRouteChecks = 0
                return false
            case .lost: failure = .routesLost
            case .leftOutRouted: failure = .leftOutRouted
            case .unreadable:
                unreadableRouteChecks += 1
                guard unreadableRouteChecks >= 2 else { return false }
                failure = .routesUnverified
            }
            if networkFailureValue == nil { networkFailureValue = failure }
            decided = .some(.networkApplyFailed)
            return true
        }
    }

    /// Ends the connected attempt because a change to its routes could not be
    /// proven to keep a left-out range off the tunnel. True as in
    /// `claimEnd(after:)`. A reconnect under way does not save it: the routes
    /// are changed already.
    func claimEnd(unproven failure: RouteSliceApplier.Failure) -> Bool {
        lock.withLock {
            guard !stopRequested, decided == nil, stage == .up || stage == .reconnecting else { return false }
            if networkFailureValue == nil { networkFailureValue = failure }
            decided = .some(.networkApplyFailed)
            return true
        }
    }

    /// The addresses applied at `up`.
    var appliedPair: (ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?)? { lock.withLock { applied } }

    func appendDiagnostic(_ line: EngineDiagnosticLine) {
        lock.withLock {
            diagnostics.append(line)
            diagnosticsAppended = min(diagnosticsAppended + 1, EngineWireLimits.diagnosticsMaximumCount)
            if diagnostics.count > EngineRunnerProtocolContract.diagnosticRetainedLines {
                diagnostics.removeFirst(diagnostics.count - EngineRunnerProtocolContract.diagnosticRetainedLines)
            }
        }
    }

    // MARK: The child

    /// Reaps the child if it has exited. Kill and reap are serialized by the
    /// lock, so a kill never reaches a reaped, and so reusable, process ID.
    func pollExit(_ processes: any EngineProcessControl) -> ChildExit? {
        lock.withLock {
            guard let processID, !reaped else { return nil }
            guard let exit = processes.pollExit(processID) else { return nil }
            reaped = true
            return exit
        }
    }

    /// SIGKILL to the child while it is unreaped.
    func killChild(_ processes: any EngineProcessControl) {
        lock.withLock {
            guard let processID, !reaped else { return }
            processes.killChild(processID)
        }
    }

    var hasUnreapedChild: Bool { lock.withLock { processID != nil && !reaped } }

    // MARK: Teardown

    /// Takes the resources teardown releases.
    func takeResources() -> (
        interface: (any TunnelInterface)?,
        channel: (any TunnelChannel)?,
        identityFileWritten: Bool,
        stagedRunner: String?
    ) {
        lock.withLock {
            let taken = (interface, channel, identityFileWritten, stagedRunner)
            channel = nil
            stagedRunner = nil
            return taken
        }
    }

    /// `cleanupComplete`: proven, for an OpenVPN engine, that nothing of it is
    /// left.
    func markExited(cleanupComplete: Bool = false) {
        lock.withLock {
            if decided == nil { decided = .some(.engineCrashed) }
            self.cleanupComplete = cleanupComplete
            stage = .exited
        }
    }
}

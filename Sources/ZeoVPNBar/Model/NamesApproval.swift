import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// The names and DNS servers that one approval covers, and the VPN servers it
/// counts for, as the helper wrote them down. The app shows them and never
/// fills in its own.
struct ApprovedNames: Equatable, Sendable {
    let servers: [IPAddressLiteral]
    let gatewayNames: [DNSDomain]
    let addedNames: [DNSDomain]
    /// Every server of the profile, or the connected one alone. Each key
    /// counts for each of them.
    var gateways: [VPNEndpoint] = []
    var keys: [ServerPin] = []
    /// In place of keys, the certificate rules of an OpenVPN profile.
    var rules: [OpenVPNTrustDigest] = []

    /// The names here that work under none of `other`'s, in this order. A
    /// name also covers everything below it.
    func missing(in other: ApprovedNames) -> [DNSDomain] {
        let theirs = (other.gatewayNames + other.addedNames).map(\.rawValue)
        return (gatewayNames + addedNames).filter { name in
            !theirs.contains { name.rawValue == $0 || name.rawValue.hasSuffix("." + $0) }
        }
    }
}

/// What waits for the user's yes.
struct NamesProposal: Equatable, Sendable {
    /// Why the VPN asks, by the helper.
    enum Reason: Equatable, Sendable {
        case first
        /// The user took back what was approved, and approved nothing since.
        case takenBack
        /// The same list as approved, at a server or with a key that was not.
        case gateways
        /// Other names or DNS servers.
        case settings
    }

    /// Names this exact proposal to the helper. The app only hands it back.
    let token: DNSProposalDigest
    let names: ApprovedNames
    /// An approval with an end date still covers all of it.
    let isInUse: Bool
    var reason = Reason.first
}

struct KeptNamesApproval: Equatable, Sendable {
    enum Term: Equatable, Sendable {
        /// Given in the app, without an end.
        case since(Date)
        /// An earlier one, from the administrator's command.
        case until(Date)
    }

    let names: ApprovedNames
    let term: Term
    /// It is the one that covers the running connection.
    var isCurrent = false
}

/// What a proposal has that no earlier approval of this VPN has, by the
/// helper's list of them. Empty when nothing was approved before: then all of
/// it is new.
struct NewInProposal: Equatable, Sendable {
    /// In words for the user, in the order of the window.
    enum Kind: String, Sendable {
        case dnsServers = "DNS servers", names, servers = "VPN servers", keys, rules = "certificate rules"
    }

    private(set) var servers: Set<IPAddressLiteral> = []
    private(set) var names: Set<DNSDomain> = []
    private(set) var gateways: Set<VPNEndpoint> = []
    private(set) var keys: Set<ServerPin> = []
    private(set) var rules: Set<OpenVPNTrustDigest> = []
    /// What of it stands in the profile at this moment.
    private(set) var inProfile: [Kind] = []
    /// The rest. The gateway sent it, or the profile had it when the VPN was
    /// connected: the helper does not say which.
    private(set) var elsewhere: [Kind] = []

    init() {}

    /// What a profile lists now. The user can have changed it since the
    /// connect, so each entry is looked up in it.
    struct Listed {
        var servers: [IPAddressLiteral] = []
        var names: [DNSDomain] = []
        var gateways: [VPNEndpoint] = []
        var keys: [ServerPin] = []
        var rules: [OpenVPNTrustDigest] = []
    }

    init(_ proposal: ApprovedNames, since kept: [ApprovedNames], profile: Listed) {
        guard !kept.isEmpty else { return }
        servers = Set(proposal.servers).subtracting(kept.flatMap(\.servers))
        names = Set(proposal.gatewayNames + proposal.addedNames).subtracting(kept.flatMap { $0.gatewayNames + $0.addedNames })
        gateways = Set(proposal.gateways).subtracting(kept.flatMap(\.gateways))
        keys = Set(proposal.keys).subtracting(kept.flatMap(\.keys))
        rules = Set(proposal.rules).subtracting(kept.flatMap(\.rules))
        func sort<Entry: Hashable>(_ kind: Kind, _ new: Set<Entry>, _ listed: [Entry]) {
            if !new.isDisjoint(with: listed) { inProfile.append(kind) }
            if !new.isSubset(of: listed) { elsewhere.append(kind) }
        }
        sort(.dnsServers, servers, profile.servers)
        sort(.names, names, profile.names)
        sort(.servers, gateways, profile.gateways)
        sort(.keys, keys, profile.keys)
        sort(.rules, rules, profile.rules)
    }

    var isEmpty: Bool { servers.isEmpty && names.isEmpty && gateways.isEmpty && keys.isEmpty && rules.isEmpty }
}

/// One answer of the helper about a profile.
struct NamesApprovalReading: Equatable, Sendable {
    var waiting: NamesProposal?
    /// One for each list that the VPN's servers sent and the user approved,
    /// the newest first.
    var kept: [KeptNamesApproval] = []
    /// False for an older helper, which cannot say what a newer one kept.
    var isSupported = true
}

/// Why the helper gave no usable answer.
struct NamesApprovalUnavailable: Error, Equatable, Sendable {}

enum NamesApprovalAnswer: Equatable, Sendable {
    /// Kept. Names that are not in use yet come with the next connection.
    case approved
    /// Kept, and the helper puts the names in place in this connection now.
    case starting
    /// The proposal is no longer the one that waits. Nothing was approved.
    case notCurrent
    /// The helper could not keep it. Nothing was approved.
    case notSaved
    /// The helper keeps as many as it can, for this profile or of profiles.
    /// Nothing was approved, and none was dropped.
    case full
    /// It is not known whether the helper took the yes.
    case unknown
}

enum NamesTakeBackAnswer: Equatable, Sendable {
    /// No approval is left, and the names are no longer in use.
    case done
    /// The approval is gone. The names are not proven gone yet.
    case cleaningUp
    /// Nothing proves that the approval is gone.
    case failed
    /// An older helper, which uses no approval of the app. One that a newer
    /// helper kept counts again after the next update.
    case notSupported
}

/// The helper's side of the approval. Only the app's window asks for one:
/// the command line tool has no way here.
protocol NamesApprovalService: Sendable {
    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading
    /// `attempt` is the connection whose proposal was shown.
    func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer
}

/// For graphs without a helper that can keep an approval: nothing waits.
struct NamesApprovalNotIncluded: NamesApprovalService {
    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading { .init() }
    func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer {
        .notCurrent
    }
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .done }
}

/// What a profile's page shows about its approval.
struct NamesApprovalState: Equatable, Sendable {
    var waiting: NamesProposal?
    var kept: [KeptNamesApproval] = []
    var isUnreadable = false
    /// The last try to take the approval back, unless it was done.
    var takeBackProblem: NamesTakeBackAnswer?
    /// The connection that was up when the user approved names it did not
    /// have. They start in it, or come with the next one.
    var reconnect: Reconnect?

    struct Reconnect: Equatable, Sendable {
        let attempt: AttemptID
        /// The approval it is about; the page says it beside no other.
        let names: ApprovedNames
        /// The proposal that the user said yes to, and that yes.
        let token: DNSProposalDigest
        let answer: NamesAnswerID
        var said = Said.nextConnection

        /// What the helper answered.
        enum Said: Equatable, Sendable {
            case starting
            case nextConnection
            /// The answer was lost. Only the helper's report can tell more.
            case nothing
        }
    }

    var isEmpty: Bool { waiting == nil && kept.isEmpty && !isUnreadable && takeBackProblem == nil }

    /// `needed` by the report. Not beside a question that can be answered now,
    /// or another line that already says what to do.
    func asksForNewConnection(_ needed: Bool) -> Bool { needed && waiting == nil && !isUnreadable && !saysReconnect && takeBackProblem == nil }

    /// The hint, only beside the approval it is about. It is kept through a
    /// failed reading, but not said then.
    var shownHint: Reconnect? { reconnect.flatMap { hint in kept.contains { $0.names == hint.names } ? hint : nil } }
    var saysReconnect: Bool { shownHint.map { $0.said != .nothing } ?? false }
}

/// How the names of one yes go on, by the helper's report.
enum NamesStart: Equatable, Sendable {
    case starting
    case ended(EngineNetworkReport.DNSLastStart.End)
    /// The helper said nothing of a start in this connection.
    case nextConnection
    /// A later start took its place, so its own end is not known.
    case superseded
    /// The helper's answer was lost, and its report says nothing either.
    case unknown

    /// `answer`: the latest yes that the report is newer than.
    init(_ hint: NamesApprovalState.Reconnect, report: EngineNetworkReport?, answer: NamesAnswerID?) {
        if report?.dnsStarting == hint.token {
            self = .starting
        } else if answer == hint.answer, let last = report?.dnsLastStart, last.digest == hint.token {
            // Without the answer it can be the end of an earlier yes to the same proposal.
            self = .ended(last.end)
        } else {
            self = switch hint.said {
            // An older report cannot know of this start yet.
            case .starting: answer == hint.answer ? .superseded : .starting
            case .nextConnection: .nextConnection
            case .nothing: .unknown
            }
        }
    }

    /// Nothing is left to say about it.
    var isSettled: Bool { self == .superseded || self == .ended(.configured) }
}

extension AppModel {
    /// Reads what waits and what is kept. A later reading wins.
    func reloadNamesApproval(_ profileID: ProfileID) async {
        namesApprovalReads[profileID, default: 0] &+= 1
        let read = namesApprovalReads[profileID]
        var state = NamesApprovalState()
        var isSupported = true
        do {
            let reading = try await dependencies.namesApproval.read(for: profileID)
            (state.waiting, state.kept) = (reading.waiting, reading.kept)
            isSupported = reading.isSupported
        } catch {
            // Without a helper that may run there is nothing to say here; the
            // app asks for the helper elsewhere. It proves nothing either.
            let hasHelper = ![nil, .notRegistered, .notFound, .requiresApproval].contains(await dependencies.helperStatusSource.observe().registration)
            (state.isUnreadable, isSupported) = (hasHelper, false)
        }
        guard namesApprovalReads[profileID] == read, !Task.isCancelled else { return }
        let last = namesApprovals[profileID]
        // Said until it is settled: a failure by an answer that no approval is
        // left, the names by the latest report.
        let settled = last?.takeBackProblem == .cleaningUp ? namesAreGone(profileID) : state.kept.isEmpty && !state.isUnreadable && isSupported
        if !settled { state.takeBackProblem = last?.takeBackProblem }
        // After a lost answer the helper can still be busy with the yes, so an
        // approval that is not there yet proves nothing.
        if let hint = last?.reconnect, let start = namesStart(hint, for: profileID), !start.isSettled,
           hint.said == .nothing || state.isUnreadable || state.kept.contains(where: { $0.names == hint.names }) {
            state.reconnect = hint
        }
        namesApprovals[profileID] = state
    }

    /// Needs no Touch ID: it only takes something away.
    func takeBackNamesApproval(_ profileID: ProfileID) async {
        reconnect.withdrawLoginStart(profileID)
        // Before the answer: the report about the names can come first.
        namesTakenBack[profileID] = runtimeStates[profileID]?.attemptID
        let answer = await dependencies.namesApproval.takeBack(for: profileID)
        namesEvidenceAtTakeBack[profileID] = answer == .cleaningUp ? connectionDetails[profileID].map(NamesEvidence.init) : nil
        namesApprovals[profileID, default: NamesApprovalState()].takeBackProblem = switch answer {
        case .done: nil
        case .cleaningUp: .cleaningUp
        case .failed, .notSupported: .failed
        }
        if [.failed, .notSupported].contains(answer) { namesTakenBack[profileID] = nil }
        namesApprovals[profileID]?.reconnect = nil
        await reloadNamesApproval(profileID)
    }

    /// Whether the app has seen, since it was told that names are not proven
    /// gone, that none of this profile are in use.
    private func namesAreGone(_ profileID: ProfileID) -> Bool {
        guard let now = connectionDetails[profileID].map(NamesEvidence.init) else { return false }
        return now.isNews(since: namesEvidenceAtTakeBack[profileID])
    }

    /// After a deletion, whose own clean-up took the approval back.
    func forgetNamesApproval(_ profileID: ProfileID) {
        namesApprovalReads[profileID, default: 0] &+= 1
        namesApprovals[profileID] = nil
        namesEvidenceAtTakeBack[profileID] = nil
        namesTakenBack[profileID] = nil
    }
}

/// What a connection's details say about its names, and nothing else: any
/// other change of the details is no news about them.
struct NamesEvidence: Equatable, Sendable {
    var attempt: AttemptID?
    var dns: EngineNetworkReport.DNSState?
    var hold: EngineNetworkReport.DNSHold?
    var ended: AttemptID?
    var isCleanedUp = false

    /// Proof that came after `known`.
    func isNews(since known: NamesEvidence?) -> Bool { self != known && provesNamesGone }

    var provesNamesGone: Bool {
        if attempt == nil { return isCleanedUp }
        return switch dns {
        case .failed, .notApplied: true
        // The other holder can be this profile's own earlier connection.
        case .publicationHeld: hold != .namesHeld
        case nil, .configured, .failedCleanupPending, .cleanupPending: false
        }
    }
}

extension NamesEvidence {
    init(_ details: RuntimeConnectionDetails) {
        self.init(attempt: details.attemptID)
        (dns, hold) = (details.network?.dns, details.network?.dnsHold)
        (ended, isCleanedUp) = (details.endedNetwork?.attemptID, details.endedNetwork?.cleanupConfirmed == true)
    }
}

/// The part of a deletion that takes the approval back.
enum NamesApprovalCleanup {
    /// Without a registered helper nothing can use an approval, and a deletion
    /// must be able to end; so then there is nothing to wait for.
    static func isGone(_ profileID: ProfileID, approvals: any NamesApprovalService, status: any HelperStatusSource) async -> Bool {
        switch await approvals.takeBack(for: profileID) {
        // A deleted profile's ID comes back only with a restored backup.
        case .done, .cleaningUp, .notSupported: return true
        case .failed: return [nil, .notRegistered, .notFound].contains(await status.observe().registration)
        }
    }
}

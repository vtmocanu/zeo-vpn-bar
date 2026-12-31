import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// The names and DNS servers that one approval covers, as the helper wrote
/// them down. The app shows them and never fills in its own.
struct ApprovedNames: Equatable, Sendable {
    let servers: [IPAddressLiteral]
    let gatewayNames: [DNSDomain]
    let addedNames: [DNSDomain]

    var count: Int { gatewayNames.count + addedNames.count }
}

/// What waits for the user's yes.
struct NamesProposal: Equatable, Sendable {
    /// Names this exact proposal to the helper. The app only hands it back.
    let token: DNSProposalDigest
    let names: ApprovedNames
    /// An approval with an end date still covers all of it.
    let isInUse: Bool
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
}

/// One answer of the helper about a profile.
struct NamesApprovalReading: Equatable, Sendable {
    var waiting: NamesProposal?
    var kept: KeptNamesApproval?
    /// False for an older helper, which cannot say what a newer one kept.
    var isSupported = true
}

/// Why the helper gave no usable answer.
struct NamesApprovalUnavailable: Error, Equatable, Sendable {}

enum NamesApprovalAnswer: Equatable, Sendable {
    /// Kept. Names that are not in use yet come with the next connection.
    case approved
    /// The proposal is no longer the one that waits. Nothing was approved.
    case notCurrent
    /// The helper could not keep it. Nothing was approved.
    case notSaved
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
    func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer
}

/// For graphs without a helper that can keep an approval: nothing waits.
struct NamesApprovalNotIncluded: NamesApprovalService {
    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading { .init() }
    func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer {
        .notCurrent
    }
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .done }
}

/// What a profile's page shows about its approval.
struct NamesApprovalState: Equatable, Sendable {
    var waiting: NamesProposal?
    var kept: KeptNamesApproval?
    var isUnreadable = false
    /// The last try to take the approval back, unless it was done.
    var takeBackProblem: NamesTakeBackAnswer?
    /// The connection that was up when the user approved names it does not
    /// have. They come with the next one.
    var reconnectFor: AttemptID?

    var isEmpty: Bool { waiting == nil && kept == nil && !isUnreadable && takeBackProblem == nil && reconnectFor == nil }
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
            state = NamesApprovalState(isUnreadable: true)
        }
        guard namesApprovalReads[profileID] == read, !Task.isCancelled else { return }
        let last = namesApprovals[profileID]
        // Said until it is settled: a failure by an answer that no approval is
        // left, the names by the latest report.
        let settled = last?.takeBackProblem == .cleaningUp ? namesAreGone(profileID) : state.kept == nil && !state.isUnreadable && isSupported
        if !settled { state.takeBackProblem = last?.takeBackProblem }
        if let attempt = last?.reconnectFor, attempt == runtimeStates[profileID]?.attemptID, state.isUnreadable || state.kept != nil {
            state.reconnectFor = attempt
        }
        namesApprovals[profileID] = state
    }

    /// Needs no Touch ID: it only takes something away.
    func takeBackNamesApproval(_ profileID: ProfileID) async {
        let answer = await dependencies.namesApproval.takeBack(for: profileID)
        namesReportAtTakeBack[profileID] = answer == .cleaningUp ? connectionDetails[profileID] : nil
        namesApprovals[profileID, default: NamesApprovalState()].takeBackProblem = switch answer {
        case .done: nil
        case .cleaningUp: .cleaningUp
        case .failed, .notSupported: .failed
        }
        namesApprovals[profileID]?.reconnectFor = nil
        await reloadNamesApproval(profileID)
    }

    /// Whether the latest report proves that no names of this profile are in
    /// use. It is always the current connection's, or that of the last one.
    private func namesAreGone(_ profileID: ProfileID) -> Bool {
        #if ZEOVPN_ROUTE_SLICE
        guard let details = connectionDetails[profileID], details != namesReportAtTakeBack[profileID] else { return false }
        if details.attemptID == nil { return details.endedNetwork?.cleanupConfirmed == true }
        return details.network.map(Self.provesNamesGone) ?? false
        #else
        return false
        #endif
    }

    /// Names held by "another" user of them can be this profile's own, left
    /// from an earlier connection.
    static func provesNamesGone(_ report: EngineNetworkReport) -> Bool {
        switch report.dns {
        case .failed, .notApplied: true
        case .publicationHeld: report.dnsHold != .namesHeld
        case nil, .configured, .failedCleanupPending, .cleanupPending: false
        }
    }

    /// After a deletion, whose own clean-up took the approval back.
    func forgetNamesApproval(_ profileID: ProfileID) {
        namesApprovalReads[profileID, default: 0] &+= 1
        namesApprovals[profileID] = nil
        namesReportAtTakeBack[profileID] = nil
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

import Foundation
import VPNCore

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
    let token: String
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
}

/// The helper's side of the approval. Only the app's window asks for one:
/// the command line tool has no way here.
protocol NamesApprovalService: Sendable {
    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading
    func approve(_ proposal: NamesProposal, for profileID: ProfileID) async -> NamesApprovalAnswer
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer
}

/// For graphs without a helper that can keep an approval: nothing waits.
struct NamesApprovalNotIncluded: NamesApprovalService {
    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading { .init() }
    func approve(_ proposal: NamesProposal, for profileID: ProfileID) async -> NamesApprovalAnswer { .unknown }
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .done }
}

/// What a profile's page shows about its approval.
struct NamesApprovalState: Equatable, Sendable {
    var waiting: NamesProposal?
    var kept: KeptNamesApproval?
    var isUnreadable = false
    /// The last try to take the approval back, unless it was done.
    var takeBackProblem: NamesTakeBackAnswer?
    /// The connection whose names that try had to take away.
    var takeBackAttempt: AttemptID?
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
        do {
            let reading = try await dependencies.namesApproval.read(for: profileID)
            (state.waiting, state.kept) = (reading.waiting, reading.kept)
        } catch {
            state = NamesApprovalState(isUnreadable: true)
        }
        guard namesApprovalReads[profileID] == read, !Task.isCancelled else { return }
        let last = namesApprovals[profileID]
        // Said until it is settled: a failure by an answer that no approval is
        // left, the names by the connection's own report.
        let settled = last?.takeBackProblem == .cleaningUp ? namesAreGone(profileID, of: last?.takeBackAttempt) : state.kept == nil && !state.isUnreadable
        if let last, !settled { (state.takeBackProblem, state.takeBackAttempt) = (last.takeBackProblem, last.takeBackAttempt) }
        if let attempt = last?.reconnectFor, attempt == runtimeStates[profileID]?.attemptID, state.isUnreadable || state.kept != nil {
            state.reconnectFor = attempt
        }
        namesApprovals[profileID] = state
    }

    /// Needs no Touch ID: it only takes something away.
    func takeBackNamesApproval(_ profileID: ProfileID) async {
        let attempt = runtimeStates[profileID]?.attemptID
        let answer = await dependencies.namesApproval.takeBack(for: profileID)
        namesApprovals[profileID, default: NamesApprovalState()].takeBackProblem = answer == .done ? nil : answer
        namesApprovals[profileID]?.takeBackAttempt = attempt
        namesApprovals[profileID]?.reconnectFor = nil
        await reloadNamesApproval(profileID)
    }

    /// Whether the report of `attempt` proves its names gone. Without an
    /// attempt nothing here can prove it; trying again asks the helper.
    private func namesAreGone(_ profileID: ProfileID, of attempt: AttemptID?) -> Bool {
        #if ZEOVPN_ROUTE_SLICE
        guard let attempt, let details = connectionDetails[profileID] else { return false }
        if let ended = details.endedNetwork, ended.attemptID == attempt { return ended.cleanupConfirmed }
        guard details.attemptID == attempt, let network = details.network else { return false }
        return switch network.dns {
        case .failed, .publicationHeld, .notApplied: true
        case nil, .configured, .failedCleanupPending, .cleanupPending: false
        }
        #else
        return false
        #endif
    }

    /// After a deletion, whose own clean-up took the approval back.
    func forgetNamesApproval(_ profileID: ProfileID) {
        namesApprovalReads[profileID, default: 0] &+= 1
        namesApprovals[profileID] = nil
    }
}

/// The part of a deletion that takes the approval back.
enum NamesApprovalCleanup {
    /// Without a registered helper nothing can use an approval, and a deletion
    /// must be able to end; so then there is nothing to wait for.
    static func isGone(_ profileID: ProfileID, approvals: any NamesApprovalService, status: any HelperStatusSource) async -> Bool {
        switch await approvals.takeBack(for: profileID) {
        case .done, .cleaningUp: return true
        case .failed: return [nil, .notRegistered, .notFound].contains(await status.observe().registration)
        }
    }
}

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
    let names: ApprovedNames
    let approvedAt: Date
    /// Only for an earlier approval, from before the app could ask.
    var expiresAt: Date?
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
    func waiting(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesProposal?
    func kept(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> KeptNamesApproval?
    func approve(_ proposal: NamesProposal, for profileID: ProfileID) async -> NamesApprovalAnswer
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer
}

/// For graphs without a helper that can keep an approval: nothing waits.
struct NamesApprovalNotIncluded: NamesApprovalService {
    func waiting(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesProposal? { nil }
    func kept(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> KeptNamesApproval? { nil }
    func approve(_ proposal: NamesProposal, for profileID: ProfileID) async -> NamesApprovalAnswer { .unknown }
    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer { .failed }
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
        do {
            state.waiting = try await dependencies.namesApproval.waiting(for: profileID)
            state.kept = try await dependencies.namesApproval.kept(for: profileID)
        } catch {
            state = NamesApprovalState(isUnreadable: true)
        }
        guard namesApprovalReads[profileID] == read, !Task.isCancelled else { return }
        let isConnected = runtimeStates[profileID]?.isConnected == true
        let last = namesApprovals[profileID]
        // Said until the next connection starts, or an approval is there again.
        if let problem = last?.takeBackProblem, problem == .cleaningUp ? state.kept == nil && isConnected : state.kept != nil || state.isUnreadable {
            state.takeBackProblem = problem
        }
        if let attempt = last?.reconnectFor, attempt == runtimeStates[profileID]?.attemptID, state.isUnreadable || state.kept != nil {
            state.reconnectFor = attempt
        }
        namesApprovals[profileID] = state
    }

    /// Needs no Touch ID: it only takes something away.
    func takeBackNamesApproval(_ profileID: ProfileID) async {
        let answer = await dependencies.namesApproval.takeBack(for: profileID)
        namesApprovals[profileID, default: NamesApprovalState()].takeBackProblem = answer == .done ? nil : answer
        namesApprovals[profileID]?.reconnectFor = nil
        await reloadNamesApproval(profileID)
    }

    /// After a deletion. If it fails, what is left names a profile that no
    /// longer exists, and a profile that is added again gets a new identity.
    func forgetNamesApproval(_ profileID: ProfileID) async {
        namesApprovalReads[profileID, default: 0] &+= 1
        namesApprovals[profileID] = nil
        _ = await dependencies.namesApproval.takeBack(for: profileID)
    }
}

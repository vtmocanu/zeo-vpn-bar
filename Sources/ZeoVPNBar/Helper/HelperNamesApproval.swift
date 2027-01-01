import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// The approvals that the installed helper keeps.
struct HelperNamesApproval: NamesApprovalService {
    let helper: any HelperNamesService

    func read(for profileID: ProfileID) async throws(NamesApprovalUnavailable) -> NamesApprovalReading {
        switch await helper.namesApproval(of: profileID) {
        case .success(let result):
            return NamesApprovalReading(
                waiting: result.proposal.map {
                    NamesProposal(token: $0.digest, names: ApprovedNames($0.names, at: $0.gateways), isInUse: $0.inUse, reason: .init($0.reason))
                },
                kept: result.approvals.compactMap(KeptNamesApproval.init)
            )
        case .failed(.protocolError(.unknownOperation)): return NamesApprovalReading(isSupported: false)
        case .failed, .leaseReleased: throw NamesApprovalUnavailable()
        }
    }

    func approve(_ proposal: NamesProposal, for profileID: ProfileID, attempt: AttemptID?, answer: NamesAnswerID, through coordinator: RuntimeCoordinator) async -> NamesApprovalAnswer {
        guard let attempt else { return .notCurrent }
        return switch await coordinator.approveNames(proposal.token, answer: answer, profileID: profileID, attemptID: attempt) {
        case .success(.nextConnection): .approved
        case .success(.starting): .starting
        case .success(.full): .full
        case .success(.changed), .success(.notWaiting), .leaseReleased: .notCurrent
        // The answer was lost, or the helper cannot tell: the yes may count.
        case .failed(.protocolError(.internalFailure)), .failed(.unavailable), .failed(.malformedResponse), .failed(.requestIDMismatch): .unknown
        case .success(.notSaved), .failed(.protocolError): .notSaved
        }
    }

    func takeBack(for profileID: ProfileID) async -> NamesTakeBackAnswer {
        switch await helper.withdrawNames(of: profileID) {
        case .success(.withdrawn), .success(.absent): .done
        case .success(.cleaningUp): .cleaningUp
        case .failed(.protocolError(.unknownOperation)): .notSupported
        case .success(.notSaved), .failed, .leaseReleased: .failed
        }
    }
}

extension ApprovedNames {
    init(_ names: DNSApprovalNames, at gateways: ProfileGateways) {
        self.init(servers: names.servers, gatewayNames: names.gatewayDomains, addedNames: names.profileDomains,
                  gateways: gateways.endpoints)
        for key in gateways.keys {
            switch key {
            case .pin(let pin): keys.append(pin)
            case .openVPNTrust(let digest): rules.append(digest)
            }
        }
    }
}

extension NamesProposal.Reason {
    init(_ reason: DNSApprovalResult.Reason) {
        self = switch reason {
        case .first: .first
        case .takenBack: .takenBack
        case .gateways: .gateways
        case .settings: .settings
        }
    }
}

extension KeptNamesApproval {
    init?(_ approval: DNSApprovalResult.Approval) {
        func date(_ seconds: UInt64) -> Date { Date(timeIntervalSince1970: TimeInterval(seconds)) }
        guard let term = approval.approvedAt.map({ Term.since(date($0)) }) ?? approval.expiresAt.map({ Term.until(date($0)) }) else { return nil }
        self.init(names: ApprovedNames(approval.names, at: approval.gateways), term: term, isCurrent: approval.isCurrent)
    }
}

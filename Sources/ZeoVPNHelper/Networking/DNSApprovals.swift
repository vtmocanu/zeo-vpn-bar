#if ZEOVPN_ROUTE_SLICE
import CryptoKit
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
import VPNCore

/// What one user decided in the app about one profile, as it stands now.
enum UserApprovalRead: Equatable, Sendable {
    case none
    /// There is a record that cannot be read or trusted.
    case unreadable
    case decided(DNSApproval)

    static func evaluate(_ file: FixtureActivationFile, uid: UInt32, profileID: ProfileID) -> UserApprovalRead {
        switch file {
        case .absent: .none
        case .refused: .unreadable
        case .bytes(let data): DNSApproval.parse(data, uid: uid, profileID: profileID).map(UserApprovalRead.decided) ?? .unreadable
        }
    }
}

/// Both kinds of approval by the user, from one look at the store. A new
/// connection asks the administrator's grant only when the app never asked:
/// see `DNSAuthorization.bind`.
struct DNSApprovals: Equatable, Sendable {
    var user = UserApprovalRead.none
    var grant: PilotGrantRead

    /// Whether the user's yes is what can be missing. A store or record that
    /// cannot be trusted is never answered with a proposal.
    var approvable: Bool {
        switch user {
        case .decided: true
        case .unreadable: false
        case .none: grant.approvable
        }
    }

    /// Why an approvable read does not cover an attempt.
    func hold(wanted: DNSPilotSubject?, uid: UInt32?) -> EngineNetworkReport.DNSHold {
        switch user {
        case .unreadable: return .approvalUnreadable
        case .decided(let approval): return approval.decision == .takenBack ? .notApproved : .approvalChanged
        case .none: break
        }
        switch grant {
        case .active(let grant):
            guard let wanted, let uid, grant.decision(for: wanted, uid: uid) == .changed else { return .notApproved }
            return .approvalChanged
        case .invalid(.expired): return .approvalExpired
        case .absent, .notArmed: return .notApproved
        case .refused, .invalid: return .approvalUnreadable
        }
    }

    /// What is approved for `uid` and the profile, for the app to show. An
    /// approval taken back is none.
    func shown(profileID: ProfileID, uid: UInt32) -> DNSApprovalResult.Approval? {
        switch user {
        case .unreadable: return nil
        case .decided(let approval):
            guard case .approved(let subject) = approval.decision, let names = subject.wireNames else { return nil }
            return try? .init(names: names, approvedAt: UInt64(exactly: approval.decidedAt), expiresAt: nil)
        case .none:
            guard case .active(let grant) = grant, grant.uid == uid, let names = grant.entries.first(where: { $0.profileID == profileID })?.wireNames
            else { return nil }
            return try? .init(names: names, approvedAt: nil, expiresAt: UInt64(exactly: grant.expiresAt))
        }
    }

    /// Whether an earlier approval with an end date covers all of `subject`.
    func grantCovers(_ subject: DNSPilotSubject, uid: UInt32) -> Bool {
        guard user == .none, case .active(let grant) = grant else { return false }
        return grant.decision(for: subject, uid: uid) == .authorized
    }
}

extension DNSPilotSubject {
    /// For the app. Names that only an administrator's grant has count as the
    /// user's: it was the user who added them.
    var wireNames: DNSApprovalNames? {
        try? DNSApprovalNames(servers: servers, gatewayDomains: domains, profileDomains: allDomains.filter { !domains.contains($0) })
    }
}

/// What one running attempt would publish and the user has not approved in
/// the app. In memory only; it ends with the attempt or after one yes.
struct WaitingDNSProposal: Sendable {
    /// After this long without the app asking, an earlier digest no longer
    /// counts: nobody can still be looking at it.
    static let idleLimit: Duration = .seconds(600)

    let subject: DNSPilotSubject
    let uid: UInt32
    private let context: String
    private(set) var digest: DNSProposalDigest
    private var lastAsked: ContinuousClock.Instant

    init?(subject: DNSPilotSubject, uid: UInt32, leaseID: LeaseID, attemptID: AttemptID, at now: ContinuousClock.Instant) {
        let context = "\(uid)|\(leaseID.rawValue)|\(attemptID.rawValue)|"
        guard uid != 0, let digest = Self.makeDigest(context, subject) else { return nil }
        self.subject = subject; self.uid = uid; self.context = context; self.digest = digest
        lastAsked = now
    }

    /// The digest as of now: the same while the app keeps asking.
    mutating func ask(at now: ContinuousClock.Instant) -> DNSProposalDigest {
        if lastAsked.duration(to: now) >= Self.idleLimit, let fresh = Self.makeDigest(context, subject) { digest = fresh }
        lastAsked = now
        return digest
    }

    private static func makeDigest(_ context: String, _ subject: DNSPilotSubject) -> DNSProposalDigest? {
        guard let bytes = subject.canonicalBytes else { return nil }
        var hash = SHA256()
        hash.update(data: Data(context.utf8))
        hash.update(data: Data((0..<16).map { _ in UInt8.random(in: .min ... .max) }))
        hash.update(data: bytes)
        return DNSProposalDigest(rawValue: hash.finalize().map { String(format: "%02x", $0) }.joined())
    }
}
#endif

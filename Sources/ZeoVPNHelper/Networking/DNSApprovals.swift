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

/// What one running attempt would publish, for the user to approve in the
/// app. In memory only, until the attempt ends: after a yes it stays, so that
/// the user can approve again when they took that back.
struct WaitingDNSProposal: Sendable {
    /// A digest counts this long after the app last read what it names. The
    /// app's steady status questions do not prolong it.
    static let limit: Duration = .seconds(600)

    let subject: DNSPilotSubject
    let uid: UInt32
    private let context: String
    private(set) var digest: DNSProposalDigest
    /// The user's own decision covers it: nothing waits.
    var isAnswered: Bool
    private var lastRead: ContinuousClock.Instant

    init?(subject: DNSPilotSubject, uid: UInt32, leaseID: LeaseID, attemptID: AttemptID, isAnswered: Bool, at now: ContinuousClock.Instant) {
        let context = "\(uid)|\(leaseID.rawValue)|\(attemptID.rawValue)|"
        guard uid != 0, let digest = Self.makeDigest(context, subject) else { return nil }
        self.subject = subject; self.uid = uid; self.context = context; self.digest = digest; self.isAnswered = isAnswered
        lastRead = now
    }

    func counts(at now: ContinuousClock.Instant) -> Bool { lastRead.duration(to: now) < Self.limit }

    /// The app reads the servers and names: the same digest again while it
    /// counts, otherwise a new one.
    mutating func read(at now: ContinuousClock.Instant) {
        if !counts(at: now) { renew() }
        lastRead = now
    }

    /// A yes that is under way no longer counts.
    mutating func renew() {
        if let fresh = Self.makeDigest(context, subject) { digest = fresh }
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

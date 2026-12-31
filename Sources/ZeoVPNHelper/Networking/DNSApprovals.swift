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

    /// What counts for a connection of this kind. The administrator's grant
    /// knows only pins, so whatever it is, it says nothing about another kind.
    func applying(to check: ServerCheck) -> DNSApprovals {
        check.isPin ? self : DNSApprovals(user: user, grant: .notArmed)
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

    /// What is approved for `uid` and the profile, for the app to show.
    /// `wanted` is what the running connection asks for, if there is one.
    func shown(profileID: ProfileID, uid: UInt32, wanted: DNSPilotSubject?) -> [DNSApprovalResult.Approval] {
        switch user {
        case .unreadable: return []
        case .decided(let approval):
            return approval.yeses.compactMap { yes in
                guard let names = try? DNSApprovalNames(servers: yes.servers, gatewayDomains: yes.domains, profileDomains: yes.profileDomains) else { return nil }
                return try? .init(names: names, gateways: yes.gateways, isCurrent: wanted.map(yes.covers) == true,
                                  approvedAt: UInt64(exactly: yes.approvedAt), expiresAt: nil)
            }
        case .none:
            guard case .active(let grant) = grant, grant.uid == uid, let entry = grant.entries.first(where: { $0.profileID == profileID }),
                  let names = entry.wireNames, let gateways = ProfileGateways(endpoints: [entry.endpoint], checks: [entry.serverCheck]),
                  let approval = try? DNSApprovalResult.Approval(names: names, gateways: gateways, isCurrent: wanted.map { grant.extraDomains(for: $0, uid: uid) != nil } == true,
                                                                 approvedAt: nil, expiresAt: UInt64(exactly: grant.expiresAt))
            else { return [] }
            return [approval]
        }
    }

    /// Why `wanted` has to be asked for.
    func reason(for wanted: DNSPilotSubject) -> DNSApprovalResult.Reason {
        guard case .decided(let approval) = user else { return .first }
        guard !approval.yeses.isEmpty else { return approval.decision == .takenBack ? .takenBack : .first }
        let same = approval.yeses.contains { $0.isSameList(as: wanted) && Set(wanted.profileDomains).isSubset(of: $0.profileDomains) }
        return same ? .gateways : .settings
    }

    /// The user's record with a yes to `waiting`. Nil when it cannot be made;
    /// `isFull` when only the room is missing.
    func adding(_ waiting: WaitingDNSProposal, profileID: ProfileID, at time: Int64) -> (approval: DNSApproval?, isFull: Bool) {
        guard user != .unreadable, let yes = DNSApproval.Yes(waiting.subject, gateways: waiting.gateways, isUnlisted: waiting.isUnlisted, approvedAt: time) else { return (nil, false) }
        let earlier: DNSApproval? = if case .decided(let approval) = user { approval }
            else { DNSApproval(uid: waiting.uid, profileID: profileID, decidedAt: time, decision: .approved([])) }
        guard let earlier else { return (nil, false) }
        let next = earlier.adding(yes)
        return (next, next == nil)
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
    /// The servers and keys that the yes will be for.
    let gateways: ProfileGateways
    /// `gateways` is one port that the profile does not list.
    let isUnlisted: Bool
    let uid: UInt32
    private let context: String
    private(set) var digest: DNSProposalDigest
    /// The user's own decision covers it: nothing waits.
    var isAnswered: Bool
    private var lastRead: ContinuousClock.Instant

    init?(subject: DNSPilotSubject, gateways: ProfileGateways, isUnlisted: Bool, uid: UInt32, leaseID: LeaseID, attemptID: AttemptID, isAnswered: Bool, at now: ContinuousClock.Instant) {
        // Every part has a fixed alphabet without the separators.
        let context = "\(uid)|\(leaseID.rawValue)|\(attemptID.rawValue)|"
            + gateways.endpoints.map { "\($0.host) \($0.port)" }.joined(separator: ",") + "|" + gateways.keys.map(\.rawValue).joined(separator: ",") + "|"
        guard uid != 0, let digest = Self.makeDigest(context, subject) else { return nil }
        self.subject = subject; self.gateways = gateways; self.isUnlisted = isUnlisted; self.uid = uid; self.context = context; self.digest = digest; self.isAnswered = isAnswered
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

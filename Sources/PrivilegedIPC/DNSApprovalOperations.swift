import Foundation
import VPNCore

// The user's own approval of a VPN's names and DNS servers (PRD #4).
// Route-slice sessions only. The user is the connection's, never a field.

/// Names one proposal of the helper. Only a token: the app hands it back.
public struct DNSProposalDigest: RawRepresentable, Hashable, Sendable {
    public let rawValue: String

    /// Nil for anything but 64 lowercase hex digits.
    public init?(rawValue: String) {
        guard rawValue.utf8.count == 64, rawValue.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }) else { return nil }
        self.rawValue = rawValue
    }
}

/// The servers and names that one approval covers, the gateway's names and
/// the user's apart.
public struct DNSApprovalNames: Equatable, Sendable {
    public static let maximumNames = 64

    public let servers: [IPAddressLiteral]
    public let gatewayDomains: [DNSDomain]
    public let profileDomains: [DNSDomain]

    public init(servers: [IPAddressLiteral], gatewayDomains: [DNSDomain], profileDomains: [DNSDomain]) throws {
        let names = gatewayDomains + profileDomains
        guard (1...EngineNetworkMetadata.maximumDNSServers).contains(servers.count), Set(servers).count == servers.count,
              servers.allSatisfy({ $0.family == .ipv4 }),
              (1...Self.maximumNames).contains(names.count), Set(names).count == names.count
        else { throw EngineResultError.inconsistentStatus }
        self.servers = servers; self.gatewayDomains = gatewayDomains; self.profileDomains = profileDomains
    }
}

/// `dns.approval`: what is approved for one profile, and what waits.
public struct DNSApprovalRequest: Equatable, Sendable {
    public let profileID: ProfileID
    public init(profileID: ProfileID) { self.profileID = profileID }
}

public struct DNSApprovalResult: Equatable, Sendable {
    public struct Approval: Equatable, Sendable {
        public let names: DNSApprovalNames
        /// Seconds since 1970. Nil for an earlier approval by an
        /// administrator, which records only its end.
        public let approvedAt: UInt64?
        /// Nil for an approval given in the app: it has no end date.
        public let expiresAt: UInt64?

        /// Exactly one of the two times.
        public init(names: DNSApprovalNames, approvedAt: UInt64?, expiresAt: UInt64?) throws {
            guard (approvedAt == nil) != (expiresAt == nil) else { throw EngineResultError.inconsistentStatus }
            self.names = names; self.approvedAt = approvedAt; self.expiresAt = expiresAt
        }
    }

    public struct Proposal: Equatable, Sendable {
        /// The same as the status's `dnsProposal`.
        public let digest: DNSProposalDigest
        public let names: DNSApprovalNames
        /// An earlier approval with an end date still covers all of it.
        public let inUse: Bool

        public init(digest: DNSProposalDigest, names: DNSApprovalNames, inUse: Bool) {
            self.digest = digest; self.names = names; self.inUse = inUse
        }
    }

    public let approval: Approval?
    public let proposal: Proposal?

    public init(approval: Approval?, proposal: Proposal?) { self.approval = approval; self.proposal = proposal }
}

/// `dns.approve`: the user's yes to one proposal of a running attempt.
public struct DNSApproveRequest: ~Copyable, Sendable {
    /// What the app asked the user, so that a helper never keeps a yes to a
    /// question it does not know. Not a proof that anybody was asked.
    public static let questionVersion: UInt16 = 1

    public let profileID: ProfileID
    public let leaseID: LeaseID
    public let attemptID: AttemptID
    public let digest: DNSProposalDigest
    private let capability: LeaseCapability

    public init(profileID: ProfileID, leaseID: LeaseID, capability: consuming LeaseCapability, attemptID: AttemptID, digest: DNSProposalDigest) {
        self.profileID = profileID; self.leaseID = leaseID; self.attemptID = attemptID; self.digest = digest
        self.capability = capability
    }

    public borrowing func withCapabilityBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try capability.withUnsafeBytes(body)
    }
}

public enum DNSApproveResult: String, CaseIterable, Sendable {
    /// Kept. Names that are not in use yet come with the next connection.
    case nextConnection
    /// Another proposal waits by now. Nothing was approved.
    case changed
    /// Nothing waits any more. Nothing was approved.
    case notWaiting
    /// It could not be kept. The proposal still waits. An `internalFailure`
    /// instead means that it is not known.
    case notSaved
}

/// `dns.withdraw`: takes back what is approved for one profile.
public struct DNSWithdrawRequest: Equatable, Sendable {
    public let profileID: ProfileID
    public init(profileID: ProfileID) { self.profileID = profileID }
}

public enum DNSWithdrawResult: String, CaseIterable, Sendable {
    /// No approval is left, and its names are proven gone.
    case withdrawn
    /// There was none.
    case absent
    /// The approval is gone; its names are not proven gone yet.
    case cleaningUp
    /// Nothing proves that the approval is gone.
    case notSaved
}

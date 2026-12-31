import PrivilegedIPC
import VPNCore

// The payloads of `dns.approval`, `dns.approve` and `dns.withdraw`. Exact
// keys; literals and names must be canonical; unknown tokens are refused.

extension RequestPayloadDecoders {
    public static func decodeDNSApproval(_ payload: JSONValue) throws -> DNSApprovalRequest {
        try requireExactKeys(payload, .dnsApproval)
        return DNSApprovalRequest(profileID: try requireProfileID(payload))
    }

    public static func decodeDNSWithdraw(_ payload: JSONValue) throws -> DNSWithdrawRequest {
        try requireExactKeys(payload, .dnsWithdraw)
        return DNSWithdrawRequest(profileID: try requireProfileID(payload))
    }

    public static func decodeDNSApprove(_ payload: JSONValue) throws -> DNSApproveRequest {
        try requireExactKeys(payload, .dnsApprove)
        guard let question = payload.member("questionVersion").flatMap(CodecScalars.uint16(from:)), question == DNSApproveRequest.questionVersion,
              let digestText = payload.member("digest").flatMap(CodecScalars.string(from:)) else { throw CodecSemanticError(.invalidRequest) }
        guard let digest = DNSProposalDigest(rawValue: digestText) else { throw CodecSemanticError(.invalidArgument) }
        let profileID = try requireProfileID(payload)
        let leaseID = try requireLeaseID(payload)
        let attemptID = try requireAttemptID(payload)
        let capability = try requireCapability(payload)
        return DNSApproveRequest(profileID: profileID, leaseID: leaseID, capability: capability, attemptID: attemptID, digest: digest)
    }
}

extension PayloadEncoders {
    public static func dnsApprovalRequestPayload(_ request: DNSApprovalRequest) -> JSONValue {
        .object(["profileID": .string(request.profileID.rawValue)])
    }

    public static func dnsWithdrawRequestPayload(_ request: DNSWithdrawRequest) -> JSONValue {
        .object(["profileID": .string(request.profileID.rawValue)])
    }

    public static func dnsApproveResultPayload(_ result: DNSApproveResult) -> JSONValue { .object(["outcome": .string(result.rawValue)]) }
    public static func dnsWithdrawResultPayload(_ result: DNSWithdrawResult) -> JSONValue { .object(["outcome": .string(result.rawValue)]) }

    /// `{approval, proposal}`, each null or its object. `approval` always has
    /// both times, exactly one of them null.
    public static func dnsApprovalResultPayload(_ result: DNSApprovalResult) -> JSONValue {
        .object([
            "approval": result.approval.map { approval in
                .object(names(approval.names).merging([
                    "approvedAt": approval.approvedAt.map(CodecScalars.numberToken) ?? .null,
                    "expiresAt": approval.expiresAt.map(CodecScalars.numberToken) ?? .null,
                ]) { $1 })
            } ?? .null,
            "proposal": result.proposal.map { proposal in
                .object(names(proposal.names).merging([
                    "digest": .string(proposal.digest.rawValue), "inUse": .bool(proposal.inUse),
                ]) { $1 })
            } ?? .null,
        ])
    }

    private static func names(_ names: DNSApprovalNames) -> [String: JSONValue] {
        ["gatewayDomains": .array(names.gatewayDomains.map { .string($0.rawValue) }),
         "profileDomains": .array(names.profileDomains.map { .string($0.rawValue) }),
         "servers": .array(names.servers.map { .string($0.rawValue) })]
    }
}

extension ResultPayloadDecoders {
    public static func decodeDNSApprove(_ value: JSONValue) throws -> DNSApproveResult {
        try requireExactKeys(value, .dnsApprove)
        guard let result = value.member("outcome").flatMap(CodecScalars.string(from:)).flatMap(DNSApproveResult.init(rawValue:))
        else { throw ResponseDecodeError.malformed }
        return result
    }

    public static func decodeDNSWithdraw(_ value: JSONValue) throws -> DNSWithdrawResult {
        try requireExactKeys(value, .dnsWithdraw)
        guard let result = value.member("outcome").flatMap(CodecScalars.string(from:)).flatMap(DNSWithdrawResult.init(rawValue:))
        else { throw ResponseDecodeError.malformed }
        return result
    }

    public static func decodeDNSApproval(_ value: JSONValue) throws -> DNSApprovalResult {
        try requireExactKeys(value, .dnsApproval)
        guard let approval = value.member("approval"), let proposal = value.member("proposal") else { throw ResponseDecodeError.malformed }
        return DNSApprovalResult(approval: approval == .null ? nil : try decodeApproval(approval),
                                 proposal: proposal == .null ? nil : try decodeProposal(proposal))
    }

    private static func decodeApproval(_ value: JSONValue) throws -> DNSApprovalResult.Approval {
        guard value.objectKeys == ["approvedAt", "expiresAt", "gatewayDomains", "profileDomains", "servers"] else { throw ResponseDecodeError.malformed }
        do {
            return try .init(names: decodeNames(value), approvedAt: time(value, "approvedAt"), expiresAt: time(value, "expiresAt"))
        } catch { throw ResponseDecodeError.malformed }
    }

    private static func decodeProposal(_ value: JSONValue) throws -> DNSApprovalResult.Proposal {
        guard value.objectKeys == ["digest", "gatewayDomains", "inUse", "profileDomains", "servers"], case .bool(let inUse)? = value.member("inUse"),
              let digest = value.member("digest").flatMap(CodecScalars.string(from:)).flatMap(DNSProposalDigest.init(rawValue:))
        else { throw ResponseDecodeError.malformed }
        return .init(digest: digest, names: try decodeNames(value), inUse: inUse)
    }

    private static func decodeNames(_ value: JSONValue) throws -> DNSApprovalNames {
        func texts(_ key: String) throws -> [String] {
            guard case .array(let raw)? = value.member(key), raw.count <= DNSApprovalNames.maximumNames else { throw ResponseDecodeError.malformed }
            return try raw.map {
                guard let text = CodecScalars.string(from: $0) else { throw ResponseDecodeError.malformed }
                return text
            }
        }
        func domains(_ key: String) throws -> [DNSDomain] {
            try texts(key).map {
                guard let domain = DNSDomain(rawValue: $0), domain.rawValue == $0 else { throw ResponseDecodeError.malformed }
                return domain
            }
        }
        let servers = try texts("servers").map {
            guard let server = IPAddressLiteral(rawValue: $0), server.rawValue == $0 else { throw ResponseDecodeError.malformed }
            return server
        }
        do {
            return try DNSApprovalNames(servers: servers, gatewayDomains: domains("gatewayDomains"), profileDomains: domains("profileDomains"))
        } catch { throw ResponseDecodeError.malformed }
    }

    private static func time(_ value: JSONValue, _ key: String) throws -> UInt64? {
        switch value.member(key) {
        case .null?: return nil
        case let raw?:
            guard let time = CodecScalars.uint64(from: raw) else { throw ResponseDecodeError.malformed }
            return time
        case nil: throw ResponseDecodeError.malformed
        }
    }
}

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

    /// `{approvals, proposal}`; the proposal is null or its object. An
    /// approval always has both times, exactly one of them null.
    public static func dnsApprovalResultPayload(_ result: DNSApprovalResult) -> JSONValue {
        .object([
            "approvals": .array(result.approvals.map { approval in
                .object(names(approval.names, approval.gateways).merging([
                    "current": .bool(approval.isCurrent),
                    "approvedAt": approval.approvedAt.map(CodecScalars.numberToken) ?? .null,
                    "expiresAt": approval.expiresAt.map(CodecScalars.numberToken) ?? .null,
                ]) { $1 })
            }),
            "proposal": result.proposal.map { proposal in
                .object(names(proposal.names, proposal.gateways).merging([
                    "digest": .string(proposal.digest.rawValue), "inUse": .bool(proposal.inUse), "reason": .string(proposal.reason.rawValue),
                ]) { $1 })
            } ?? .null,
        ])
    }

    private static func names(_ names: DNSApprovalNames, _ gateways: ProfileGateways) -> [String: JSONValue] {
        ["gatewayDomains": .array(names.gatewayDomains.map { .string($0.rawValue) }),
         "gateways": ProfileGatewaysCodec.payload(gateways),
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
        guard case .array(let approvals)? = value.member("approvals"), approvals.count <= DNSApprovalResult.maximumApprovals,
              let proposal = value.member("proposal") else { throw ResponseDecodeError.malformed }
        return DNSApprovalResult(approvals: try approvals.map(decodeApproval),
                                 proposal: proposal == .null ? nil : try decodeProposal(proposal))
    }

    private static func decodeApproval(_ value: JSONValue) throws -> DNSApprovalResult.Approval {
        guard value.objectKeys == ["approvedAt", "current", "expiresAt", "gatewayDomains", "gateways", "profileDomains", "servers"],
              case .bool(let current)? = value.member("current"), let gateways = value.member("gateways").flatMap(ProfileGatewaysCodec.decode) else { throw ResponseDecodeError.malformed }
        do {
            return try .init(names: decodeNames(value), gateways: gateways, isCurrent: current, approvedAt: time(value, "approvedAt"), expiresAt: time(value, "expiresAt"))
        } catch { throw ResponseDecodeError.malformed }
    }

    private static func decodeProposal(_ value: JSONValue) throws -> DNSApprovalResult.Proposal {
        guard value.objectKeys == ["digest", "gatewayDomains", "gateways", "inUse", "profileDomains", "reason", "servers"],
              let gateways = value.member("gateways").flatMap(ProfileGatewaysCodec.decode),
              let reason = value.member("reason").flatMap(CodecScalars.string(from:)).flatMap(DNSApprovalResult.Reason.init(rawValue:)), case .bool(let inUse)? = value.member("inUse"),
              let digest = value.member("digest").flatMap(CodecScalars.string(from:)).flatMap(DNSProposalDigest.init(rawValue:))
        else { throw ResponseDecodeError.malformed }
        return .init(digest: digest, names: try decodeNames(value), gateways: gateways, reason: reason, inUse: inUse)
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

/// `{endpoints: [{host, port}], keys}`, in the starts and `dns.approval`. A key
/// is a pin, or the digest of an OpenVPN profile's certificate rules.
enum ProfileGatewaysCodec {
    static func payload(_ gateways: ProfileGateways) -> JSONValue {
        .object([
            "endpoints": .array(gateways.endpoints.map { .object(["host": .string($0.host), "port": CodecScalars.numberToken($0.port)]) }),
            "keys": .array(gateways.keys.map { .string($0.rawValue) }),
        ])
    }

    /// Nil for anything outside the bounds or not canonical.
    static func decode(_ value: JSONValue) -> ProfileGateways? {
        guard value.objectKeys == ["endpoints", "keys"], case .array(let rawEndpoints)? = value.member("endpoints"),
              rawEndpoints.count <= ProfileGateways.maximumEndpoints, case .array(let rawKeys)? = value.member("keys"),
              rawKeys.count <= ProfileGateways.maximumKeys else { return nil }
        let endpoints = rawEndpoints.compactMap { raw -> VPNEndpoint? in
            guard raw.objectKeys == ["host", "port"], let host = raw.member("host").flatMap(CodecScalars.string(from:)),
                  let port = raw.member("port").flatMap(CodecScalars.uint16(from:)),
                  let endpoint = try? VPNEndpoint(host: host, port: Int(port)), endpoint.host == host else { return nil }
            return endpoint
        }
        let keys = rawKeys.compactMap { raw -> ServerCheck? in
            guard let text = CodecScalars.string(from: raw), let key = ServerCheck(rawValue: text), key.rawValue == text else { return nil }
            return key
        }
        guard endpoints.count == rawEndpoints.count, keys.count == rawKeys.count else { return nil }
        return ProfileGateways(endpoints: endpoints, checks: keys)
    }
}

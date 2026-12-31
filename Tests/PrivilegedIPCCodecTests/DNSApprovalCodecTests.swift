import Foundation
import PrivilegedIPC
@testable import PrivilegedIPCCodec
import Testing
import VPNCore

// The messages of the approval in the app. Synthetic values only.

private let profile = ProfileID(rawValue: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")!
private let lease = LeaseID(rawValue: "cccccccc-cccc-4ccc-8ccc-cccccccccccc")!
private let attempt = AttemptID(rawValue: "dddddddd-dddd-4ddd-8ddd-dddddddddddd")!
private let digest = DNSProposalDigest(rawValue: String(repeating: "0f", count: 32))!

private func names(servers: [String] = ["198.51.100.53"], gateway: [String] = ["corp.example"], own: [String] = ["added.example"]) throws -> DNSApprovalNames {
    func domains(_ texts: [String]) throws -> [DNSDomain] { try texts.map { try #require(DNSDomain(rawValue: $0)) } }
    return try DNSApprovalNames(servers: servers.map { try #require(IPAddressLiteral(rawValue: $0)) }, gatewayDomains: domains(gateway),
                                profileDomains: domains(own))
}

private let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!

private func gateways() throws -> ProfileGateways {
    try #require(ProfileGateways(endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443), VPNEndpoint(host: "2001:db8::7", port: 8443)], keys: [pin]))
}

private func members(_ value: JSONValue?) throws -> [String: JSONValue] {
    guard case .object(let members)? = value else { throw CodecSemanticError(.internalFailure) }
    return members
}

@Suite("Codec: approving names in the app")
struct DNSApprovalCodecTests {
    @Test("a digest is 64 lowercase hex digits and nothing else")
    func digests() {
        #expect(DNSProposalDigest(rawValue: String(repeating: "a9", count: 32)) != nil)
        for bad in ["", String(repeating: "a", count: 63), String(repeating: "a", count: 65), String(repeating: "A", count: 64), String(repeating: "g", count: 64)] {
            #expect(DNSProposalDigest(rawValue: bad) == nil)
        }
    }

    @Test("the names of an approval are bounded, IPv4 and never doubled")
    func nameBounds() throws {
        #expect(try names(own: []).profileDomains.isEmpty)
        #expect(try names(gateway: [], own: ["added.example"]).gatewayDomains.isEmpty)
        let many = (0...DNSApprovalNames.maximumNames).map { "d\($0).example" }
        #expect(try names(gateway: Array(many.dropLast()), own: []).gatewayDomains.count == DNSApprovalNames.maximumNames)
        #expect(throws: EngineResultError.self) { try names(gateway: many, own: []) }
        #expect(throws: EngineResultError.self) { try names(gateway: [], own: []) }
        #expect(throws: EngineResultError.self) { try names(gateway: ["added.example"]) }
        for servers in [[], ["2001:db8::53"], ["198.51.100.53", "198.51.100.53"], (1...4).map { "198.51.100.\($0)" }] {
            #expect(throws: EngineResultError.self) { try names(servers: servers) }
        }
    }

    @Test("dns.approve: golden bytes, and the helper reads what the app sent")
    func approve() throws {
        let capability = (0..<32).map { UInt8($0) }
        let request = DNSApproveRequest(profileID: profile, leaseID: lease, capability: try LeaseCapability(copying: capability), attemptID: attempt, digest: digest)
        let id = try #require(RequestID(rawValue: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"))
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        let frame = try WireEnvelopeCodec.encodeDNSApproveRequest(requestID: id, protocolVersion: slice, request: request)
        let data = frame.withUnsafeBytes { Data($0) }
        #expect(String(decoding: data, as: UTF8.self) == """
        {"operation":"dns.approve","payload":{"attemptID":"\(attempt.rawValue)","capability":"\(Base64URLCodec.encode(capability))","digest":"\(digest.rawValue)","leaseID":"\(lease.rawValue)","profileID":"\(profile.rawValue)","questionVersion":1},"protocolVersion":\(slice),"requestID":"\(id.rawValue)","wireEnvelopeVersion":1}
        """)
        guard case .decoded(let decoded) = WireEnvelopeCodec.decodeRequestFrame(data) else { Issue.record("not decoded"); return }
        let read = try RequestPayloadDecoders.decodeDNSApprove(decoded.payload)
        #expect(read.profileID == profile && read.leaseID == lease && read.attemptID == attempt && read.digest == digest)
        #expect(read.withCapabilityBytes { Array($0) } == capability)

        let valid = try members(decoded.payload)
        func refused(_ key: String, _ value: JSONValue?, _ code: PrivilegedIPCErrorCode) {
            var copy = valid
            copy[key] = value
            #expect(throws: CodecSemanticError(code), "\(key)") { _ = try RequestPayloadDecoders.decodeDNSApprove(.object(copy)) }
        }
        // A yes to a question this helper does not know.
        refused("questionVersion", .number("2"), .invalidRequest)
        refused("questionVersion", .number("0"), .invalidRequest)
        refused("questionVersion", nil, .invalidRequest)
        refused("digest", .null, .invalidRequest)
        refused("digest", .string("0f"), .invalidArgument)
        // The user is the connection's; nobody can name one.
        refused("uid", .number("501"), .invalidRequest)
    }

    @Test("the two requests about a profile have nothing but the profile")
    func profileRequests() throws {
        let approval = PayloadEncoders.dnsApprovalRequestPayload(DNSApprovalRequest(profileID: profile))
        let withdraw = PayloadEncoders.dnsWithdrawRequestPayload(DNSWithdrawRequest(profileID: profile))
        #expect(try RequestPayloadDecoders.decodeDNSApproval(approval).profileID == profile)
        #expect(try RequestPayloadDecoders.decodeDNSWithdraw(withdraw).profileID == profile)
        let more = JSONValue.object(["profileID": .string(profile.rawValue), "uid": .number("501")])
        #expect(throws: CodecSemanticError(.invalidRequest)) { try RequestPayloadDecoders.decodeDNSApproval(more) }
        #expect(throws: CodecSemanticError(.invalidRequest)) { try RequestPayloadDecoders.decodeDNSWithdraw(more) }
    }

    @Test("what is approved and what waits read back, alone, together and not at all")
    func approvalRoundTrip() throws {
        let given = try DNSApprovalResult.Approval(names: names(), gateways: gateways(), isCurrent: true, approvedAt: 1_800_000_000, expiresAt: nil)
        let earlier = try DNSApprovalResult.Approval(names: names(own: []), gateways: gateways(), isCurrent: false, approvedAt: nil, expiresAt: 1_800_600_000)
        let waiting = try DNSApprovalResult.Reason.allCases.map { DNSApprovalResult.Proposal(digest: digest, names: try names(), gateways: try gateways(), reason: $0, inUse: true) }
        for approvals in [[], [given], [earlier], [given, earlier]] {
            for proposal in [nil] + waiting {
                let result = DNSApprovalResult(approvals: approvals, proposal: proposal)
                #expect(try ResultPayloadDecoders.decodeDNSApproval(PayloadEncoders.dnsApprovalResultPayload(result)) == result)
            }
        }
        #expect(throws: EngineResultError.self) { try DNSApprovalResult.Approval(names: names(), gateways: gateways(), isCurrent: false, approvedAt: 1, expiresAt: 2) }
        #expect(throws: EngineResultError.self) { try DNSApprovalResult.Approval(names: names(), gateways: gateways(), isCurrent: false, approvedAt: nil, expiresAt: nil) }
    }

    @Test("a client without OpenVPN gets only what names keys: anything else would make the whole answer unreadable there")
    func pinsOnly() throws {
        let rules = try ServerCheck.openVPNTrust(#require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32))))
        let byKey = try gateways(), byRules = try #require(ProfileGateways(endpoints: byKey.endpoints, checks: [rules]))
        func given(_ gateways: ProfileGateways) throws -> DNSApprovalResult.Approval {
            try .init(names: names(), gateways: gateways, isCurrent: false, approvedAt: 1_800_000_000, expiresAt: nil)
        }
        func waiting(_ gateways: ProfileGateways) throws -> DNSApprovalResult.Proposal {
            .init(digest: digest, names: try names(), gateways: gateways, reason: .first, inUse: false)
        }
        let kept = try DNSApprovalResult(approvals: [given(byKey)], proposal: waiting(byKey))
        #expect(kept.pinsOnly == kept)
        #expect(try DNSApprovalResult(approvals: [given(byRules), given(byKey)], proposal: waiting(byRules)).pinsOnly
            == DNSApprovalResult(approvals: [given(byKey)], proposal: nil))
        // The reader of a client that knows no other kind of key.
        guard case .object(let sent) = try PayloadEncoders.dnsApprovalResultPayload(DNSApprovalResult(approvals: [given(byRules), given(byKey)], proposal: waiting(byRules)).pinsOnly),
              case .array(let approvals)? = sent["approvals"] else { Issue.record("no answer"); return }
        for approval in approvals {
            guard case .array(let keys)? = approval.member("gateways")?.member("keys") else { Issue.record("no keys"); return }
            #expect(keys.allSatisfy { CodecScalars.string(from: $0).flatMap(ServerPin.init(rawValue:)) != nil })
        }
        #expect(approvals.count == 1 && sent["proposal"] == .null)
    }

    @Test("an answer with anything unknown, missing or not canonical is malformed")
    func approvalStrictness() throws {
        let result = DNSApprovalResult(approvals: [try .init(names: names(), gateways: gateways(), isCurrent: true, approvedAt: 1, expiresAt: nil)],
                                       proposal: .init(digest: digest, names: try names(), gateways: try gateways(), reason: .first, inUse: false))
        let whole = try members(PayloadEncoders.dnsApprovalResultPayload(result))
        func refused(_ part: String, _ key: String, _ value: JSONValue?) throws {
            var outer = whole
            guard case .array(let approvals)? = whole["approvals"] else { Issue.record("no list"); return }
            var inner = try members(part == "approval" ? approvals.first : whole[part])
            inner[key] = value
            if part == "approval" { outer["approvals"] = .array([.object(inner)]) } else { outer[part] = .object(inner) }
            #expect(throws: ResponseDecodeError.malformed, "\(part).\(key)") { try ResultPayloadDecoders.decodeDNSApproval(.object(outer)) }
        }
        for part in ["approval", "proposal"] {
            try refused(part, "servers", .array([.string("198.051.100.53")]))
            try refused(part, "servers", nil)
            try refused(part, "gatewayDomains", .array([.string("CORP.example")]))
            try refused(part, "profileDomains", .array([.string("corp.example")]))
            try refused(part, "extra", .null)
            try refused(part, "gateways", nil)
            try refused(part, "gateways", .null)
            func with(host: String, port: String = "443", keys: [String] = [pin.rawValue]) -> JSONValue {
                .object(["endpoints": .array([.object(["host": .string(host), "port": .number(port)])]), "keys": .array(keys.map { .string($0) })])
            }
            try refused(part, "gateways", with(host: "VPN.example.com"))
            try refused(part, "gateways", with(host: "vpn.example.com", port: "0"))
            try refused(part, "gateways", with(host: "vpn.example.com", keys: []))
            try refused(part, "gateways", with(host: "vpn.example.com", keys: [pin.rawValue, pin.rawValue]))
        }
        try refused("approval", "expiresAt", .number("2"))
        try refused("approval", "approvedAt", .number("-1"))
        try refused("approval", "approvedAt", nil)
        try refused("approval", "current", .null)
        try refused("proposal", "reason", .string("other"))
        try refused("proposal", "digest", .string("0f"))
        try refused("proposal", "inUse", .number("1"))
        #expect(throws: ResponseDecodeError.malformed) { try ResultPayloadDecoders.decodeDNSApproval(.object(["approvals": .array([])])) }
    }

    @Test("every outcome reads back, and no other word does")
    func outcomes() throws {
        for result in DNSApproveResult.allCases { #expect(try ResultPayloadDecoders.decodeDNSApprove(PayloadEncoders.dnsApproveResultPayload(result)) == result) }
        for result in DNSWithdrawResult.allCases { #expect(try ResultPayloadDecoders.decodeDNSWithdraw(PayloadEncoders.dnsWithdrawResultPayload(result)) == result) }
        let other = JSONValue.object(["outcome": .string("approved")])
        #expect(throws: ResponseDecodeError.malformed) { try ResultPayloadDecoders.decodeDNSApprove(other) }
        #expect(throws: ResponseDecodeError.malformed) { try ResultPayloadDecoders.decodeDNSWithdraw(other) }
    }

    @Test("the longest answer fits the unchanged frame limit")
    func maximalFrame() throws {
        let label = String(repeating: "a", count: 63)
        let long = try (0..<DNSApprovalNames.maximumNames).map {
            try #require(DNSDomain(rawValue: "d\($0 + 10)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 54)).test"))
        }
        let servers = try ["198.51.100.201", "198.51.100.202", "198.51.100.203"].map { try #require(IPAddressLiteral(rawValue: $0)) }
        // The helper's record holds 32 KiB: one longest list and some short ones.
        let names = try DNSApprovalNames(servers: servers, gatewayDomains: long, profileDomains: [])
        let endpoints = try (10..<26).map { try VPNEndpoint(host: "d\($0)\(String(repeating: "c", count: 60)).\(String(repeating: "e", count: 11)).test", port: 65_000) }
        let keys = try ["A", "B", "C", "D"].map { try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: $0, count: 42) + "A=")) }
        let most = try #require(ProfileGateways(endpoints: endpoints, keys: keys))
        let one = try #require(ProfileGateways(endpoints: [endpoints[0]], keys: [keys[0]]))
        let approvals = try [DNSApprovalResult.Approval(names: names, gateways: most, isCurrent: true, approvedAt: .max, expiresAt: nil)] + (0..<7).map {
            try .init(names: DNSApprovalNames(servers: servers, gatewayDomains: Array(long[($0 * 9)..<($0 * 9 + 9)]), profileDomains: []), gateways: one,
                      isCurrent: false, approvedAt: .max, expiresAt: nil)
        }
        let kept = PayloadEncoders.dnsApprovalResultPayload(DNSApprovalResult(approvals: approvals, proposal: nil))
        #expect(CanonicalJSONWriter.data(from: kept).count > 32 * 1024 && approvals.count == DNSApprovalResult.maximumApprovals)
        let result = DNSApprovalResult(approvals: approvals,
                                       proposal: .init(digest: digest, names: names, gateways: most, reason: .settings, inUse: false))
        let frame = WireEnvelopeCodec.encodeResponseFrame(requestID: RequestID(), protocolVersion: PrivilegedIPCWireContract.routeSliceProtocolVersion,
                                                          operation: .dnsApproval, body: .success(PayloadEncoders.dnsApprovalResultPayload(result)))
        #expect(frame.count <= PrivilegedIPCWireContract.maximumFrameBytes)
        guard case .success(let value) = try WireEnvelopeCodec.decodeResponseFrame(frame).body else { Issue.record("not success"); return }
        #expect(try ResultPayloadDecoders.decodeDNSApproval(value) == result)
    }
}

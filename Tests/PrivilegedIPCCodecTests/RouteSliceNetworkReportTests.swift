import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore

// Route slice S6a: the engine.status network report, session-dependent keys
// and bounds. Synthetic documentation values only.

private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }

private func report(skipped: Int = 2, overflow: Int = 0, failure: EngineNetworkReport.Failure? = nil) throws -> EngineNetworkReport {
    try EngineNetworkReport(
        installedRouteCount: 3, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1,
        skipped: (0..<skipped).map { .init(prefix: prefix("2001:db8:\(String($0, radix: 16)):ffff:ffff:ffff:ffff:ffff/128"), reason: .localNetwork) },
        skippedOverflow: overflow, dnsServersNotApplied: 3, dnsDomainsNotApplied: 2, failure: failure)
}

private func nodes(_ value: JSONValue) -> Int {
    switch value {
    case .object(let members): 1 + members.values.reduce(0) { $0 + nodes($1) }
    case .array(let elements): 1 + elements.reduce(0) { $0 + nodes($1) }
    default: 1
    }
}

private func dnsPlan() throws -> EngineNetworkReport.DNSPlan {
    try EngineNetworkReport.DNSPlan(servers: [address("198.51.100.53"), address("2001:db8::53")], matchDomainCount: 3,
                                    skippedServers: [.init(server: address("192.0.2.1"), reason: .gateway)])
}

private func skippedDomain(_ text: String, _ reason: EngineNetworkReport.DNSDomainSkipReason) -> EngineNetworkReport.SkippedDNSDomain {
    .init(domain: DNSDomain(rawValue: text)!, reason: reason)
}

private func dnsReport(_ state: EngineNetworkReport.DNSState?, plan: EngineNetworkReport.DNSPlan? = nil,
                       skippedDomains: [EngineNetworkReport.SkippedDNSDomain] = [],
                       diagnosis: EngineNetworkReport.DNSDiagnosis? = nil) throws -> EngineNetworkReport {
    try EngineNetworkReport(installedRouteCount: 3, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1,
                            skipped: [], skippedOverflow: 0, dnsServersNotApplied: 3, dnsDomainsNotApplied: 2, failure: nil,
                            dns: state, dnsPlan: plan, dnsSkippedDomains: skippedDomains, dnsDiagnosis: diagnosis)
}

private func diagnosis(_ failure: EngineNetworkReport.DNSDiagnosis.Failure? = .notReady, added: Bool = true, graded: Int = 9,
                       misses: Int = 2, ungraded: Int = 1,
                       lastPoll: EngineNetworkReport.DNSDiagnosis.LastPoll = .failed([.keyMissing, .notRendered]))
    throws -> EngineNetworkReport.DNSDiagnosis {
    try .init(failure: failure, added: added, gradedPolls: graded, evidenceMisses: misses, ungradedPolls: ungraded, lastPoll: lastPoll)
}

private let ownerProfile = ProfileID(rawValue: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")!

private func status(_ network: EngineNetworkReport?) throws -> EngineStatusResult {
    try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: .engineExited, diagnostics: [], network: network)
}

/// The value with the longest token on the wire.
private func longest<Value: CaseIterable & RawRepresentable>() -> Value where Value.RawValue == String {
    Value.allCases.max { $0.rawValue.utf8.count < $1.rawValue.utf8.count }!
}

struct RouteSliceNetworkReportTests {
    @Test("a route-slice session carries network (object or null) and round-trips; v2 never does")
    func sessionKeys() throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        #expect(PrivilegedIPCOperation.engineStatus.successResultKeys(protocolVersion: slice)?.contains("network") == true)
        #expect(PrivilegedIPCOperation.engineStatus.successResultKeys(protocolVersion: 2) == PrivilegedIPCOperation.engineStatus.successResultKeys)
        #expect(PrivilegedIPCOperation.engineStart.successResultKeys(protocolVersion: slice) == PrivilegedIPCOperation.engineStart.successResultKeys)
        for network in [try report(), nil, try report(skipped: 0, failure: .deadline)] {
            let payload = PayloadEncoders.engineStatusResultPayload(try status(network), routeSlice: true)
            #expect(try ResultPayloadDecoders.decodeEngineStatus(payload, routeSlice: true) == status(network))
            // The same object on a v2 session is malformed, null included.
            #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(payload) }
        }
        // A route-slice session requires the member.
        let v2Payload = PayloadEncoders.engineStatusResultPayload(try status(nil))
        #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(v2Payload, routeSlice: true) }
        // A v2 encoding never carries it, whatever the result holds.
        guard case .object(let members) = PayloadEncoders.engineStatusResultPayload(try status(try report())) else { Issue.record("not an object"); return }
        #expect(members["network"] == nil)
    }

    @Test("a route-slice session carries the count of diagnostic lines, a number or null; v2 never does")
    func diagnosticsCount() throws {
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        #expect(PrivilegedIPCOperation.engineStatus.successResultKeys(protocolVersion: slice)
            == ["diagnostics", "diagnosticsAppended", "engineState", "exitReason", "interfaceName", "metadata", "network"])
        let lines = (0..<16).map { EngineDiagnosticLine(rawValue: "line \($0)")! }
        func result(_ count: UInt64?) throws -> EngineStatusResult {
            try EngineStatusResult(engineState: .up, interfaceName: nil, metadata: nil, exitReason: nil, diagnostics: lines, diagnosticsAppended: count)
        }
        for count in [nil, 16, 40, EngineWireLimits.diagnosticsMaximumCount] as [UInt64?] {
            let payload = PayloadEncoders.engineStatusResultPayload(try result(count), routeSlice: true)
            #expect(try ResultPayloadDecoders.decodeEngineStatus(payload, routeSlice: true) == result(count))
        }
        guard case .object(let v2) = PayloadEncoders.engineStatusResultPayload(try result(40)),
              case .object(var members) = PayloadEncoders.engineStatusResultPayload(try result(40), routeSlice: true)
        else { Issue.record("not an object"); return }
        #expect(v2["diagnosticsAppended"] == nil)
        #expect(members["diagnosticsAppended"] == .number("40"))
        // Not the lines' count, over the bound, or not a plain whole number.
        for bad in [.number("15"), .number("1000000001"), .number("-1"), .number("40.0"), .number("4e1"), .number("99999999999999999999"), .string("40")] as [JSONValue] {
            members["diagnosticsAppended"] = bad
            #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(.object(members), routeSlice: true) }
        }
        members["diagnosticsAppended"] = nil
        #expect(throws: (any Error).self) { try ResultPayloadDecoders.decodeEngineStatus(.object(members), routeSlice: true) }
    }

    @Test("bounds: at most 32 skipped, overflow only beside a full list, counts bounded, unknown tokens and non-canonical prefixes refused")
    func bounds() throws {
        #expect(throws: (any Error).self) { try report(skipped: 33) }
        #expect(throws: (any Error).self) { try report(skipped: 2, overflow: 1) }
        #expect(try report(skipped: 32, overflow: 7).skippedOverflow == 7)
        // Overflow is exact up to its own bound, beyond the shared count bound.
        let large = try report(skipped: 32, overflow: Int(EngineNetworkReport.maximumSkippedOverflow))
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(large)) == large)
        #expect(throws: (any Error).self) { try report(skipped: 32, overflow: Int(EngineNetworkReport.maximumSkippedOverflow) + 1) }
        guard case .object(var over) = EngineNetworkReportCodec.payload(large) else { Issue.record("not an object"); return }
        over["skippedOverflow"] = .number("200001")
        #expect(EngineNetworkReportCodec.decode(.object(over)) == nil)
        #expect(throws: (any Error).self) {
            try EngineNetworkReport(installedRouteCount: 1_025, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        }
        let valid = EngineNetworkReportCodec.payload(try report())
        guard case .object(var members) = valid else { Issue.record("not an object"); return }
        var tokens = members; tokens["failure"] = .string("exploded")
        var reasons = members
        reasons["skipped"] = .array([.object(["prefix": .string("198.51.100.0/24"), "reason": .string("whatever")])])
        var spelling = members
        spelling["skipped"] = .array([.object(["prefix": .string("2001:DB8::/32"), "reason": .string("localNetwork")])])
        var extra = members; extra["gateway"] = .string("192.0.2.1")
        var noInternet = members; noInternet["internet"] = nil // the 0x7F10 shape
        var badInternet = members; badInternet["internet"] = .null
        members.removeValue(forKey: "failure")
        for bad in [tokens, reasons, spelling, extra, noInternet, badInternet, members] { #expect(EngineNetworkReportCodec.decode(.object(bad)) == nil) }
    }

    @Test("golden bytes: an owner skip carries the owner's profile ID; any other skip (takeoverFailed included) has no owner member; takeoverFailed is also a failure token")
    func ownerGolden() throws {
        let network = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [.owned(prefix("198.51.100.0/24"), by: ownerProfile), .init(prefix: prefix("203.0.113.0/24"), reason: .foreignRoute),
                      .init(prefix: prefix("198.51.100.128/25"), reason: .takeoverFailed)],
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: .takeoverFailed, requestedReconnects: 2)
        let bytes = String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(network)), as: UTF8.self)
        #expect(bytes == #"{"addedDomains":[],"addedRoutes":[],"dns":null,"dnsDomainsNotApplied":0,"dnsServersNotApplied":0,"failure":"takeoverFailed","installedRouteCount":1,"internet":{"givenBack":null,"last":null,"prepared":null,"running":null,"state":"none"},"leftOutRoutes":[],"ownDNSServers":[],"#
            + #""protectionRouteCount":0,"requestedReconnects":2,"retainedProtectionCount":0,"reusedHostRouteCount":0,"#
            + #""skipped":[{"owner":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","prefix":"198.51.100.0/24","reason":"ownedByOtherProfile"},"#
            + #"{"prefix":"203.0.113.0/24","reason":"foreignRoute"},{"prefix":"198.51.100.128/25","reason":"takeoverFailed"}],"#
            + #""skippedOverflow":0,"usesGatewayNames":true,"usesGatewayRoutes":true}"#)
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        #expect(network.skipped.map(\.owner) == [ownerProfile, nil, nil])
    }

    @Test("golden bytes: a local network that may not be reachable is its own reason, and every reason round-trips without an owner")
    func localNetworkGolden() throws {
        let network = try EngineNetworkReport(
            installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [.init(prefix: prefix("198.51.100.0/24"), reason: .localNetworkUnreachable), .init(prefix: prefix("203.0.113.0/24"), reason: .localNetwork)],
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        let bytes = String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(network)), as: UTF8.self)
        #expect(bytes.contains(#""skipped":[{"prefix":"198.51.100.0/24","reason":"localNetworkUnreachable"},{"prefix":"203.0.113.0/24","reason":"localNetwork"}],"#))
        for reason in EngineNetworkReport.SkipReason.allCases where reason != .ownedByOtherProfile {
            let one = try EngineNetworkReport(
                installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                skipped: [.init(prefix: prefix("198.51.100.0/24"), reason: reason)],
                skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
            #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(one)) == one, "\(reason)")
        }
    }

    @Test("dns is null or exactly {state, plan, skippedDomains, diagnosis}; every state round-trips, with a plan where it is allowed")
    func dnsMember() throws {
        let base = try report(skipped: 0)
        for state in [nil] + EngineNetworkReport.DNSState.allCases.map(Optional.some) {
            let plans: [EngineNetworkReport.DNSPlan?] = switch state {
            case .configured?: [try dnsPlan()]
            case .failed?, .failedCleanupPending?, .cleanupPending?: [nil, try dnsPlan()]
            case .publicationHeld?, .notApplied?, nil: [nil]
            }
            for plan in plans {
                let skips = state == nil ? [] : [skippedDomain("home.arpa", .specialPurpose)]
                let network = try dnsReport(state, plan: plan, skippedDomains: skips)
                let payload = EngineNetworkReportCodec.payload(network)
                #expect(EngineNetworkReportCodec.decode(payload) == network)
                let bytes = String(decoding: CanonicalJSONWriter.data(from: payload), as: UTF8.self)
                #expect(bytes.hasPrefix(state.map { _ in #"{"addedDomains":[],"addedRoutes":[],"dns":{"changedSinceConnect":false,"diagnosis":null,"hold":null,"lastStart":null,"plan":"# } ?? #"{"addedDomains":[],"addedRoutes":[],"dns":null,"#))
            }
        }
        #expect(base.dns == nil && base.dnsPlan == nil && base.dnsSkippedDomains.isEmpty)
        guard case .object(var members) = EngineNetworkReportCodec.payload(base) else { Issue.record("not an object"); return }
        let held: [String: JSONValue] = ["state": .string("publicationHeld"), "plan": .null, "skippedDomains": .array([]),
                                         "diagnosis": .null, "hold": .null, "proposal": .null, "changedSinceConnect": .bool(false),
                                         "starting": .null, "lastStart": .null]
        func with(_ key: String, _ value: JSONValue?) -> JSONValue { var copy = held; copy[key] = value; return .object(copy) }
        let refused: [JSONValue?] = [
            with("state", .string("dnsProtected")), with("state", .string("newLookupsProtected")), with("state", .null),
            with("extra", .null), with("plan", nil), with("skippedDomains", nil), with("skippedDomains", .null),
            with("hold", nil), // the 0x7F05 shape
            with("proposal", nil), // the 0x7F0B shape
            with("proposal", .string("other")), with("proposal", .string(String(repeating: "A", count: 64))),
            with("hold", .string("other")), with("hold", .bool(true)),
            with("starting", nil), with("lastStart", nil), // the 0x7F0D shape
            with("starting", .bool(true)), with("starting", .string("0f")), with("lastStart", .string("configured")),
            with("diagnosis", nil), with("changedSinceConnect", nil), with("changedSinceConnect", .null),
            .object(["state": .string("publicationHeld")]), // the 0x7F03 shape
            .object([:]), .string("publicationHeld"), .array([]),
            nil, // the 0x7F02 key set: no dns member at all
        ]
        for value in refused {
            members["dns"] = value
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil, "\(String(describing: value))")
        }
        members["dns"] = .object(held)
        #expect(EngineNetworkReportCodec.decode(.object(members))?.dns == .publicationHeld)
    }

    @Test("DNS settings changed at a reconnect are said with a DNS state only, and never beside a question")
    func changedSinceConnect() throws {
        let digest = try #require(DNSProposalDigest(rawValue: String(repeating: "0f", count: 32)))
        func make(_ state: EngineNetworkReport.DNSState?, _ proposal: DNSProposalDigest? = nil) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: state,
                                    dnsProposal: proposal, dnsChangedSinceConnect: true)
        }
        let report = try make(.failed)
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(report)) == report && report.dnsChangedSinceConnect)
        #expect(throws: EngineResultError.self) { try make(nil) }
        #expect(throws: EngineResultError.self) { try make(.failed, digest) }
    }

    @Test("a waiting proposal round-trips with every DNS state, and is refused without one")
    func proposal() throws {
        let digest = try #require(DNSProposalDigest(rawValue: String(repeating: "0f", count: 32)))
        func make(_ state: EngineNetworkReport.DNSState?) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: state,
                                    dnsPlan: state == .configured ? dnsPlan() : nil, dnsProposal: digest)
        }
        for state in EngineNetworkReport.DNSState.allCases {
            let report = try make(state)
            #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(report)) == report && report.dnsProposal == digest)
        }
        #expect(throws: EngineResultError.self) { try make(nil) }
    }

    @Test("a start of names and how the last one ended round-trip with a DNS state, and nothing else is read as one")
    func namesStart() throws {
        let digests = try ["a", "b"].map { try #require(DNSProposalDigest(rawValue: String(repeating: $0, count: 64))) }
        func make(_ state: EngineNetworkReport.DNSState?, starting: DNSProposalDigest? = nil, last: EngineNetworkReport.DNSLastStart? = nil,
                  proposal: DNSProposalDigest? = nil) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil, dns: state,
                                    dnsProposal: proposal, dnsStarting: starting, dnsLastStart: last)
        }
        let ends: [EngineNetworkReport.DNSLastStart.End] = [.configured, .failed, .held(nil)] + EngineNetworkReport.DNSHold.allCases.map { .held($0) }
        for end in ends {
            let last = EngineNetworkReport.DNSLastStart(digest: digests[1], end: end)
            for starting in [nil, digests[0]] {
                let report = try make(.publicationHeld, starting: starting, last: last)
                #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(report)) == report)
                #expect(report.dnsStarting == starting && report.dnsLastStart == last)
            }
        }
        let last = EngineNetworkReport.DNSLastStart(digest: digests[0], end: .failed)
        #expect(throws: EngineResultError.self) { try make(nil, starting: digests[0]) }
        #expect(throws: EngineResultError.self) { try make(nil, last: last) }
        // One proposal cannot wait and start, or start and have ended.
        #expect(throws: EngineResultError.self) { try make(.failed, starting: digests[0], proposal: digests[0]) }
        #expect(throws: EngineResultError.self) { try make(.failed, starting: digests[0], last: last) }

        guard case .object(var report) = EngineNetworkReportCodec.payload(try make(.failed, last: last)),
              case .object(var dns)? = report["dns"], case .object(let good)? = dns["lastStart"] else { Issue.record("not an object"); return }
        let changes: [(String, JSONValue?)] = [("outcome", .string("other")), ("outcome", nil), ("hold", nil), ("hold", .string("namesHeld")),
                                               ("hold", .bool(false)), ("digest", .string("0f")), ("extra", .null)]
        for (key, value) in changes {
            var bad = good
            bad[key] = value
            dns["lastStart"] = .object(bad); report["dns"] = .object(dns)
            #expect(EngineNetworkReportCodec.decode(.object(report)) == nil, "\(key) \(String(describing: value))")
        }
    }

    @Test("every hold reason round-trips with publication held, and is refused with any other state")
    func holdReasons() throws {
        for hold in EngineNetworkReport.DNSHold.allCases {
            func make(_ state: EngineNetworkReport.DNSState?) throws -> EngineNetworkReport {
                try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                        skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0,
                                        failure: nil, dns: state, dnsHold: hold)
            }
            let report = try make(.publicationHeld)
            #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(report)) == report)
            for state: EngineNetworkReport.DNSState? in [nil, .notApplied, .failed, .cleanupPending] {
                #expect(throws: EngineResultError.self) { try make(state) }
            }
        }
    }

    @Test("golden bytes: a configured plan with a skipped server and two skipped domains")
    func dnsGolden() throws {
        let plan = try EngineNetworkReport.DNSPlan(servers: [address("198.51.100.53")], matchDomainCount: 2, firstMatchDomain: DNSDomain(rawValue: "corp.example")!,
                                                   skippedServers: [.init(server: address("192.0.2.1"), reason: .noUsableRoute)])
        let network = try dnsReport(.configured, plan: plan, skippedDomains: [skippedDomain("home.arpa", .specialPurpose),
                                                                               skippedDomain("corp", .requiresVPNWideDNS)])
        let bytes = String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(network)), as: UTF8.self)
        #expect(bytes.hasPrefix(#"{"addedDomains":[],"addedRoutes":[],"dns":{"changedSinceConnect":false,"diagnosis":null,"hold":null,"lastStart":null,"plan":{"firstMatchDomain":"corp.example","matchDomainCount":2,"servers":["198.51.100.53"],"#
            + #""skippedServers":[{"reason":"noUsableRoute","server":"192.0.2.1"}]},"proposal":null,"#
            + #""skippedDomains":[{"domain":"home.arpa","reason":"specialPurpose"},{"domain":"corp","reason":"requiresVPNWideDNS"}],"#
            + #""starting":null,"state":"configured"},"#))
    }

    @Test("the model refuses a plan where the state made none, a configured state without one, duplicates, overlap and over-bound counts")
    func dnsConsistency() throws {
        let plan = try dnsPlan()
        for state: EngineNetworkReport.DNSState in [.publicationHeld, .notApplied] {
            #expect(throws: (any Error).self) { try dnsReport(state, plan: plan) }
        }
        #expect(throws: (any Error).self) { try dnsReport(.configured, plan: nil) }
        #expect(throws: (any Error).self) { try dnsReport(nil, plan: plan) }
        // A name that is in use was not left out.
        let named = try EngineNetworkReport.DNSPlan(servers: [address("198.51.100.53")], matchDomainCount: 1,
                                                    firstMatchDomain: DNSDomain(rawValue: "corp")!, skippedServers: [])
        #expect(try dnsReport(.configured, plan: named).dnsPlan == named)
        #expect(throws: (any Error).self) { try dnsReport(.configured, plan: named, skippedDomains: [skippedDomain("corp", .requiresVPNWideDNS)]) }
        #expect(throws: (any Error).self) { try dnsReport(nil, skippedDomains: [skippedDomain("corp", .requiresVPNWideDNS)]) }
        let twice = [skippedDomain("corp", .requiresVPNWideDNS), skippedDomain("corp", .specialPurpose)]
        #expect(throws: (any Error).self) { try dnsReport(.notApplied, skippedDomains: twice) }
        // At most the metadata's 32 split domains, its default domain and the 32 names a user can add.
        #expect(EngineNetworkReport.maximumDNSDomains == 65 && EngineNetworkMetadata.maximumSplitDNSDomains == 32)
        let all = (0..<65).map { skippedDomain("d\($0).home.arpa", .specialPurpose) }
        #expect(try dnsReport(.notApplied, skippedDomains: all).dnsSkippedDomains.count == 65)
        #expect(throws: (any Error).self) { try dnsReport(.notApplied, skippedDomains: all + [skippedDomain("x.home.arpa", .specialPurpose)]) }
        // The approval's own names count as in use, so both lists can be long.
        let full = try EngineNetworkReport.DNSPlan(servers: [address("198.51.100.53")], matchDomainCount: 64, skippedServers: [])
        #expect(try dnsReport(.configured, plan: full, skippedDomains: all).dns == .configured)
        // Plan bounds: 1...3 unique servers, disjoint skips, 1...64 domains.
        let one = address("198.51.100.53"), two = address("198.51.100.54"), three = address("192.0.2.53"), four = address("192.0.2.54")
        let bad: [() throws -> EngineNetworkReport.DNSPlan] = [
            { try .init(servers: [], matchDomainCount: 1, skippedServers: []) },
            { try .init(servers: [one, two, three, four], matchDomainCount: 1, skippedServers: []) },
            { try .init(servers: [one, one], matchDomainCount: 1, skippedServers: []) },
            { try .init(servers: [one], matchDomainCount: 1, skippedServers: [.init(server: one, reason: .gateway)]) },
            { try .init(servers: [one, two], matchDomainCount: 1, skippedServers: [.init(server: three, reason: .gateway),
                                                                                   .init(server: four, reason: .gateway)]) },
            { try .init(servers: [one], matchDomainCount: 0, skippedServers: []) },
            { try .init(servers: [one], matchDomainCount: 65, skippedServers: []) },
        ]
        for make in bad { #expect(throws: (any Error).self) { try make() } }
        #expect(try EngineNetworkReport.DNSPlan(servers: [one], matchDomainCount: 64,
                                                skippedServers: [.init(server: two, reason: .gateway), .init(server: three, reason: .linkLocal)])
            .skippedServers.count == 2)
    }

    @Test("the decoder refuses unknown reasons, non-canonical literals and domains, wrong key sets and plan bounds")
    func dnsDecoderStrictness() throws {
        let network = try dnsReport(.configured, plan: try dnsPlan(), skippedDomains: [skippedDomain("corp", .requiresVPNWideDNS)])
        guard case .object(var members) = EngineNetworkReportCodec.payload(network), case .object(let dns)? = members["dns"],
              case .object(let plan)? = dns["plan"] else { Issue.record("shape"); return }
        func planWith(_ key: String, _ value: JSONValue?) -> JSONValue {
            var copy = plan; copy[key] = value; var outer = dns; outer["plan"] = .object(copy); return .object(outer)
        }
        func dnsWith(_ key: String, _ value: JSONValue?) -> JSONValue { var copy = dns; copy[key] = value; return .object(copy) }
        let server = { (text: String, reason: String) -> JSONValue in .object(["server": .string(text), "reason": .string(reason)]) }
        let domain = { (text: String, reason: String) -> JSONValue in .object(["domain": .string(text), "reason": .string(reason)]) }
        let refused: [JSONValue] = [
            planWith("servers", .array([.string("198.051.100.53")])), planWith("servers", .array([.string("2001:DB8::1")])),
            planWith("servers", .array([])), planWith("servers", .array((1...4).map { .string("198.51.100.\($0)") })),
            planWith("skippedServers", .array([server("192.0.2.1", "unknown")])),
            planWith("skippedServers", .array([.object(["server": .string("192.0.2.1"), "reason": .string("gateway"), "extra": .null])])),
            planWith("matchDomainCount", .number("0")), planWith("matchDomainCount", .number("65")), planWith("matchDomainCount", .string("1")),
            planWith("extra", .null), planWith("skippedServers", nil),
            planWith("firstMatchDomain", nil), planWith("firstMatchDomain", .string("CORP")), planWith("firstMatchDomain", .number("1")),
            dnsWith("skippedDomains", .array([domain("corp", "unknown")])), dnsWith("skippedDomains", .array([domain("CORP", "specialPurpose")])),
            dnsWith("skippedDomains", .array([domain("corp.", "specialPurpose")])),
            dnsWith("skippedDomains", .array((0...EngineNetworkReport.maximumDNSDomains).map { domain("d\($0).home.arpa", "specialPurpose") })),
            dnsWith("plan", .null), // configured without a plan
        ]
        for value in refused {
            members["dns"] = value
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil, "\(value)")
        }
    }

    @Test("diagnosis golden bytes: the failure, the add, the counts and the last poll's reasons; a passed poll is an empty list, none is null")
    func diagnosisGolden() throws {
        let network = try dnsReport(.failed, diagnosis: try diagnosis())
        guard case .object(let members) = EngineNetworkReportCodec.payload(network), let dns = members["dns"],
              case .object(let inner) = dns, let value = inner["diagnosis"] else { Issue.record("shape"); return }
        #expect(String(decoding: CanonicalJSONWriter.data(from: value), as: UTF8.self)
            == #"{"added":true,"evidenceMisses":2,"failure":"notReady","gradedPolls":9,"lastPollReasons":["keyMissing","notRendered"],"#
               + #""ungradedPolls":1}"#)
        for item in [try diagnosis(), try diagnosis(nil, lastPoll: .passed),
                     try diagnosis(.foreignGuard, added: false, graded: 0, misses: 0, ungraded: 0, lastPoll: .none)] {
            for state: EngineNetworkReport.DNSState in [.failed, .failedCleanupPending, .cleanupPending] {
                let report = try dnsReport(state, diagnosis: item)
                #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(report)) == report)
            }
        }
        let passed = try dnsReport(.cleanupPending, diagnosis: try diagnosis(nil, lastPoll: .passed))
        let unpolled = try dnsReport(.failed, diagnosis: try diagnosis(.foreignGuard, added: false, graded: 0, misses: 0, ungraded: 0,
                                                                         lastPoll: .none))
        #expect(String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(passed)), as: UTF8.self)
            .contains(#""failure":null,"gradedPolls":9,"lastPollReasons":[],"#))
        #expect(String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(unpolled)), as: UTF8.self)
            .contains(#""lastPollReasons":null,"#))
        let configured = try dnsReport(.configured, plan: try dnsPlan(), diagnosis: try diagnosis(nil, lastPoll: .passed))
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(configured)) == configured)
    }

    @Test("the model refuses a diagnosis beside an apply-derived or absent state, a configured one that failed or did not pass, and inconsistent polls")
    func diagnosisConsistency() throws {
        let item = try diagnosis()
        for state: EngineNetworkReport.DNSState? in [nil, .publicationHeld, .notApplied] {
            #expect(throws: (any Error).self) { try dnsReport(state, diagnosis: item) }
        }
        let plan = try dnsPlan()
        #expect(throws: (any Error).self) { try dnsReport(.configured, plan: plan, diagnosis: try diagnosis(.notReady, lastPoll: .passed)) }
        #expect(throws: (any Error).self) { try dnsReport(.configured, plan: plan, diagnosis: try diagnosis(nil)) }
        #expect(throws: (any Error).self) {
            try dnsReport(.configured, plan: plan, diagnosis: try diagnosis(nil, added: false, graded: 0, ungraded: 0, lastPoll: .none))
        }
        let bad: [() throws -> EngineNetworkReport.DNSDiagnosis] = [
            { try diagnosis(graded: 0) }, // polls graded but none recorded
            { try diagnosis(graded: 3, lastPoll: .none) },
            { try diagnosis(lastPoll: .failed([])) },
            { try diagnosis(lastPoll: .failed([.notRendered, .keyMissing])) }, // out of wire order
            { try diagnosis(lastPoll: .failed([.keyMissing, .keyMissing])) },
            { try diagnosis(added: false) }, // graded without an add
            { try diagnosis(added: false, graded: 0, ungraded: 1, lastPoll: .none) },
            { try diagnosis(graded: 1_025) }, { try diagnosis(misses: 1_025) }, { try diagnosis(ungraded: -1) },
        ]
        for make in bad { #expect(throws: (any Error).self) { try make() } }
        // Evidence is collected only after the add, so even misses need one.
        #expect(throws: (any Error).self) { try diagnosis(nil, added: false, graded: 0, misses: 4, ungraded: 0, lastPoll: .none) }
        #expect(try diagnosis(nil, added: true, graded: 0, misses: 4, ungraded: 0, lastPoll: .none).evidenceMisses == 4)
    }

    @Test("the decoder refuses unknown diagnosis tokens, wrong key sets, non-boolean adds, over-long or unordered reasons")
    func diagnosisDecoderStrictness() throws {
        let network = try dnsReport(.failed, diagnosis: try diagnosis())
        guard case .object(var members) = EngineNetworkReportCodec.payload(network), case .object(let dns)? = members["dns"],
              case .object(let item)? = dns["diagnosis"] else { Issue.record("shape"); return }
        func with(_ key: String, _ value: JSONValue?) -> JSONValue {
            var copy = item; copy[key] = value; var outer = dns; outer["diagnosis"] = .object(copy); return .object(outer)
        }
        let all = EngineNetworkReport.DNSDiagnosis.ReadinessReason.allCases.map { JSONValue.string($0.rawValue) }
        let refused: [JSONValue] = [
            with("failure", .string("exploded")), with("failure", nil), with("added", .string("true")), with("added", .null),
            with("gradedPolls", .number("1025")), with("evidenceMisses", .string("1")), with("ungradedPolls", nil),
            with("lastPollReasons", .array([.string("whatever")])), with("lastPollReasons", .string("keyMissing")),
            with("lastPollReasons", .array([.string("notRendered"), .string("keyMissing")])),
            with("lastPollReasons", .array(all + [all[0]])), with("lastPollReasons", nil), with("extra", .null),
            with("gradedPolls", .number("0")), // reasons without a graded poll
        ]
        for value in refused {
            members["dns"] = value
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil, "\(value)")
        }
        members["dns"] = with("lastPollReasons", .array(all))
        #expect(EngineNetworkReportCodec.decode(.object(members))?.dnsDiagnosis?.lastPoll
                == .failed(EngineNetworkReport.DNSDiagnosis.ReadinessReason.allCases))
    }

    @Test("owner strictness: an owner skip needs exactly a canonical owner; no other reason may carry one")
    func ownerStrictness() throws {
        // The model refuses an owner skip built without its owner.
        #expect(throws: (any Error).self) {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [.init(prefix: prefix("198.51.100.0/24"), reason: .ownedByOtherProfile)], skippedOverflow: 0,
                                    dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil)
        }
        guard case .object(let members) = EngineNetworkReportCodec.payload(try report()) else { Issue.record("not an object"); return }
        func with(_ entry: [String: JSONValue]) -> JSONValue {
            var changed = members
            changed["skipped"] = .array([.object(entry)])
            return .object(changed)
        }
        let owned: [String: JSONValue] = ["owner": .string(ownerProfile.rawValue), "prefix": .string("198.51.100.0/24"),
                                          "reason": .string("ownedByOtherProfile")]
        #expect(EngineNetworkReportCodec.decode(with(owned))?.skipped == [.owned(prefix("198.51.100.0/24"), by: ownerProfile)])
        var missing = owned; missing.removeValue(forKey: "owner")
        var upper = owned; upper["owner"] = .string(ownerProfile.rawValue.uppercased())
        var nilUUID = owned; nilUUID["owner"] = .string("00000000-0000-0000-0000-000000000000")
        var null = owned; null["owner"] = .null
        var other = owned; other["reason"] = .string("foreignRoute")
        var failed = owned; failed["reason"] = .string("takeoverFailed")
        var extra = owned; extra["name"] = .string("Profile A")
        for bad in [missing, upper, nilUUID, null, other, failed, extra] { #expect(EngineNetworkReportCodec.decode(with(bad)) == nil) }
    }

    @Test("leftOutRoutes round-trips in address order; repeated, unordered, too many or non-canonical ranges are refused")
    func leftOutRoutes() throws {
        func with(_ routes: [IPPrefix]) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil,
                                    leftOutRoutes: routes)
        }
        let routes = [prefix("192.0.2.0/24"), prefix("198.51.100.0/24"), prefix("2001:db8::/32")]
        let network = try with(routes)
        #expect(network.leftOutRoutes == routes)
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        #expect(throws: (any Error).self) { try with(routes.reversed()) }
        #expect(throws: (any Error).self) { try with([routes[0], routes[0]]) }
        #expect(throws: (any Error).self) { try with((0..<65).map { prefix("198.51.100.\($0)/32") }) }
        guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
        for bad in [JSONValue.null, .array([.string("192.0.2.1/24")]), .array([.number("1")]), .array([.string("198.51.100.0/24"), .string("192.0.2.0/24")])] {
            members["leftOutRoutes"] = bad
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
        }
        members.removeValue(forKey: "leftOutRoutes")
        #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
    }

    @Test("addedRoutes round-trips; an unordered or missing list, or a range that is left out too, is refused")
    func addedRoutes() throws {
        func with(_ added: [IPPrefix], leftOut: [IPPrefix] = []) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil,
                                    leftOutRoutes: leftOut, addedRoutes: added)
        }
        let routes = [prefix("192.0.2.0/24"), prefix("198.51.100.0/24")]
        let network = try with(routes, leftOut: [prefix("203.0.113.0/24")])
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        #expect(throws: (any Error).self) { try with(routes.reversed()) }
        #expect(throws: (any Error).self) { try with(routes, leftOut: [routes[0]]) }
        #expect(throws: (any Error).self) { try with([prefix("0.0.0.0/0")]) }
        guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
        members["addedRoutes"] = .array([.string("203.0.113.0/24")])
        #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
        members.removeValue(forKey: "addedRoutes")
        #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
    }

    @Test("addedDomains round-trips; an unordered, repeated or missing list, or a name no profile can hold, is refused")
    func addedDomains() throws {
        func with(_ names: [String]) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil,
                                    addedDomains: names.map { try #require(DNSDomain(rawValue: $0)) })
        }
        let network = try with(["a.example", "b.example"])
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        for bad in [["b.example", "a.example"], ["a.example", "a.example"], ["corp"]] {
            #expect(throws: (any Error).self) { try with(bad) }
            guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
            members["addedDomains"] = .array(bad.map { .string($0) })
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
        }
        guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
        members.removeValue(forKey: "addedDomains")
        #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
    }

    @Test("ownDNSServers round-trips in the user's order; a server no profile can hold or a missing list is refused")
    func ownDNSServers() throws {
        func with(_ servers: [String]) throws -> EngineNetworkReport {
            try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                    skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil,
                                    ownDNSServers: servers.map(address))
        }
        let network = try with(["198.51.100.54", "198.51.100.53"])
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
        for bad in [["2001:db8::53"], ["198.51.100.53", "198.51.100.53"], (1...4).map { "198.51.100.\($0)" }] {
            #expect(throws: (any Error).self) { try with(bad) }
            members["ownDNSServers"] = .array(bad.map { .string($0) })
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
        }
        members.removeValue(forKey: "ownDNSServers")
        #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
    }

    @Test("whether the gateway's names and routes are used round-trips; anything but a truth value, or none, is refused", arguments: [(false, true), (true, false)])
    func gatewaySwitches(names: Bool, routes: Bool) throws {
        let network = try EngineNetworkReport(installedRouteCount: 0, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
                                              skipped: [], skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: nil,
                                              usesGatewayNames: names, usesGatewayRoutes: routes)
        #expect(network.usesGatewayNames == names && network.usesGatewayRoutes == routes)
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        for key in ["usesGatewayNames", "usesGatewayRoutes"] {
            guard case .object(var members) = EngineNetworkReportCodec.payload(network) else { Issue.record("not an object"); return }
            for bad in [JSONValue.null, .number("1"), .string("true")] {
                members[key] = bad
                #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
            }
            members.removeValue(forKey: key)
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil)
        }
    }

    @Test("a maximal status (metadata, diagnostics and network) encodes and decodes within the unchanged frame limits")
    func maximalFrame() throws {
        // Hosts, so that no address is more than one character shorter than the
        // longest real one of its kind.
        let v4 = (0..<EngineNetworkMetadata.maximumPrefixesPerList).map { prefix("198.51.100.\(100 + $0)/32") }
        let v6 = (0..<EngineNetworkMetadata.maximumPrefixesPerList).map { prefix("2001:db8:ffff:ffff:ffff:ffff:ffff:\(String(0xff00 + $0, radix: 16))/128") }
        let label = String(repeating: "a", count: 63)
        let longDomain = try #require(DNSDomain(rawValue: "\(label).\(label).\(label).\(String(repeating: "b", count: 56)).test"))
        let domains = (0..<EngineNetworkMetadata.maximumSplitDNSDomains).map { index in
            DNSDomain(rawValue: "d\(index + 10)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 56)).test")!
        }
        // M4: as many names as a profile adds, at their longest too.
        let own = (0..<NetworkPolicy.maximumExtraDomains).map { index in
            DNSDomain(rawValue: "u\(index + 10)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 56)).test")!
        }
        let metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")),
            ipv6: IPv6Assignment(address: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff4"), prefixLength: 128), mtu: 1_400,
            dnsServers: (1...3).map { address("2001:db8:ffff:ffff:ffff:ffff:fffc:fff\($0)") },
            defaultDomain: longDomain, splitDNSDomains: domains,
            ipv4SplitInclude: v4, ipv4SplitExclude: v4, ipv6SplitInclude: v6, ipv6SplitExclude: v6,
            gatewayAddress: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff3"), overflow: .known,
            unusedSearchDomains: (0..<EngineNetworkMetadata.maximumUnusedSearchDomains).map { index in
                // 32 bytes each: every name and every byte that the list may have.
                DNSDomain(rawValue: "s\(index + 10)\(String(repeating: "c", count: 24)).test")!
            }, moreUnusedSearchDomains: false, // one character longer than true
            // Not `longest()`: an offer may not stand beside "routePrefixes".
            // That entry takes 16 bytes with its quotes and comma, and two
            // times "byProtocol" instead of "unclear" would give only 6.
            allTrafficIPv4: .unclear, allTrafficIPv6: .unclear)
        let approved = try #require(DNSDomain(rawValue: "p10\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 56)).test"))
        #expect((domains + [longDomain, approved] + own).allSatisfy { $0.rawValue.utf8.count == DNSDomain.maximumBytes })
        #expect(metadata.unusedSearchDomains.reduce(0) { $0 + $1.rawValue.utf8.count } == EngineNetworkMetadata.maximumUnusedSearchDomainBytes)
        let diagnostics = (0..<EngineWireLimits.diagnosticsMaximumLines).map { _ in EngineDiagnosticLine(rawValue: String(repeating: "\"", count: EngineDiagnosticLine.maximumBytes))! } // twice as long in JSON
        // Owner skips are the largest entries.
        let owned = (0..<EngineNetworkReport.maximumSkipped).map {
            EngineNetworkReport.Skipped.owned(prefix("2001:db8:ffff:ffff:ffff:ffff:fffd:\(String(0xf000 + $0, radix: 16))/128"), by: ownerProfile)
        }
        let network = try EngineNetworkReport(
            installedRouteCount: 1_024, protectionRouteCount: 1_024, reusedHostRouteCount: 1_024, retainedProtectionCount: 1_024,
            skipped: owned, skippedOverflow: Int(EngineNetworkReport.maximumSkippedOverflow), dnsServersNotApplied: 1_024,
            dnsDomainsNotApplied: 1_024, failure: longest(), dns: .failedCleanupPending,
            // M3 D5: a last-attempt plan with the longest server literals and
            // every other metadata domain skipped, each at the maximal length.
            dnsPlan: try EngineNetworkReport.DNSPlan(
                servers: [address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff1")], matchDomainCount: EngineNetworkReport.maximumMatchDomains,
                firstMatchDomain: approved,
                skippedServers: [.init(server: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff2"), reason: longest()),
                                 .init(server: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff3"), reason: longest())]),
            // All that the helper can be asked for: the gateway's split names,
            // its default domain and the profile's own. The plan's one name is
            // then one that only the approval holds.
            dnsSkippedDomains: (domains + [longDomain] + own).map { .init(domain: $0, reason: longest()) },
            // M3 D3c: the longest diagnosis, every reason and count at its bound.
            dnsDiagnosis: try diagnosis(longest(), graded: 1_024, misses: 1_024, ungraded: 1_024,
                                        lastPoll: .failed(EngineNetworkReport.DNSDiagnosis.ReadinessReason.allCases)),
            dnsProposal: DNSProposalDigest(rawValue: String(repeating: "f", count: 64)),
            dnsStarting: DNSProposalDigest(rawValue: String(repeating: "e", count: 64)),
            dnsLastStart: .init(digest: try #require(DNSProposalDigest(rawValue: String(repeating: "d", count: 64))), end: .held(longest())),
            // M4: as many ranges left out as a profile holds, at their longest.
            leftOutRoutes: (0..<NetworkPolicy.maximumExcludedRoutes).map {
                prefix("2001:db8:ffff:ffff:ffff:ffff:ffff:\(String(0xff00 + $0, radix: 16))/128")
            },
            addedRoutes: (0..<NetworkPolicy.maximumIncludedRoutes).map {
                prefix("2001:db8:ffff:ffff:ffff:ffff:fffe:\(String(0xff00 + $0, radix: 16))/128")
            },
            addedDomains: own, ownDNSServers: [address("198.51.100.201"), address("198.51.100.202"), address("198.51.100.203")],
            usesGatewayNames: false, usesGatewayRoutes: false, requestedReconnects: Int(UInt16.max), internet: try longestInternet())
        let result = try EngineStatusResult(engineState: .exited, interfaceName: TunnelInterfaceName(rawValue: "utun1023"), metadata: metadata,
                                            exitReason: longest(), diagnostics: diagnostics,
                                            diagnosticsAppended: EngineWireLimits.diagnosticsMaximumCount, network: network)
        #expect(network.dnsSkippedDomains.count == EngineNetworkReport.maximumDNSDomains)
        for (version, openVPN) in [(PrivilegedIPCWireContract.routeSliceProtocolVersion, false), (PrivilegedIPCWireContract.openVPNProtocolVersion, true)] {
            let payload = PayloadEncoders.engineStatusResultPayload(result, routeSlice: true, openVPN: openVPN)
            let frame = WireEnvelopeCodec.encodeResponseFrame(requestID: RequestID(), protocolVersion: version, operation: .engineStatus, body: .success(payload))
            print("Maximal engine.status frame of \(String(version, radix: 16)): \(frame.count) bytes, \(nodes(payload)) nodes")
            // The addresses here are for documentation. A real one is at most
            // one character longer, and there are fewer than 1,024 of them.
            #expect(frame.count + 1_024 <= PrivilegedIPCWireContract.maximumFrameBytes)
            #expect(nodes(payload) < PrivilegedIPCWireContract.maximumTotalNodes)
            let decoded = try WireEnvelopeCodec.decodeResponseFrame(frame)
            guard case .success(let value) = decoded.body else { Issue.record("not success"); return }
            #expect(try ResultPayloadDecoders.decodeEngineStatus(value, routeSlice: true, openVPN: openVPN) == result)
        }
    }
}

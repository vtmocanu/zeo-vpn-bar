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

private let ownerProfile = ProfileID(rawValue: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")!

private func status(_ network: EngineNetworkReport?) throws -> EngineStatusResult {
    try EngineStatusResult(engineState: .exited, interfaceName: nil, metadata: nil, exitReason: .engineExited, diagnostics: [], network: network)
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
        members.removeValue(forKey: "failure")
        for bad in [tokens, reasons, spelling, extra, members] { #expect(EngineNetworkReportCodec.decode(.object(bad)) == nil) }
    }

    @Test("golden bytes: an owner skip carries the owner's profile ID; any other skip (takeoverFailed included) has no owner member; takeoverFailed is also a failure token")
    func ownerGolden() throws {
        let network = try EngineNetworkReport(
            installedRouteCount: 1, protectionRouteCount: 0, reusedHostRouteCount: 0, retainedProtectionCount: 0,
            skipped: [.owned(prefix("198.51.100.0/24"), by: ownerProfile), .init(prefix: prefix("203.0.113.0/24"), reason: .foreignRoute),
                      .init(prefix: prefix("198.51.100.128/25"), reason: .takeoverFailed)],
            skippedOverflow: 0, dnsServersNotApplied: 0, dnsDomainsNotApplied: 0, failure: .takeoverFailed)
        let bytes = String(decoding: CanonicalJSONWriter.data(from: EngineNetworkReportCodec.payload(network)), as: UTF8.self)
        #expect(bytes == #"{"dns":null,"dnsDomainsNotApplied":0,"dnsServersNotApplied":0,"failure":"takeoverFailed","installedRouteCount":1,"#
            + #""protectionRouteCount":0,"retainedProtectionCount":0,"reusedHostRouteCount":0,"#
            + #""skipped":[{"owner":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","prefix":"198.51.100.0/24","reason":"ownedByOtherProfile"},"#
            + #"{"prefix":"203.0.113.0/24","reason":"foreignRoute"},{"prefix":"198.51.100.128/25","reason":"takeoverFailed"}],"#
            + #""skippedOverflow":0}"#)
        #expect(EngineNetworkReportCodec.decode(EngineNetworkReportCodec.payload(network)) == network)
        #expect(network.skipped.map(\.owner) == [ownerProfile, nil, nil])
    }

    @Test("dns is null or exactly {state} with a known token; every state round-trips with its golden bytes")
    func dnsMember() throws {
        let base = try report(skipped: 0)
        for state in [nil] + EngineNetworkReport.DNSState.allCases.map(Optional.some) {
            let network = try EngineNetworkReport(installedRouteCount: 3, protectionRouteCount: 1, reusedHostRouteCount: 0, retainedProtectionCount: 1,
                                                  skipped: [], skippedOverflow: 0, dnsServersNotApplied: 3, dnsDomainsNotApplied: 2,
                                                  failure: nil, dns: state)
            let payload = EngineNetworkReportCodec.payload(network)
            #expect(EngineNetworkReportCodec.decode(payload) == network)
            let bytes = String(decoding: CanonicalJSONWriter.data(from: payload), as: UTF8.self)
            #expect(bytes.hasPrefix(state.map { #"{"dns":{"state":"\#($0.rawValue)"},"# } ?? #"{"dns":null,"#))
        }
        #expect(base.dns == nil)
        guard case .object(var members) = EngineNetworkReportCodec.payload(base) else { Issue.record("not an object"); return }
        let refused: [JSONValue?] = [
            .object(["state": .string("dnsProtected")]), .object(["state": .string("newLookupsProtected")]),
            .object(["state": .string("publicationHeld"), "extra": .null]), .object([:]), .object(["state": .null]),
            .string("publicationHeld"), .array([]),
            nil, // the 0x7F02 key set: no dns member at all
        ]
        for value in refused {
            members["dns"] = value
            #expect(EngineNetworkReportCodec.decode(.object(members)) == nil, "\(String(describing: value))")
        }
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

    @Test("a maximal status (metadata, diagnostics and network) encodes and decodes within the unchanged frame limits")
    func maximalFrame() throws {
        let v4 = (0..<EngineNetworkMetadata.maximumPrefixesPerList).map { prefix("198.51.\($0).0/24") }
        let v6 = (0..<EngineNetworkMetadata.maximumPrefixesPerList).map { prefix("2001:db8:\(String($0, radix: 16)):ffff:ffff:ffff:ffff:fff0/124") }
        let label = String(repeating: "a", count: 63)
        let longDomain = try #require(DNSDomain(rawValue: "\(label).\(label).\(label).\(String(repeating: "b", count: 56)).test"))
        let domains = (0..<EngineNetworkMetadata.maximumSplitDNSDomains).map { index in
            DNSDomain(rawValue: "d\(index)\(String(repeating: "c", count: 60)).\(label).\(label).\(String(repeating: "e", count: 54)).test")!
        }
        let metadata = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: address("198.51.100.200"), netmask: address("255.255.255.255")),
            ipv6: IPv6Assignment(address: address("2001:db8:9::2"), prefixLength: 64), mtu: 1_400,
            dnsServers: [address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff1"), address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff2"), address("198.51.100.53")],
            defaultDomain: longDomain, splitDNSDomains: domains,
            ipv4SplitInclude: v4, ipv4SplitExclude: v4, ipv6SplitInclude: v6, ipv6SplitExclude: v6,
            gatewayAddress: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff3"), overflow: .routePrefixes)
        let diagnostics = (0..<EngineWireLimits.diagnosticsMaximumLines).map { _ in EngineDiagnosticLine(rawValue: String(repeating: "x", count: 256))! }
        // Owner skips are the largest entries.
        let owned = (0..<EngineNetworkReport.maximumSkipped).map {
            EngineNetworkReport.Skipped.owned(prefix("2001:db8:\(String($0, radix: 16)):ffff:ffff:ffff:ffff:ffff/128"), by: ownerProfile)
        }
        let network = try EngineNetworkReport(
            installedRouteCount: 1_024, protectionRouteCount: 1_024, reusedHostRouteCount: 1_024, retainedProtectionCount: 1_024,
            skipped: owned, skippedOverflow: Int(EngineNetworkReport.maximumSkippedOverflow), dnsServersNotApplied: 1_024,
            dnsDomainsNotApplied: 1_024, failure: .takeoverFailed, dns: .failedCleanupPending)
        let result = try EngineStatusResult(engineState: .exited, interfaceName: TunnelInterfaceName(rawValue: "utun1023"), metadata: metadata,
                                            exitReason: .engineExited, diagnostics: diagnostics, network: network)
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        let frame = WireEnvelopeCodec.encodeResponseFrame(requestID: RequestID(), protocolVersion: slice, operation: .engineStatus,
                                                          body: .success(PayloadEncoders.engineStatusResultPayload(result, routeSlice: true)))
        #expect(frame.count <= PrivilegedIPCWireContract.maximumFrameBytes)
        let decoded = try WireEnvelopeCodec.decodeResponseFrame(frame)
        guard case .success(let value) = decoded.body else { Issue.record("not success"); return }
        #expect(try ResultPayloadDecoders.decodeEngineStatus(value, routeSlice: true) == result)
    }
}

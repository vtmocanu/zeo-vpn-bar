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
            gatewayAddress: address("2001:db8:ffff:ffff:ffff:ffff:ffff:fff3"), overflow: true)
        let diagnostics = (0..<EngineWireLimits.diagnosticsMaximumLines).map { _ in EngineDiagnosticLine(rawValue: String(repeating: "x", count: 256))! }
        let result = try EngineStatusResult(engineState: .exited, interfaceName: TunnelInterfaceName(rawValue: "utun1023"), metadata: metadata,
                                            exitReason: .engineExited, diagnostics: diagnostics, network: try report(skipped: 32, overflow: Int(EngineNetworkReport.maximumSkippedOverflow)))
        let slice = PrivilegedIPCWireContract.routeSliceProtocolVersion
        let frame = WireEnvelopeCodec.encodeResponseFrame(requestID: RequestID(), protocolVersion: slice, operation: .engineStatus,
                                                          body: .success(PayloadEncoders.engineStatusResultPayload(result, routeSlice: true)))
        #expect(frame.count <= PrivilegedIPCWireContract.maximumFrameBytes)
        let decoded = try WireEnvelopeCodec.decodeResponseFrame(frame)
        guard case .success(let value) = decoded.body else { Issue.record("not success"); return }
        #expect(try ResultPayloadDecoders.decodeEngineStatus(value, routeSlice: true) == result)
    }
}

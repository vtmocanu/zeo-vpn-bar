import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Journal schema v4, an offline prototype: resolver ownership records under
// an engine's network state. Only `LeaseJournalFormat.v4Prototype` reads or
// writes them; both production formats refuse v4 and refuse resolver records.
// Values are synthetic documentation addresses.

private let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000004")!
private let token = String(repeating: "a1", count: 16)
private let digest = String(repeating: "0f", count: 32)

private func resolver(_ token: String = token, digest: String = digest, phase: String = "published", extra: String = "") -> String {
    "{\"digest\":\"\(digest)\",\"phase\":\"\(phase)\",\"token\":\"\(token)\"\(extra)}"
}

private let protectionRoute = "{\"destination\":\"203.0.113.9/32\",\"gateway\":\"192.0.2.1\",\"gatewayKind\":\"address\","
    + "\"gatewayScope\":0,\"interfaceIndex\":4,\"phase\":\"applied\",\"scoped\":true}"

private func journal(version: Int, network: String?) -> Data {
    let networkMember = network.map { ",\"network\":\($0)" } ?? ""
    let engine = "{\"attemptID\":\"\(attempt.rawValue)\",\"engineGID\":34000,\"engineUID\":34000,\"interfaceUnit\":256\(networkMember)}"
    return Data(("{\"leases\":[{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(engine),\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"}],\"mode\":\"active\",\"schemaVersion\":\(version),\"tombstones\":[]}").utf8)
}

private func engine(_ unit: Int = 256, uid: UInt32 = 34_000, resolvers: [LeaseJournalSnapshot.Resolver]?) -> LeaseJournalSnapshot.Engine {
    .init(attemptID: attempt, interfaceUnit: unit, engineUID: uid, engineGID: uid,
          network: .init(protectionRoutes: [], resolvers: resolvers))
}

private func snapshot(_ engines: [LeaseJournalSnapshot.Engine?]) -> LeaseJournalSnapshot {
    let leases = engines.enumerated().map { index, engine in
        LeaseJournalSnapshot.Lease(leaseID: syntheticLeaseID(index + 1), profileID: index == 0 ? profileA : profileB,
                                   createOperationID: operationID(index + 1), phase: .active, engine: engine)
    }
    return LeaseJournalSnapshot(schemaVersion: 4, mode: .active, leases: leases, tombstones: [])
}

private let record = LeaseJournalSnapshot.Resolver(token: token, digest: digest, phase: .published)

struct LeaseJournalV4PrototypeTests {
    @Test("formats: normal reads {1,2} at 2, route slice {1,2,3,5} at 5, the pre-M2 route slice {1,2,3} at 3; only the prototype allows resolvers")
    func formats() {
        #expect(LeaseJournalFormat.normal.readable == [1, 2] && LeaseJournalFormat.normal.current == 2)
        #expect(LeaseJournalFormat.routeSlice.readable == [1, 2, 3, 5, 6] && LeaseJournalFormat.routeSlice.current == 5
                && LeaseJournalFormat.routeSlice.dnsVersion == 6)
        #expect(LeaseJournalFormat.preM2RouteSlice.readable == [1, 2, 3] && LeaseJournalFormat.preM2RouteSlice.current == 3)
        #expect(LeaseJournalFormat.v4Prototype.readable == [1, 2, 3, 4] && LeaseJournalFormat.v4Prototype.current == 4)
        #expect(LeaseJournalFormat.v4Prototype.allowsResolvers && !LeaseJournalFormat.normal.allowsResolvers
                && LeaseJournalFormat.routeSlice.allowsResolvers && !LeaseJournalFormat.preM2RouteSlice.allowsResolvers)
        #expect(LeaseJournalFormat.production != .v4Prototype && LeaseJournalFormat.production != .preM2RouteSlice)
        #expect(LeaseJournalSnapshot.currentSchemaVersion == LeaseJournalFormat.production.current)
    }

    @Test("a v3 journal migrates to v4 with its protection routes and no resolver records")
    func migratesVersionThree() throws {
        let migrated = try LeaseJournalCodec.decode(journal(version: 3, network: "{\"protectionRoutes\":[\(protectionRoute)]}"),
                                                    format: .v4Prototype)
        let network = try #require(migrated.leases.first?.engine?.network)
        #expect(migrated.schemaVersion == 4 && network.protectionRoutes.count == 1 && network.protectionRoutes[0].phase == .applied)
        #expect(network.resolvers == nil)
        let data = try LeaseJournalCodec.encode(migrated, format: .v4Prototype)
        #expect(try LeaseJournalCodec.decode(data, format: .v4Prototype) == migrated)
    }

    @Test("the resolver member in a v3 file is invalid, whatever it holds, for the prototype and for the route slice")
    func resolversNeedVersionFour() {
        for value in ["null", "[]", "[\(resolver())]"] {
            let data = journal(version: 3, network: "{\"protectionRoutes\":[],\"resolvers\":\(value)}")
            for format in [LeaseJournalFormat.v4Prototype, .routeSlice] {
                #expect(throws: LeaseJournalError.self) { try LeaseJournalCodec.decode(data, format: format) }
            }
        }
    }

    @Test("v4 round-trips under the prototype; the production and pre-M2 formats refuse a v4 file before interpreting it")
    func versionFour() throws {
        let data = journal(version: 4, network: "{\"protectionRoutes\":[],\"resolvers\":[\(resolver()),\(resolver(String(repeating: "b2", count: 16), phase: "removing"))]}")
        let decoded = try LeaseJournalCodec.decode(data, format: .v4Prototype)
        let resolvers = try #require(decoded.leases.first?.engine?.network?.resolvers)
        #expect(resolvers.map(\.phase) == [.published, .removing] && decoded.leases.first?.engine?.holdsNetworkState == true)
        #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(decoded, format: .v4Prototype), format: .v4Prototype) == decoded)
        for format in [LeaseJournalFormat.normal, .routeSlice, .preM2RouteSlice] {
            #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try LeaseJournalCodec.decode(data, format: format) }
        }
    }

    @Test("writes: an engine writes v4 even with no resolver records; engine-free writes v2 that both production formats read")
    func writes() throws {
        let withEngine = snapshot([engine(resolvers: nil)])
        let written = try JSONSerialization.jsonObject(with: LeaseJournalCodec.encode(withEngine, format: .v4Prototype)) as? [String: Any]
        #expect(written?["schemaVersion"] as? Int == 4)
        let engineFree = snapshot([nil])
        let data = try LeaseJournalCodec.encode(engineFree, format: .v4Prototype)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 2)
        for format in [LeaseJournalFormat.normal, .routeSlice] {
            let reread = try LeaseJournalCodec.decode(data, format: format)
            #expect(reread.leases == engineFree.leases && reread.schemaVersion == format.current)
        }
    }

    /// The route slice writes them only as v6 (see the v6 suite).
    @Test("formats without v4 or v6 refuse to encode resolver records, even an empty list held in memory")
    func productionRefusesResolvers() {
        for resolvers in [[record], []] {
            for format in [LeaseJournalFormat.normal, .preM2RouteSlice] {
                #expect(throws: LeaseJournalError.invalidContents) {
                    try LeaseJournalCodec.encode(snapshot([engine(resolvers: resolvers)]), format: format)
                }
            }
        }
    }

    @Test("resolver records are strict: at most two, a canonical token, a lowercase 64-hex digest, a closed phase, no unknown keys")
    func strictRecords() {
        let bad = [
            "[\(resolver()),\(resolver(String(repeating: "b2", count: 16))),\(resolver(String(repeating: "c3", count: 16)))]",
            "[\(resolver(String(repeating: "A1", count: 16)))]", "[\(resolver("a1"))]",
            "[\(resolver(digest: String(repeating: "0F", count: 32)))]", "[\(resolver(digest: String(repeating: "0f", count: 31)))]",
            "[\(resolver(phase: "applied"))]", "[\(resolver(extra: ",\"interface\":\"utun9\""))]",
            "[\(resolver()),\(resolver())]",
        ]
        for value in bad {
            let data = journal(version: 4, network: "{\"protectionRoutes\":[],\"resolvers\":\(value)}")
            #expect(throws: LeaseJournalError.self) { try LeaseJournalCodec.decode(data, format: .v4Prototype) }
        }
    }

    @Test("resolver tokens are unique across the whole journal, since keys share one store namespace")
    func tokensUniqueAcrossEngines() throws {
        let duplicated = snapshot([engine(resolvers: [record]), engine(257, uid: 34_001, resolvers: [record])])
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.encode(duplicated, format: .v4Prototype) }
        // The same contents arriving as bytes are refused by the decoder.
        let unit = "\"interfaceUnit\":256"
        let first = "{\"attemptID\":\"\(attempt.rawValue)\",\"engineGID\":34000,\"engineUID\":34000,\(unit),"
            + "\"network\":{\"protectionRoutes\":[],\"resolvers\":[\(resolver())]}}"
        let second = first.replacingOccurrences(of: "34000", with: "34001").replacingOccurrences(of: unit, with: "\"interfaceUnit\":257")
        let bytes = Data(("{\"leases\":[{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(first),"
            + "\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\",\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"},"
            + "{\"createOperationID\":\"\(operationID(2).rawValue)\",\"engine\":\(second),\"leaseID\":\"\(syntheticLeaseID(2).rawValue)\","
            + "\"phase\":\"active\",\"profileID\":\"\(profileB.rawValue)\"}],\"mode\":\"active\",\"schemaVersion\":4,\"tombstones\":[]}").utf8)
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(bytes, format: .v4Prototype) }
        let distinct = snapshot([engine(resolvers: [record]),
                                 engine(257, uid: 34_001, resolvers: [.init(token: String(repeating: "b2", count: 16), digest: digest, phase: .intent)])])
        #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(distinct, format: .v4Prototype), format: .v4Prototype) == distinct)
    }

    @Test("the prototype refuses to encode malformed resolver records")
    func encodeValidates() {
        let malformed: [[LeaseJournalSnapshot.Resolver]] = [
            [record, .init(token: String(repeating: "b2", count: 16), digest: digest, phase: .intent),
             .init(token: String(repeating: "c3", count: 16), digest: digest, phase: .intent)],
            [.init(token: "a1", digest: digest, phase: .intent)],
            [.init(token: String(repeating: "A1", count: 16), digest: digest, phase: .intent)],
            [.init(token: token, digest: String(repeating: "0F", count: 32), phase: .intent)],
            [.init(token: token, digest: String(repeating: "0f", count: 31), phase: .intent)],
            [record, record],
        ]
        for resolvers in malformed {
            #expect(throws: LeaseJournalError.invalidContents) {
                try LeaseJournalCodec.encode(snapshot([engine(resolvers: resolvers)]), format: .v4Prototype)
            }
        }
    }

    @Test("a retained resolver record alone holds network state")
    func holdsNetworkState() {
        #expect(engine(resolvers: [record]).holdsNetworkState)
        #expect(!engine(resolvers: []).holdsNetworkState && !engine(resolvers: nil).holdsNetworkState)
    }
}

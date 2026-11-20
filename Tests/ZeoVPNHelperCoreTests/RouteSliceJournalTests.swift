import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Journal schema v3 (provisional, route-only). Every build refuses the v3
// engine key in a v1 or v2 file; only route-slice builds read and write v3,
// and they write it only while an engine record exists.
// Values are synthetic documentation addresses.

private let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000003")!

private func route(_ destination: String = "203.0.113.9/32", gateway: String = "192.0.2.1", scope: UInt32 = 0,
                   interface: UInt32 = 4, scoped: Bool = true, phase: String = "applied", extra: String = "") -> String {
    "{\"destination\":\"\(destination)\",\"gateway\":\"\(gateway)\",\"gatewayKind\":\"address\",\"gatewayScope\":\(scope),"
        + "\"interfaceIndex\":\(interface),\"phase\":\"\(phase)\",\"scoped\":\(scoped)\(extra)}"
}

private func linkRoute(_ destination: String = "198.51.100.9/32", index: UInt32? = 4, interface: UInt32 = 4,
                       gateway: String? = nil, scope: UInt32 = 0) -> String {
    let indexMember = index.map { ",\"gatewayIndex\":\($0)" } ?? ""
    let gatewayMember = gateway.map { ",\"gateway\":\"\($0)\"" } ?? ""
    return "{\"destination\":\"\(destination)\"\(gatewayMember)\(indexMember),\"gatewayKind\":\"link\",\"gatewayScope\":\(scope),"
        + "\"interfaceIndex\":\(interface),\"phase\":\"applied\",\"scoped\":true}"
}

private func journal(version: Int, network: String?) -> String {
    let networkMember = network.map { ",\"network\":\($0)" } ?? ""
    let engine = "{\"attemptID\":\"\(attempt.rawValue)\",\"engineGID\":34000,\"engineUID\":34000,\"interfaceUnit\":256\(networkMember)}"
    return "{\"leases\":[{\"createOperationID\":\"\(operationID(1).rawValue)\",\"engine\":\(engine),\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"}],\"mode\":\"active\",\"schemaVersion\":\(version),\"tombstones\":[]}"
}

private func decode(_ text: String) throws -> LeaseJournalSnapshot { try LeaseJournalCodec.decode(Data(text.utf8)) }

/// An engine-free journal's exact bytes. Route-slice builds must write
/// exactly these; every build must read them.
private func engineFreeFixture() -> String {
    "{\"leases\":[{\"createOperationID\":\"\(operationID(1).rawValue)\",\"leaseID\":\"\(syntheticLeaseID(1).rawValue)\","
        + "\"phase\":\"removing\",\"profileID\":\"\(profileA.rawValue)\"}],\"mode\":\"quiescing\",\"quarantinedIdentities\":[34001],"
        + "\"schemaVersion\":2,\"tombstones\":[{\"createOperationID\":\"\(operationID(9).rawValue)\",\"profileID\":\"\(profileA.rawValue)\"}]}"
}

private func engineFreeSnapshot() -> LeaseJournalSnapshot {
    LeaseJournalSnapshot(schemaVersion: LeaseJournalSnapshot.currentSchemaVersion, mode: .quiescing,
                         leases: [.init(leaseID: syntheticLeaseID(1), profileID: profileA, createOperationID: operationID(1), phase: .removing)],
                         tombstones: [.init(createOperationID: operationID(9), profileID: profileA)], quarantinedIdentities: [34_001])
}

@Suite("Route slice: lease journal schema v3")
struct RouteSliceJournalTests {
    @Test("a v1 or v2 journal carrying the v3 engine key is invalid, whatever the key holds", arguments: [1, 2])
    func versionThreeKeyInOlderSchema(version: Int) {
        // Well-typed values reach the key probe; wrongly typed ones already
        // fail the body decode. Both refuse the journal.
        for value in ["null", "{\"protectionRoutes\":[]}"] {
            #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: version, network: value)) }
        }
        for value in ["\"text\"", "[]"] {
            #expect(throws: LeaseJournalError.malformed) { try decode(journal(version: version, network: value)) }
        }
    }

    @Test("unknown keys in the v3 structures are refused")
    func unknownKeys() {
        // Refused in every build: by version in unflagged builds, by key in route-slice builds.
        #expect(throws: (any Error).self) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route(extra: ",\"extra\":1"))]}"))
        }
        #expect(throws: (any Error).self) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[],\"resolver\":{}}"))
        }
    }

    @Test("every build reads, and writes byte for byte, the engine-free fixture")
    func engineFreeFixtureAcrossBuilds() throws {
        #expect(try decode(engineFreeFixture()) == engineFreeSnapshot())
        #expect(String(decoding: try LeaseJournalCodec.encode(engineFreeSnapshot()), as: UTF8.self) == engineFreeFixture())
    }

    @Test("an engine without network state still writes no network key")
    func noNetworkKeyWithoutRoutes() throws {
        let snapshot = try decode(journal(version: 2, network: nil))
        let text = String(decoding: try LeaseJournalCodec.encode(snapshot), as: UTF8.self)
        #expect(!text.contains("network"))
        #expect(snapshot.leases.first?.engine?.holdsNetworkState == false)
    }

    #if ZEOVPN_ROUTE_SLICE
    @Test("unknown v3 keys are refused as invalid contents in route-slice builds")
    func unknownKeysRefusedByKey() {
        #expect(throws: LeaseJournalError.invalidContents) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route(extra: ",\"extra\":1"))]}"))
        }
        #expect(throws: LeaseJournalError.invalidContents) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[],\"resolver\":{}}"))
        }
    }

    @Test("an on-link protection route names its interface; address fields are refused on it")
    func linkRoutes() throws {
        let snapshot = try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(linkRoute())]}"))
        let stored = try #require(snapshot.leases.first?.engine?.network?.protectionRoutes.first)
        #expect(stored.gatewayKind == .link && stored.gatewayIndex == 4 && stored.gateway == nil)
        #expect(try LeaseJournalCodec.decode(try LeaseJournalCodec.encode(snapshot)) == snapshot)
        for bad in [linkRoute(index: nil), linkRoute(index: 5), linkRoute(gateway: "192.0.2.1"), linkRoute(scope: 4)] {
            #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(bad)]}")) }
        }
        // An address route may not carry a link index.
        let mixed = route(extra: ",\"gatewayIndex\":4")
        #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(mixed)]}")) }
    }

    @Test("a journal at the worst case stays under 1 MiB")
    func worstCaseSize() throws {
        let leases = (1...LeaseJournalSnapshot.maximumLeases).map { index in
            let routes = (1...LeaseJournalSnapshot.maximumProtectionRoutesPerEngine).map { slot in
                LeaseJournalSnapshot.ProtectionRoute(
                    destination: "2001:db8:ffff:ffff:ffff:ffff:ffff:\(String(slot, radix: 16))/128", gatewayKind: .address,
                    gateway: "fe80::ffff:ffff:ffff:ffff", gatewayIndex: nil, gatewayScope: 65_535, interfaceIndex: 65_535,
                    scoped: true, phase: .removing)
            }
            let engine = LeaseJournalSnapshot.Engine(
                attemptID: AttemptID(rawValue: String(format: "0000feed-0000-4000-8000-%012d", index))!,
                interfaceUnit: 256 + index, engineUID: 34_000 + UInt32(index - 1), engineGID: 34_000 + UInt32(index - 1),
                processID: 100_000 + Int32(index), processStartSeconds: Int64(Int32.max), processStartMicroseconds: 999_999,
                network: .init(protectionRoutes: routes))
            return LeaseJournalSnapshot.Lease(leaseID: syntheticLeaseID(index), profileID: profileA,
                                              createOperationID: operationID(index), phase: .removing, engine: engine)
        }
        let tombstones = (1...LeaseJournalSnapshot.maximumTombstones).map {
            LeaseJournalSnapshot.Tombstone(createOperationID: operationID(1_000 + $0), profileID: profileA)
        }
        let snapshot = LeaseJournalSnapshot(schemaVersion: 3, mode: .quiescing, leases: leases, tombstones: tombstones,
                                            quarantinedIdentities: [])
        let data = try LeaseJournalCodec.encode(snapshot)
        #expect(data.count < LeaseJournalSnapshot.maximumByteCount)
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
    }

    @Test("route-slice builds read v1, v2 and v3, write v3 while an engine exists, and keep protection routes")
    func versionThreeRoundTrip() throws {
        #expect(LeaseJournalSnapshot.currentSchemaVersion == 3)
        let snapshot = try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route()),\(route("2001:db8::9/128", gateway: "fe80::1", scope: 4, phase: "removing"))]}"))
        let routes = try #require(snapshot.leases.first?.engine?.network?.protectionRoutes)
        #expect(routes.map(\.phase) == [.applied, .removing] && snapshot.leases.first?.engine?.holdsNetworkState == true)
        let reread = try LeaseJournalCodec.decode(try LeaseJournalCodec.encode(snapshot))
        #expect(reread == snapshot && reread.schemaVersion == 3)
        #expect(try decode(journal(version: 2, network: nil)).schemaVersion == 3)
    }

    @Test("an engine-free journal is written as v2, readable by every build, with every other member kept")
    func engineFreeWritesVersionTwo() throws {
        let tombstones = [LeaseJournalSnapshot.Tombstone(createOperationID: operationID(9), profileID: profileA)]
        let leases = [LeaseJournalSnapshot.Lease(leaseID: syntheticLeaseID(1), profileID: profileA, createOperationID: operationID(1),
                                                 phase: .removing)]
        let snapshot = LeaseJournalSnapshot(schemaVersion: 3, mode: .quiescing, leases: leases, tombstones: tombstones,
                                            quarantinedIdentities: [34_001])
        let data = try LeaseJournalCodec.encode(snapshot)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 2)
        // The exact members an unflagged helper writes for the same contents.
        #expect(Set(object.keys) == ["leases", "mode", "quarantinedIdentities", "schemaVersion", "tombstones"])
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
        let empty = LeaseJournalSnapshot(schemaVersion: 3, mode: .active, leases: [], tombstones: [], quarantinedIdentities: [])
        #expect(LeaseJournalCodec.writtenSchemaVersion(empty) == 2)
    }

    @Test("any engine record keeps v3: without network state, and in every protection phase", arguments: [nil, "intent", "applied", "removing"])
    func engineKeepsVersionThree(phase: String?) throws {
        let network = phase.map { "{\"protectionRoutes\":[\(route(phase: $0))]}" }
        let snapshot = try decode(journal(version: 3, network: network))
        let data = try LeaseJournalCodec.encode(snapshot)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 3)
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
    }

    @Test("repeated engine and engine-free writes move 2 → 3 → 2 → 3 without losing state")
    func repeatedTransitions() throws {
        let withEngine = try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route())]}"))
        var engineFree = withEngine
        engineFree.leases[0].engine = nil
        var versions: [Int] = []
        for snapshot in [engineFree, withEngine, engineFree, withEngine] {
            let data = try LeaseJournalCodec.encode(snapshot)
            let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            versions.append(try #require(object["schemaVersion"] as? Int))
            #expect(try LeaseJournalCodec.decode(data) == snapshot)
        }
        #expect(versions == [2, 3, 2, 3])
    }

    @Test("protection routes must be valid host routes with consistent gateways and unique keys")
    func versionThreeValidation() throws {
        let invalid = [
            route("203.0.113.0/24"),                                   // not a host route
            route("203.0.113.09/32"),                                  // not canonical
            route(gateway: "2001:db8::1"),                             // family mismatch
            route(gateway: "192.0.2.1", scope: 4),                     // scope on IPv4
            route("2001:db8::9/128", gateway: "2001:db8::1", scope: 4), // scope on a global gateway
            route("2001:db8::9/128", gateway: "fe80::1", scope: 0),    // link-local without scope
            route("2001:db8::9/128", gateway: "fe80::1", scope: 5),    // scope names another interface
            route(interface: 0),
            route(phase: "done"),
        ]
        for value in invalid {
            #expect(throws: (any Error).self) { try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(value)]}")) }
        }
        #expect(throws: LeaseJournalError.invalidContents) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route()),\(route(phase: "intent"))]}"))
        }
        let many = (1...17).map { route("203.0.113.\($0)/32") }.joined(separator: ",")
        #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(many)]}")) }
        // The same destination unscoped and scoped are different keys.
        #expect(try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route()),\(route(scoped: false))]}")).leases.count == 1)
    }
    #else
    @Test("other builds refuse to write network state into a v2 journal")
    func unflaggedEncoderRefusesNetwork() throws {
        var snapshot = try decode(journal(version: 2, network: nil))
        snapshot.leases[0].engine?.network = .init(protectionRoutes: [])
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.encode(snapshot) }
    }

    @Test("other builds refuse a v3 journal by its version, before interpreting it")
    func versionThreeRefused() {
        #expect(LeaseJournalSnapshot.currentSchemaVersion == 2)
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) {
            try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route())]}"))
        }
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try decode("{\"schemaVersion\":3,\"anything\":true}") }
    }
    #endif
}

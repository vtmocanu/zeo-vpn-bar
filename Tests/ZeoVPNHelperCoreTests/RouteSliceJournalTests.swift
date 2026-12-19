import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Journal schemas v3 and v5 (provisional, route-only). Every build refuses
// the network engine key in a v1 or v2 file; only route-slice builds read v3
// and v5. A route-slice build writes v5 only while an engine record exists;
// route-slice builds from before M2 wrote v3 and read only up to v3.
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

@Suite("Route slice: lease journal schemas v3 and v5")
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
                    // Keys are unique across the journal, so each engine's destinations differ.
                    destination: "2001:db8:ffff:ffff:ffff:ffff:\(String(0xf000 + index, radix: 16)):\(String(0xffe0 + slot, radix: 16))/128",
                    gatewayKind: .address,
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
        let snapshot = LeaseJournalSnapshot(schemaVersion: 5, mode: .quiescing, leases: leases, tombstones: tombstones,
                                            quarantinedIdentities: [])
        let data = try LeaseJournalCodec.encode(snapshot)
        #expect(data.count < LeaseJournalSnapshot.maximumByteCount)
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
    }

    @Test("route-slice builds read v1, v2, v3 and v5, write v5 while an engine exists, and keep protection routes")
    func versionThreeRoundTrip() throws {
        #expect(LeaseJournalSnapshot.currentSchemaVersion == 5)
        let snapshot = try decode(journal(version: 3, network: "{\"protectionRoutes\":[\(route()),\(route("2001:db8::9/128", gateway: "fe80::1", scope: 4, phase: "removing"))]}"))
        let routes = try #require(snapshot.leases.first?.engine?.network?.protectionRoutes)
        #expect(routes.map(\.phase) == [.applied, .removing] && snapshot.leases.first?.engine?.holdsNetworkState == true)
        let reread = try LeaseJournalCodec.decode(try LeaseJournalCodec.encode(snapshot))
        #expect(reread == snapshot && reread.schemaVersion == 5)
        #expect(try decode(journal(version: 2, network: nil)).schemaVersion == 5)
        #expect(try decode(journal(version: 5, network: "{\"protectionRoutes\":[\(route())]}")).schemaVersion == 5)
    }

    @Test("an engine-free journal is written as v2, readable by every build, with every other member kept")
    func engineFreeWritesVersionTwo() throws {
        let tombstones = [LeaseJournalSnapshot.Tombstone(createOperationID: operationID(9), profileID: profileA)]
        let leases = [LeaseJournalSnapshot.Lease(leaseID: syntheticLeaseID(1), profileID: profileA, createOperationID: operationID(1),
                                                 phase: .removing)]
        let snapshot = LeaseJournalSnapshot(schemaVersion: 5, mode: .quiescing, leases: leases, tombstones: tombstones,
                                            quarantinedIdentities: [34_001])
        let data = try LeaseJournalCodec.encode(snapshot)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 2)
        // The exact members an unflagged helper writes for the same contents.
        #expect(Set(object.keys) == ["leases", "mode", "quarantinedIdentities", "schemaVersion", "tombstones"])
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
        let empty = LeaseJournalSnapshot(schemaVersion: 5, mode: .active, leases: [], tombstones: [], quarantinedIdentities: [])
        #expect(LeaseJournalCodec.writtenSchemaVersion(empty) == 2)
    }

    @Test("any engine record writes v5, read from v3 or v5: without network state, and in every protection phase",
          arguments: [nil, "intent", "applied", "removing"], [3, 5])
    func engineWritesVersionFive(phase: String?, version: Int) throws {
        let network = phase.map { "{\"protectionRoutes\":[\(route(phase: $0))]}" }
        let snapshot = try decode(journal(version: version, network: network))
        #expect(snapshot.schemaVersion == 5)
        let data = try LeaseJournalCodec.encode(snapshot)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["schemaVersion"] as? Int == 5)
        #expect(try LeaseJournalCodec.decode(data) == snapshot)
    }

    @Test("repeated engine and engine-free writes move 2 → 5 → 2 → 5 without losing state")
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
        #expect(versions == [2, 5, 2, 5])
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

    @Test("other builds refuse a v3 or v5 journal by its version, before interpreting it", arguments: [3, 5])
    func versionThreeRefused(version: Int) {
        #expect(LeaseJournalSnapshot.currentSchemaVersion == 2)
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) {
            try decode(journal(version: version, network: "{\"protectionRoutes\":[\(route())]}"))
        }
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try decode("{\"schemaVersion\":\(version),\"anything\":true}") }
    }
    #endif
}

// Schema v5, the route-slice writer version from M2 on, and the atomic
// protection-route transfer. Every format is named explicitly, so these run
// in both builds; `preM2RouteSlice` models the route-slice helper released
// before M2.

private func protection(_ destination: String = "203.0.113.9/32", interface: UInt32 = 4, scoped: Bool = true,
                        phase: LeaseJournalSnapshot.ProtectionRoute.Phase = .applied) -> LeaseJournalSnapshot.ProtectionRoute {
    .init(destination: destination, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: interface, scoped: scoped, phase: phase)
}

private func engine(_ slot: Int, routes: [LeaseJournalSnapshot.ProtectionRoute]?) -> LeaseJournalSnapshot.Engine {
    .init(attemptID: attempt, interfaceUnit: 256 + slot, engineUID: 34_000 + UInt32(slot), engineGID: 34_000 + UInt32(slot),
          network: routes.map { .init(protectionRoutes: $0) })
}

/// One lease per entry, in order; `nil` is a lease with no engine record.
private func engineSnapshot(_ engines: [LeaseJournalSnapshot.Engine?]) -> LeaseJournalSnapshot {
    let leases = engines.enumerated().map { index, engine in
        LeaseJournalSnapshot.Lease(leaseID: syntheticLeaseID(index + 1), profileID: index == 0 ? profileA : profileB,
                                   createOperationID: operationID(index + 1), phase: .active, engine: engine)
    }
    return LeaseJournalSnapshot(schemaVersion: LeaseJournalFormat.routeSlice.current, mode: .active, leases: leases, tombstones: [])
}

private func writtenVersion(_ data: Data) throws -> Int? {
    (try JSONSerialization.jsonObject(with: data) as? [String: Any])?["schemaVersion"] as? Int
}

private let resolverMember = "{\"digest\":\"\(String(repeating: "0f", count: 32))\",\"phase\":\"published\",\"token\":\"\(String(repeating: "a1", count: 16))\"}"

@Suite("Route slice: journal schema v5 and protection-route transfer")
struct RouteSliceJournalVersionFiveTests {
    @Test("the route-slice format writes v5 while an engine exists, in any phase and without network state, and v2 with none",
          arguments: [nil, LeaseJournalSnapshot.ProtectionRoute.Phase.intent, .applied, .removing])
    func writesVersionFive(phase: LeaseJournalSnapshot.ProtectionRoute.Phase?) throws {
        let withEngine = engineSnapshot([engine(0, routes: phase.map { [protection(phase: $0)] })])
        let data = try LeaseJournalCodec.encode(withEngine, format: .routeSlice)
        #expect(try writtenVersion(data) == 5)
        #expect(try LeaseJournalCodec.decode(data, format: .routeSlice) == withEngine)
        let engineFree = engineSnapshot([nil])
        let free = try LeaseJournalCodec.encode(engineFree, format: .routeSlice)
        #expect(try writtenVersion(free) == 2)
        // Engine-free, so every format reads it, the pre-M2 route slice included.
        for format in [LeaseJournalFormat.normal, .routeSlice, .preM2RouteSlice, .v4Prototype] {
            #expect(try LeaseJournalCodec.decode(free, format: format).leases == engineFree.leases)
        }
    }

    @Test("the route-slice format reads a v3 journal and migrates it to v5 in memory")
    func migratesVersionThree() throws {
        let data = Data(journal(version: 3, network: "{\"protectionRoutes\":[\(route(phase: "removing"))]}").utf8)
        let migrated = try LeaseJournalCodec.decode(data, format: .routeSlice)
        #expect(migrated.schemaVersion == 5)
        #expect(migrated.leases.first?.engine?.network?.protectionRoutes.map(\.phase) == [.removing])
        #expect(try writtenVersion(LeaseJournalCodec.encode(migrated, format: .routeSlice)) == 5)
    }

    @Test("the pre-M2 route slice, the normal format and the v4 prototype refuse a v5 journal by its version, before interpreting it",
          arguments: [LeaseJournalFormat.preM2RouteSlice, .normal, .v4Prototype])
    func olderReadersRefuseVersionFive(format: LeaseJournalFormat) throws {
        let ordinary = try LeaseJournalCodec.encode(engineSnapshot([engine(0, routes: [protection()])]), format: .routeSlice)
        #expect(try writtenVersion(ordinary) == 5)
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try LeaseJournalCodec.decode(ordinary, format: format) }
        let bare = try LeaseJournalCodec.encode(engineSnapshot([engine(0, routes: nil)]), format: .routeSlice)
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try LeaseJournalCodec.decode(bare, format: format) }
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) {
            try LeaseJournalCodec.decode(Data("{\"schemaVersion\":5,\"anything\":true}".utf8), format: format)
        }
    }

    @Test("the pre-M2 route slice still reads and writes v3")
    func preM2ReadsVersionThree() throws {
        let data = Data(journal(version: 3, network: "{\"protectionRoutes\":[\(route())]}").utf8)
        let snapshot = try LeaseJournalCodec.decode(data, format: .preM2RouteSlice)
        #expect(snapshot.schemaVersion == 3)
        #expect(try writtenVersion(LeaseJournalCodec.encode(snapshot, format: .preM2RouteSlice)) == 3)
    }

    @Test("a v5 file carrying the resolver member is invalid, whatever it holds")
    func resolversRefusedInVersionFive() {
        for value in ["null", "[]", "[\(resolverMember)]"] {
            let data = Data(journal(version: 5, network: "{\"protectionRoutes\":[],\"resolvers\":\(value)}").utf8)
            #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(data, format: .routeSlice) }
        }
    }

    @Test("a protection-route key is unique across the whole journal, not only within one engine")
    func keysUniqueAcrossEngines() throws {
        let duplicated = engineSnapshot([engine(0, routes: [protection()]), engine(1, routes: [protection(phase: .intent)])])
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.validate(duplicated) }
        // The same contents arriving as bytes are refused by the decoder.
        let bytes = try LeaseJournalCodec.encode(duplicated, format: .routeSlice)
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(bytes, format: .routeSlice) }
        let unscoped = engineSnapshot([engine(0, routes: [protection(scoped: false)]), engine(1, routes: [protection(interface: 5, scoped: false)])])
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.validate(unscoped) }
        // The same destination scoped to different interfaces is a different key.
        let distinct = engineSnapshot([engine(0, routes: [protection()]), engine(1, routes: [protection(interface: 5)])])
        #expect(protection().key != protection(interface: 5).key)
        #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(distinct, format: .routeSlice), format: .routeSlice) == distinct)
    }

    @Test("a transfer moves the exact record to the other engine in one snapshot that round-trips",
          arguments: [LeaseJournalSnapshot.ProtectionRoute.Phase.intent, .applied, .removing])
    func transferMovesRecord(phase: LeaseJournalSnapshot.ProtectionRoute.Phase) throws {
        let moving = protection("198.51.100.7/32", phase: phase)
        let staying = protection()
        let source = engineSnapshot([engine(0, routes: [staying, moving]), engine(1, routes: nil)])
        let moved = try source.transferringProtectionRoute(key: moving.key, from: syntheticLeaseID(1), to: syntheticLeaseID(2))
        #expect(moved.leases[0].engine?.network?.protectionRoutes == [staying])
        #expect(moved.leases[1].engine?.network?.protectionRoutes == [moving])
        #expect(moved.leases.map(\.leaseID) == source.leases.map(\.leaseID) && moved.tombstones == source.tombstones)
        #expect(moved.leases[1].engine?.attemptID == source.leases[1].engine?.attemptID)
        let data = try LeaseJournalCodec.encode(moved, format: .routeSlice)
        #expect(try writtenVersion(data) == 5)
        #expect(try LeaseJournalCodec.decode(data, format: .routeSlice) == moved)
        // Moving the last route drops the source's network state and appends to an existing target list.
        let back = try moved.transferringProtectionRoute(key: staying.key, from: syntheticLeaseID(1), to: syntheticLeaseID(2))
        #expect(back.leases[0].engine?.network == nil && back.leases[0].engine?.holdsNetworkState == false)
        #expect(back.leases[1].engine?.network?.protectionRoutes == [moving, staying])
    }

    @Test("a refused transfer throws its reason and leaves the snapshot unchanged")
    func transferFailures() throws {
        let full = (1...LeaseJournalSnapshot.maximumProtectionRoutesPerEngine).map { protection("192.0.2.\($0 + 100)/32") }
        let source = engineSnapshot([engine(0, routes: [protection()]), engine(1, routes: nil), nil, engine(3, routes: full)])
        let original = source
        let key = protection().key
        let cases: [(LeaseID, LeaseID, String, ProtectionRouteTransferError)] = [
            (syntheticLeaseID(1), syntheticLeaseID(1), key, .sameLease),
            (syntheticLeaseID(9), syntheticLeaseID(2), key, .engineMissing),
            (syntheticLeaseID(1), syntheticLeaseID(9), key, .engineMissing),
            (syntheticLeaseID(1), syntheticLeaseID(3), key, .engineMissing),
            (syntheticLeaseID(3), syntheticLeaseID(1), key, .engineMissing),
            (syntheticLeaseID(2), syntheticLeaseID(1), key, .routeMissing),
            (syntheticLeaseID(1), syntheticLeaseID(2), protection(interface: 5).key, .routeMissing),
            (syntheticLeaseID(1), syntheticLeaseID(4), key, .targetFull),
        ]
        for (from, to, key, reason) in cases {
            #expect(throws: reason) { try source.transferringProtectionRoute(key: key, from: from, to: to) }
        }
        // A result the codec would refuse: here an invalid record elsewhere in the journal.
        var invalid = source
        invalid.leases[1].engine?.network = .init(protectionRoutes: [protection("203.0.113.0/24")])
        let invalidOriginal = invalid
        #expect(throws: LeaseJournalError.invalidContents) {
            try invalid.transferringProtectionRoute(key: key, from: syntheticLeaseID(1), to: syntheticLeaseID(2))
        }
        #expect(source == original && invalid == invalidOriginal)
    }
}

// M2 step 4: the `changing` record of an in-place re-point. Only v5 may
// carry it; every format is named explicitly, so these run in both builds.

private typealias ProtectionRoute = LeaseJournalSnapshot.ProtectionRoute

/// `protection(scoped: false)` (via 192.0.2.1 on interface 4) re-pointed to
/// 192.0.2.254 on interface 5.
private func changingRecord(_ destination: String = "203.0.113.9/32") -> ProtectionRoute {
    let target = ProtectionRoute(destination: destination, gatewayKind: .address, gateway: "192.0.2.254", gatewayIndex: nil,
                                 gatewayScope: 0, interfaceIndex: 5, scoped: false, phase: .intent)
    return target.changing(from: protection(destination, scoped: false))
}

private func json(_ route: ProtectionRoute) throws -> String {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return String(decoding: try encoder.encode(route), as: UTF8.self)
}

private func valid(_ route: ProtectionRoute) -> Bool {
    (try? LeaseJournalCodec.validateNetwork(.init(protectionRoutes: [route]))) != nil
}

@Suite("Route slice: the changing protection record")
struct RouteSliceChangingJournalTests {
    @Test("the route-slice format writes and reads a changing record in v5 with both identities; other phases carry no previous member")
    func versionFiveRoundTrip() throws {
        let record = changingRecord()
        let snapshot = engineSnapshot([engine(0, routes: [record, protection("203.0.113.10/32")])])
        let data = try LeaseJournalCodec.encode(snapshot, format: .routeSlice)
        #expect(try writtenVersion(data) == 5)
        let decoded = try LeaseJournalCodec.decode(data, format: .routeSlice)
        #expect(decoded == snapshot)
        let stored = try #require(decoded.leases.first?.engine?.network?.protectionRoutes)
        #expect(stored[0].previous == protection(scoped: false) && stored[0].settled(.applied).gateway == "192.0.2.254")
        #expect(stored[1].previous == nil && !stored[1].hasPreviousMembers)
        let text = String(decoding: data, as: UTF8.self)
        #expect(text.components(separatedBy: "\"previousGateway\"").count == 2 && text.contains("\"phase\":\"changing\""))
        #expect(try !json(protection()).contains("previous"))
    }

    @Test("a v3 file, the pre-M2 route slice and the v4 prototype refuse a changing record or a previous member; none writes one below v5")
    func refusedBelowVersionFive() throws {
        let record = changingRecord()
        var stray = protection(scoped: false)
        stray.previousGateway = "192.0.2.254"
        for member in [try json(record), try json(stray)] {
            let versionThree = Data(journal(version: 3, network: "{\"protectionRoutes\":[\(member)]}").utf8)
            for format in [LeaseJournalFormat.routeSlice, .preM2RouteSlice, .v4Prototype] {
                #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(versionThree, format: format) }
            }
            let versionFour = Data(journal(version: 4, network: "{\"protectionRoutes\":[\(member)]}").utf8)
            #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(versionFour, format: .v4Prototype) }
        }
        let snapshot = engineSnapshot([engine(0, routes: [record])])
        for format in [LeaseJournalFormat.preM2RouteSlice, .v4Prototype, .normal] {
            #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.encode(snapshot, format: format) }
        }
        // The v5 file it would write is refused by version by every older reader.
        let data = try LeaseJournalCodec.encode(snapshot, format: .routeSlice)
        for format in [LeaseJournalFormat.preM2RouteSlice, .normal, .v4Prototype] {
            #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try LeaseJournalCodec.decode(data, format: format) }
        }
    }

    @Test("both identities must be valid, of the same gateway kind and kernel key, and different; previous members only on changing")
    func validation() throws {
        let record = changingRecord()
        #expect(valid(record))
        // Valid re-points: an on-link one across interfaces, and an IPv6 link-local next hop.
        let link = ProtectionRoute(destination: "198.51.100.9/32", gatewayKind: .link, gateway: nil, gatewayIndex: 6, gatewayScope: 0,
                                   interfaceIndex: 6, scoped: false, phase: .intent)
            .changing(from: .init(destination: "198.51.100.9/32", gatewayKind: .link, gateway: nil, gatewayIndex: 4, gatewayScope: 0,
                                  interfaceIndex: 4, scoped: false, phase: .applied))
        #expect(valid(link))
        let linkLocal = ProtectionRoute(destination: "2001:db8::9/128", gatewayKind: .address, gateway: "fe80::1", gatewayIndex: nil,
                                        gatewayScope: 5, interfaceIndex: 5, scoped: false, phase: .intent)
            .changing(from: .init(destination: "2001:db8::9/128", gatewayKind: .address, gateway: "2001:db8::1", gatewayIndex: nil,
                                  gatewayScope: 0, interfaceIndex: 4, scoped: false, phase: .applied))
        #expect(valid(linkLocal))
        var invalid: [ProtectionRoute] = []
        var kind = record; kind.previousGatewayKind = .link; kind.previousGateway = nil; kind.previousGatewayIndex = 4
        invalid.append(kind)                                              // gateway kind change
        var family = record; family.previousGateway = "2001:db8::1"; invalid.append(family)
        var scope = record; scope.previousGatewayScope = 4; invalid.append(scope)
        var noInterface = record; noInterface.previousInterfaceIndex = 0; invalid.append(noInterface)
        var missing = record; missing.previousInterfaceIndex = nil; invalid.append(missing)
        var noGateway = record; noGateway.previousGateway = nil; invalid.append(noGateway)
        var indexOnAddress = record; indexOnAddress.previousGatewayIndex = 4; invalid.append(indexOnAddress)
        var badLink = link; badLink.previousGatewayIndex = 9; invalid.append(badLink)   // link index names another interface
        var unscopedLinkLocal = linkLocal; unscopedLinkLocal.previousGateway = "fe80::1"; invalid.append(unscopedLinkLocal)
        // A scoped route's key includes its interface: a re-point keeps it.
        let scoped = ProtectionRoute(destination: "203.0.113.9/32", gatewayKind: .address, gateway: "192.0.2.254", gatewayIndex: nil,
                                     gatewayScope: 0, interfaceIndex: 5, scoped: true, phase: .intent).changing(from: protection(interface: 4))
        invalid.append(scoped)
        let sameInterface = ProtectionRoute(destination: "203.0.113.9/32", gatewayKind: .address, gateway: "192.0.2.254", gatewayIndex: nil,
                                            gatewayScope: 0, interfaceIndex: 4, scoped: true, phase: .intent).changing(from: protection(interface: 4))
        #expect(valid(sameInterface))
        invalid.append(protection(scoped: false).changing(from: protection(scoped: false)))   // no change at all
        for phase in [ProtectionRoute.Phase.intent, .applied, .removing] {
            var carrying = record; carrying.phase = phase; invalid.append(carrying)
        }
        for (index, route) in invalid.enumerated() { #expect(!valid(route), "case \(index)") }
    }

    @Test("a journal at the worst case, every record changing with both identities at their longest, stays under 1 MiB")
    func worstCaseSize() throws {
        let leases = (1...LeaseJournalSnapshot.maximumLeases).map { index in
            let routes = (1...LeaseJournalSnapshot.maximumProtectionRoutesPerEngine).map { slot in
                let destination = "2001:db8:ffff:ffff:ffff:ffff:\(String(0xf000 + index, radix: 16)):\(String(0xffe0 + slot, radix: 16))/128"
                let previous = ProtectionRoute(destination: destination, gatewayKind: .address, gateway: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe",
                                               gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 65_534, scoped: false, phase: .applied)
                return ProtectionRoute(destination: destination, gatewayKind: .address, gateway: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                                       gatewayIndex: nil, gatewayScope: 0, interfaceIndex: 65_535, scoped: false, phase: .intent)
                    .changing(from: previous)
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
        let snapshot = LeaseJournalSnapshot(schemaVersion: 5, mode: .quiescing, leases: leases, tombstones: tombstones,
                                            quarantinedIdentities: [])
        try LeaseJournalCodec.validate(snapshot)
        let data = try LeaseJournalCodec.encode(snapshot, format: .routeSlice)
        #expect(data.count < LeaseJournalSnapshot.maximumByteCount, "\(data.count) bytes")
        #expect(try LeaseJournalCodec.decode(data, format: .routeSlice) == snapshot)
    }
}

// M3 D1: schema v6 carries one engine's scoped resolver and its loopback
// reject guards. A route-slice build writes v6 while any engine, live or
// exited, still holds such a record, and only then; every other reader
// refuses v6 by its version.

private let guardMember = "{\"loopbackIndex\":1,\"phase\":\"applied\",\"prefix\":\"192.0.2.52/31\"}"

private func dnsEngine(_ slot: Int, routes: [LeaseJournalSnapshot.ProtectionRoute] = [],
                       resolvers: [LeaseJournalSnapshot.Resolver]? = [.init(token: String(repeating: "a1", count: 16),
                                                                               digest: String(repeating: "0f", count: 32),
                                                                               phase: .published)],
                       guards: [LeaseJournalSnapshot.Guard]? = [.init(prefix: "192.0.2.52/31", loopbackIndex: 1, phase: .applied)])
    -> LeaseJournalSnapshot.Engine {
    .init(attemptID: attempt, interfaceUnit: 256 + slot, engineUID: 34_000 + UInt32(slot), engineGID: 34_000 + UInt32(slot),
          network: .init(protectionRoutes: routes, resolvers: resolvers, guards: guards))
}

@Suite("Route slice: journal schema v6 (scoped resolver and guards)")
struct RouteSliceJournalVersionSixTests {
    @Test("resolver or guard records write v6, round-trip exactly, and keep re-point records")
    func writesVersionSix() throws {
        for engine in [dnsEngine(0), dnsEngine(0, resolvers: nil), dnsEngine(0, guards: nil),
                       dnsEngine(0, routes: [changingRecord()]), dnsEngine(0, resolvers: [], guards: [])] {
            let snapshot = engineSnapshot([engine])
            let data = try LeaseJournalCodec.encode(snapshot, format: .routeSlice)
            #expect(try writtenVersion(data) == 6)
            #expect(try LeaseJournalCodec.decode(data, format: .routeSlice) == snapshot)
        }
    }

    @Test("v5 again only once every resolver and guard record is gone; v2 once no engine remains")
    func downgradesOnlyWhenCleared() throws {
        var snapshot = engineSnapshot([dnsEngine(0), engine(1, routes: [protection("198.51.100.9/32")])])
        #expect(try writtenVersion(LeaseJournalCodec.encode(snapshot, format: .routeSlice)) == 6)
        // An exited engine with no protection route still holds its DNS cleanup.
        #expect(snapshot.leases[0].engine?.holdsNetworkState == true)
        snapshot.leases[0].engine?.network?.resolvers = nil
        #expect(try writtenVersion(LeaseJournalCodec.encode(snapshot, format: .routeSlice)) == 6)
        #expect(snapshot.leases[0].engine?.holdsNetworkState == true)
        snapshot.leases[0].engine?.network?.guards = nil
        #expect(snapshot.leases[0].engine?.holdsNetworkState == false)
        #expect(try writtenVersion(LeaseJournalCodec.encode(snapshot, format: .routeSlice)) == 5)
        snapshot.leases[0].engine = nil
        snapshot.leases[1].engine = nil
        #expect(try writtenVersion(LeaseJournalCodec.encode(snapshot, format: .routeSlice)) == 2)
    }

    @Test("every other format refuses a v6 journal by its version, before interpreting it",
          arguments: [LeaseJournalFormat.preM2RouteSlice, .normal, .v4Prototype])
    func otherReadersRefuseVersionSix(format: LeaseJournalFormat) throws {
        let data = try LeaseJournalCodec.encode(engineSnapshot([dnsEngine(0)]), format: .routeSlice)
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try LeaseJournalCodec.decode(data, format: format) }
    }

    @Test("other formats refuse to write guard records, and resolvers outside v4 and v6",
          arguments: [LeaseJournalFormat.preM2RouteSlice, .normal, .v4Prototype])
    func otherWritersRefuse(format: LeaseJournalFormat) {
        #expect(throws: LeaseJournalError.invalidContents) {
            try LeaseJournalCodec.encode(engineSnapshot([dnsEngine(0, resolvers: nil)]), format: format)
        }
    }

    @Test("guards appear only in v6, and a v6 file must carry a resolver or guard member", arguments: [3, 5])
    func guardsOnlyInVersionSix(version: Int) {
        for value in ["null", "[]", "[\(guardMember)]"] {
            let data = Data(journal(version: version, network: "{\"protectionRoutes\":[],\"guards\":\(value)}").utf8)
            #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(data, format: .routeSlice) }
        }
        let bare = Data(journal(version: 6, network: "{\"protectionRoutes\":[]}").utf8)
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(bare, format: .routeSlice) }
        let none = Data(journal(version: 6, network: nil).utf8)
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.decode(none, format: .routeSlice) }
    }

    @Test("a guard is a canonical IPv4 /31 on a valid loopback index, at most three per engine, unique across the journal")
    func guardValidation() throws {
        let invalid: [[LeaseJournalSnapshot.Guard]] = [
            [.init(prefix: "192.0.2.52/32", loopbackIndex: 1, phase: .applied)],
            [.init(prefix: "192.0.2.53/31", loopbackIndex: 1, phase: .applied)],
            [.init(prefix: "2001:db8::/127", loopbackIndex: 1, phase: .applied)],
            [.init(prefix: "192.0.2.52/31", loopbackIndex: 0, phase: .applied)],
            [.init(prefix: "192.0.2.52/31", loopbackIndex: 70_000, phase: .applied)],
            ["192.0.2.52/31", "192.0.2.54/31", "192.0.2.56/31", "192.0.2.58/31"].map { .init(prefix: $0, loopbackIndex: 1, phase: .intent) },
            [.init(prefix: "192.0.2.52/31", loopbackIndex: 1, phase: .applied), .init(prefix: "192.0.2.52/31", loopbackIndex: 1, phase: .intent)],
        ]
        for guards in invalid {
            #expect(throws: LeaseJournalError.invalidContents) {
                try LeaseJournalCodec.encode(engineSnapshot([dnsEngine(0, guards: guards)]), format: .routeSlice)
            }
        }
        let shared = engineSnapshot([dnsEngine(0, resolvers: nil), dnsEngine(1, resolvers: nil)])
        #expect(throws: LeaseJournalError.invalidContents) { try LeaseJournalCodec.encode(shared, format: .routeSlice) }
        for phase in [GuardRecord.Phase.intent, .applied, .removing] {
            let one = engineSnapshot([dnsEngine(0, guards: [.init(prefix: "198.51.100.52/31", loopbackIndex: 1, phase: phase)])])
            #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(one, format: .routeSlice), format: .routeSlice) == one)
        }
    }

    @Test("v6 holds one resolver per engine; the v4 prototype keeps two")
    func oneResolverInVersionSix() throws {
        let two: [LeaseJournalSnapshot.Resolver] = ["a1", "b2"].map {
            .init(token: String(repeating: $0, count: 16), digest: String(repeating: "0f", count: 32), phase: .published)
        }
        #expect(throws: LeaseJournalError.invalidContents) {
            try LeaseJournalCodec.encode(engineSnapshot([dnsEngine(0, resolvers: two)]), format: .routeSlice)
        }
    }

    @Test("unknown guard keys are refused")
    func unknownGuardKeys() {
        let member = "{\"extra\":1,\"loopbackIndex\":1,\"phase\":\"applied\",\"prefix\":\"192.0.2.52/31\"}"
        let data = Data(journal(version: 6, network: "{\"guards\":[\(member)],\"protectionRoutes\":[]}").utf8)
        #expect(throws: (any Error).self) { try LeaseJournalCodec.decode(data, format: .routeSlice) }
    }
}

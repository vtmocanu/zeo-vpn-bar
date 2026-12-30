import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Journal schema v2: the engine record, the quarantine list, the v1
// migration and the range and uniqueness rules. Values are synthetic.

private let attemptOne = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001")!
private let attemptTwo = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000002")!

private func engineJSON(
    attempt: AttemptID = attemptOne,
    unit: Int = 256,
    uid: Int = 34_000,
    gid: Int = 34_000,
    process: (Int, Int, Int)? = nil,
    extra: String = ""
) -> String {
    var fields = [
        "\"attemptID\":\"\(attempt.rawValue)\"",
        "\"engineGID\":\(gid)",
        "\"engineUID\":\(uid)",
        "\"interfaceUnit\":\(unit)",
    ]
    if let process {
        fields.append("\"processID\":\(process.0)")
        fields.append("\"processStartMicroseconds\":\(process.2)")
        fields.append("\"processStartSeconds\":\(process.1)")
    }
    if !extra.isEmpty { fields.append(extra) }
    return "{\(fields.joined(separator: ","))}"
}

private func journal(
    version: Int = 2,
    engines: [String?],
    quarantine: String? = nil
) -> String {
    let leases = engines.enumerated().map { index, engine in
        let engineMember = engine.map { ",\"engine\":\($0)" } ?? ""
        return "{\"createOperationID\":\"\(operationID(index + 1).rawValue)\",\"leaseID\":\"\(syntheticLeaseID(index + 1).rawValue)\","
            + "\"phase\":\"active\",\"profileID\":\"\(profileA.rawValue)\"\(engineMember)}"
    }
    let quarantineMember = quarantine.map { ",\"quarantinedIdentities\":\($0)" } ?? ""
    return "{\"leases\":[\(leases.joined(separator: ","))],\"mode\":\"active\",\"schemaVersion\":\(version),\"tombstones\":[]\(quarantineMember)}"
}

private func decode(_ text: String) throws -> LeaseJournalSnapshot {
    try LeaseJournalCodec.decode(Data(text.utf8))
}

@Suite("Helper: lease journal schema v2")
struct LeaseJournalVersionTwoTests {
    @Test
    func aVersionOneJournalIsReadAsVersionTwo() throws {
        let snapshot = try decode(journal(version: 1, engines: [nil]))
        #expect(snapshot.schemaVersion == LeaseJournalSnapshot.currentSchemaVersion)
        #expect(snapshot.leases.first?.engine == nil)
        #expect(snapshot.quarantinedIdentities.isEmpty)
    }

    @Test
    func aVersionOneJournalCarryingAVersionTwoKeyIsInvalid() {
        #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: 1, engines: [engineJSON()])) }
        #expect(throws: LeaseJournalError.invalidContents) { try decode(journal(version: 1, engines: [nil], quarantine: "[]")) }
    }

    @Test
    func aFutureVersionIsUnsupported() {
        // One past every version this build reads (a route-slice build reads v6).
        let future = (LeaseJournalSnapshot.readableSchemaVersions.max() ?? 0) + 1
        #expect(throws: LeaseJournalError.unsupportedSchemaVersion) { try decode(journal(version: future, engines: [nil])) }
    }

    @Test
    func engineRecordsRoundTripInBothPhases() throws {
        let snapshot = try decode(journal(
            engines: [engineJSON(), engineJSON(attempt: attemptTwo, unit: 1_023, uid: 34_127, gid: 34_127, process: (4_242, 1_700_000_000, 999_999))],
            quarantine: "[34001]"
        ))
        let intentOnly = try #require(snapshot.leases[0].engine)
        #expect(intentOnly.process == nil)
        let launched = try #require(snapshot.leases[1].engine)
        #expect(launched.process == EngineProcessIdentity(processID: 4_242, startSeconds: 1_700_000_000, startMicroseconds: 999_999))
        #expect(snapshot.quarantinedIdentities == [34_001])
        #expect(try LeaseJournalCodec.decode(LeaseJournalCodec.encode(snapshot)) == snapshot)
    }

    @Test(arguments: [
        ("unit below the range", journal(engines: [engineJSON(unit: 255)])),
        ("unit above the range", journal(engines: [engineJSON(unit: 1_024)])),
        ("UID below the range", journal(engines: [engineJSON(uid: 33_999)])),
        ("UID above the range", journal(engines: [engineJSON(uid: 34_128)])),
        ("GID outside the range", journal(engines: [engineJSON(gid: 20)])),
        ("a desktop user's UID", journal(engines: [engineJSON(uid: 501, gid: 20)])),
        ("root", journal(engines: [engineJSON(uid: 0, gid: 0)])),
        ("partial phase two", journal(engines: [engineJSON(extra: "\"processID\":4242")])),
        ("process ID 1", journal(engines: [engineJSON(process: (1, 10, 0))])),
        ("microseconds out of range", journal(engines: [engineJSON(process: (4_242, 10, 1_000_000))])),
        ("shared unit", journal(engines: [engineJSON(), engineJSON(attempt: attemptTwo, uid: 34_001, gid: 34_001)])),
        ("shared UID", journal(engines: [engineJSON(), engineJSON(attempt: attemptTwo, unit: 257, gid: 34_001)])),
        ("shared GID", journal(engines: [engineJSON(), engineJSON(attempt: attemptTwo, unit: 257, uid: 34_001)])),
        ("shared process ID", journal(engines: [
            engineJSON(process: (4_242, 10, 0)),
            engineJSON(attempt: attemptTwo, unit: 257, uid: 34_001, gid: 34_001, process: (4_242, 11, 0)),
        ])),
        ("quarantine outside the range", journal(engines: [nil], quarantine: "[501]")),
        ("quarantine repeated", journal(engines: [nil], quarantine: "[34001,34001]")),
        ("quarantine held by an engine", journal(engines: [engineJSON()], quarantine: "[34000]")),
    ])
    func invalidEngineStateIsRefused(label: String, text: String) {
        #expect(throws: LeaseJournalError.invalidContents, "\(label)") { try decode(text) }
    }

    @Test
    func aMalformedEngineIsMalformed() {
        #expect(throws: LeaseJournalError.malformed) { try decode(journal(engines: ["{\"attemptID\":\"not-a-uuid\"}"])) }
    }

    /// A v1 journal loads, and the coordinator's next write stores v2 with the
    /// same leases.
    @Test
    func theCoordinatorMigratesOnItsNextWrite() throws {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue)
        try sandbox.writeJournal(journal(version: 1, engines: [nil]))
        let coordinator = sandbox.coordinator()
        #expect(coordinator.currentHealth().mode == .active)
        _ = try createLease(coordinator, profileB, operationID(50))
        let bytes = try #require(sandbox.journalBytes())
        let stored = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        // Engine-free, so v2 in every build (a route-slice build writes v3 only
        // while an engine record exists).
        #expect(stored["schemaVersion"] as? Int == 2)
        #expect(try journalSnapshot(sandbox).leases.map(\.leaseID).contains(syntheticLeaseID(1)))
    }

    /// Without engine support (the unavailable seams) a journaled engine
    /// found at startup is still cleared, and its UID, which nothing could
    /// sweep, stays quarantined with the earlier quarantine.
    @Test
    func startupFailsClosedWithoutEngineSupport() throws {
        let sandbox = try LeaseStoreSandbox()
        try sandbox.prepareRoot()
        try sandbox.makePrivateDirectory(sandbox.leasesPath + "/" + syntheticLeaseID(1).rawValue)
        try sandbox.writeJournal(journal(engines: [engineJSON(process: (4_242, 10, 0))], quarantine: "[34005]"))
        let coordinator = sandbox.coordinator()
        let after = try journalSnapshot(sandbox)
        #if ZEOVPN_ROUTE_SLICE
        // Route-slice builds cannot prove the interface gone without engine
        // support, so the record is kept and the helper stays quiescing.
        #expect(coordinator.currentHealth().mode == .quiescing)
        #expect(after.leases.first?.engine != nil)
        #expect(Set(after.quarantinedIdentities) == [34_005])
        #else
        #expect(coordinator.currentHealth().mode == .active)
        #expect(after.leases.first?.engine == nil)
        #expect(Set(after.quarantinedIdentities) == [34_000, 34_005])
        #endif
    }
}

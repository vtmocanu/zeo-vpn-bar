import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikeRecordTests {
    private func record(
        capture: NetworkSpikeCaptureCounts = try! .init(),
        caseID: NetworkSpikeCase = .serverSilent, method: NetworkSpikeMethod = .getaddrinfo,
        disposition: NetworkSpikeDisposition = .observed, observation: NetworkSpikeObservation = .timeout
    ) throws -> NetworkSpikeRecord {
        try NetworkSpikeRecord(caseID: caseID, method: method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: .init("25G229"),
            elapsedMilliseconds: 100, capture: capture)
    }

    @Test("all fixed cases map onto exactly the twelve spike measurements")
    func measurementCoverage() {
        #expect(Set(NetworkSpikeCase.allCases.map(\.measurement)) == Set(NetworkSpikeMeasurement.allCases))
        #expect(NetworkSpikeCase.helperKill.measurement == .interfaceRoutePurge)
        #expect(NetworkSpikeCase.udpTruncation.measurement == .unreachableServers)
        #expect(NetworkSpikeMeasurement.allCases.count == 17 && NetworkSpikeMeasurement.resolverConfinement.rawValue == 9 && NetworkSpikeMeasurement.guardReplacement.rawValue == 14)
        #expect(NetworkSpikeMeasurement.publicationMarker.rawValue == 15 && NetworkSpikeCase.publicationMarker2.measurement == .publicationMarker)
        #expect(NetworkSpikeMeasurement.configuredBoundary.rawValue == 16 && NetworkSpikeCase.configuredBoundary2.measurement == .configuredBoundary)
        #expect(NetworkSpikeMeasurement.readinessBoundary.rawValue == 17 && NetworkSpikeCase.readinessBoundary5.measurement == .readinessBoundary)
        // Measurement 17 covers every system API; measurement 16 stays on getaddrinfo.
        #expect(NetworkSpikeBatch.readinessBoundary.cases.allSatisfy { NetworkSpikePlan.methods(for: $0) == [.getaddrinfo, .dscacheutil, .multiResolver] })
        #expect(NetworkSpikeBatch.configuredBoundary.cases.allSatisfy { NetworkSpikePlan.methods(for: $0) == [.getaddrinfo] })
        #expect(NetworkSpikeMeasurement.guardCoexistence.rawValue == 13 && NetworkSpikeCase.guardCoexistence.measurement == .guardCoexistence)
        #expect(NetworkSpikeMeasurement.workingTCP.rawValue == 11 && NetworkSpikeCase.tcpWorking.measurement == .workingTCP)
        #expect(NetworkSpikeMeasurement.guardTCP.rawValue == 12 && NetworkSpikeCase.guardTCPStream.measurement == .guardTCP)
        #expect(NetworkSpikeMeasurement.guardConfinement.rawValue == 10 && NetworkSpikeCase.guardTunnelDetached.measurement == .guardConfinement)
        #expect(NetworkSpikeCase.scopedReplacementHandover.measurement == .resolverConfinement)
    }

    @Test("physical TCP, pcap drops and interface changes independently invalidate an observation")
    func captureInvalidation() throws {
        for counts in [try NetworkSpikeCaptureCounts(physicalTCPSYNs: 1),
                       try .init(droppedPackets: 1), try .init(interfaceSetChanged: true)] {
            #expect(try record(capture: counts).disposition == .inconclusive)
        }
        let ownedSYN = try record(capture: .init(ownedTunnelTCPSYNs: 1), caseID: .udpTruncation, observation: .tcpAttempt)
        #expect(ownedSYN.disposition == .observed)
        let matchedUDP = try record(capture: .init(matchedPhysicalUDPQueries: 1))
        #expect(matchedUDP.disposition == .observed)
        #expect(matchedUDP.capture.matchedPhysicalUDPQueries == 1)
        // A recognised UDP query is retained as a count even when capture
        // quality invalidates a negative or complete-case conclusion.
        let mixed = try record(capture: .init(matchedPhysicalUDPQueries: 1, droppedPackets: 1))
        #expect(mixed.disposition == .inconclusive)
        #expect(mixed.capture.matchedPhysicalUDPQueries == 1)
    }

    @Test("round trip preserves the API and emits only the fixed report schema")
    func sanitizedRoundTrip() throws {
        let value = try record(method: .bindBypass)
        let encoded = try JSONEncoder().encode(value)
        #expect(try JSONDecoder().decode(NetworkSpikeRecord.self, from: encoded) == value)
        let object = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        #expect(Set(object.keys) == Set(["schemaVersion", "caseID", "measurement", "method", "confidence",
            "disposition", "observation", "macOSBuild", "elapsedMilliseconds", "capture", "fixture", "variant", "resolverBaselineChanged"]))
        let counts = try #require(object["capture"] as? [String: Any])
        #expect(Set(counts.keys) == Set(["matchedPhysicalUDPQueries", "matchedElsewherePhysicalUDPQueries", "controlPhysicalUDPQueries", "otherPhysicalUDPQueries", "physicalTCPSYNs", "ownedTunnelTCPSYNs",
            "droppedPackets", "uninspectablePackets", "interfaceSetChanged"]))
        #expect(object["method"] as? String == "bindBypass")
        #expect(object["caseID"] as? String == "serverSilent")
    }

    @Test("build strings accept OS builds and refuse payload text", arguments: [
        "host.test", "25G229\n", "25G229 host.test", "25g229", "1234A1", "1A1234567", "", "25G229/host.test",
    ])
    func unsafeBuild(_ value: String) {
        #expect(throws: NetworkSpikeValidationError.build) { try NetworkSpikeBuild(value) }
    }

    @Test("decode validates schema, case mapping, bounds, enums and build text")
    func decodingCannotBypassValidation() throws {
        let encoded = try JSONEncoder().encode(record())
        let original = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        for (key, replacement) in [
            ("schemaVersion", 2 as Any), ("measurement", 8 as Any),
            ("elapsedMilliseconds", 600_001 as Any), ("macOSBuild", "host.test" as Any),
            ("method", "arbitrary-description" as Any), ("caseID", "arbitrary-description" as Any),
        ] {
            var changed = original
            changed[key] = replacement
            let bytes = try JSONSerialization.data(withJSONObject: changed)
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeRecord.self, from: bytes) }
        }
        var changed = original
        var capture = try #require(changed["capture"] as? [String: Any])
        capture["physicalTCPSYNs"] = 1_000_001
        changed["capture"] = capture
        let bytes = try JSONSerialization.data(withJSONObject: changed)
        #expect(throws: NetworkSpikeValidationError.count) { try JSONDecoder().decode(NetworkSpikeRecord.self, from: bytes) }
        capture["physicalTCPSYNs"] = 1
        changed["capture"] = capture
        let invalidQuality = try JSONSerialization.data(withJSONObject: changed)
        #expect(try JSONDecoder().decode(NetworkSpikeRecord.self, from: invalidQuality).disposition == .inconclusive)
    }

    @Test("skipped disruptive phases stay not run and cannot claim an answer")
    func notRun() throws {
        let skipped = try record(capture: .init(physicalTCPSYNs: 1), caseID: .dnsOnlyOffline,
            disposition: .notRun, observation: .userSkipped)
        #expect(skipped.disposition == .notRun)
        #expect(throws: NetworkSpikeValidationError.notRunObservation) {
            try record(disposition: .notRun, observation: .positiveAnswer)
        }
    }
}

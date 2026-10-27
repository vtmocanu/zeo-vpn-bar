import Darwin
import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikeWorkerFailureTests {
    private func manifest() throws -> NetworkSpikeManifest {
        let digest = try NetworkSpikeDigest(String(repeating: "a", count: 64))
        return try .init(nonce: .init(hex: "0123456789abcdef"), baseline: .init(
            markedRoutes: digest, defaultRoutes: digest, primaryIdentity: digest,
            physicalInterfaces: digest, ownedStoreKeyCount: 0))
    }

    @Test("bounded worker failure round-trips; unknown IDs and invalid errno are rejected")
    func framing() throws {
        let failure = NetworkSpikeWorkerFailure(stage: .tunnelConfigure, errorID: .tunnelSystem, errnoCode: EACCES)
        let frame = try NetworkSpikeWorkerMessage.failed(failure).frame()
        #expect(frame.encoded().count < 512)
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .failed(failure))
        let encoded = String(decoding: try JSONEncoder().encode(failure), as: UTF8.self)
        for invalid in [encoded.replacingOccurrences(of: "tunnelConfigure", with: "private-identity"),
                        encoded.replacingOccurrences(of: "tunnelSystem", with: "private-error"),
                        encoded.replacingOccurrences(of: "\"errnoCode\":13", with: "\"errnoCode\":999999")] {
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeWorkerFailure.self, from: Data(invalid.utf8)) }
        }
        #expect(NetworkSpikeWorkerFailure(stage: .dispatch, errorID: .posix, errnoCode: -1).errnoCode == nil)
    }

    @Test("exhausted tunnel selection has a bounded diagnostic frame")
    func tunnelSelectionFailure() throws {
        let failure = NetworkSpikeWorkerFailure(stage: .tunnelSelect, errorID: .tunnelUnitsExhausted)
        let frame = try NetworkSpikeWorkerMessage.failed(failure).frame()
        #expect(frame.encoded().count < 512)
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .failed(failure))
        let fields = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(failure)) as? [String: Any])
        #expect(Set(fields.keys) == ["stage", "errorID"])
        #expect(fields["stage"] as? String == "tunnelSelect")
        #expect(fields["errorID"] as? String == "tunnelUnitsExhausted")
    }

    @Test("failure never acknowledges an outstanding mutation or authorizes cleanup")
    func pendingIntent() throws {
        let manifest = try manifest()
        let failure = NetworkSpikeWorkerMessage.failed(.init(stage: .tunnelOpen, errorID: .unexpected))
        var state = NetworkSpikeSupervisorProtocol(manifest: manifest)
        #expect(throws: NetworkSpikeOwnershipError.transition) { try state.receive(failure, save: { _ in }) }
        _ = try state.receive(.hello(manifest.nonce), save: { _ in })
        let resource = try NetworkSpikeResource.interface(.init(kind: .tunnel, unit: 256))
        _ = try state.receive(.willMutate(sequence: 1, resource: resource), save: { _ in })
        let before = state.ledger.manifest
        var saved = false
        #expect(try state.receive(failure, save: { _ in saved = true }) == nil)
        #expect(!saved)
        #expect(state.phase == .awaitingApplied(1))
        #expect(state.ledger.manifest == before)
        var ledger = state.ledger
        var removed = false
        let results = ledger.cleanup(observe: { _ in .matches }, remove: { _ in removed = true; return true }, save: { _ in })
        #expect(!removed)
        #expect(results.count == 1)
        #expect(results.first?.outcome != .removed)
    }

    @Test("cleanup report names each kept resource by kind, prefix, phase and outcome only")
    func cleanupReport() throws {
        let tunnel = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 256, index: 7)
        let route = NetworkSpikeResource.route(try .init(prefix: .ipv6Network, interface: tunnel))
        let store = NetworkSpikeResource.store(try .init(slot: 0, entity: .dns, valueDigest: .init(String(repeating: "b", count: 64))))
        var ledger = NetworkSpikeMutationLedger(try manifest())
        for resource in [NetworkSpikeResource.interface(tunnel), route] {
            let sequence = try ledger.prepare(resource, save: { _ in })
            try ledger.applied(sequence: sequence, resource: resource, save: { _ in })
        }
        _ = try ledger.prepare(store, save: { _ in })
        let before = ledger.manifest
        let results = ledger.cleanup(observe: { $0 == route ? .unavailable : .absent }, remove: { _ in false }, save: { _ in })
        // Every resource offers an errno; only the unavailable entry may carry it.
        let report = NetworkSpikeCleanupReport(caseID: .normalDetach, method: .routingSocket, manifest: before,
                                               results: results, unavailableErrno: { _ in ENOMEM })
        #expect(report.entries.count == 3)
        let kept = try #require(report.entries.first { $0.resource == .route })
        #expect(kept.prefix == .ipv6Network && kept.phase == .applied && kept.outcome == .preservedUnavailable)
        #expect(kept.errnoCode == ENOMEM)
        #expect(report.entries.filter { $0.resource != .route }.allSatisfy { $0.errnoCode == nil })
        #expect(report.entries.first { $0.resource == .store }?.phase == .intent)
        let unbounded = NetworkSpikeCleanupReport(caseID: .normalDetach, method: .routingSocket, manifest: before,
                                                  results: results, unavailableErrno: { _ in 4_096 })
        #expect(unbounded.entries.allSatisfy { $0.errnoCode == nil })
        let fields = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(report)) as? [String: Any])
        #expect(Set(fields.keys) == ["schemaVersion", "scope", "caseID", "method", "entries"])
        #expect(fields["scope"] as? String == "cleanupResults")
        let entries = try #require(fields["entries"] as? [[String: Any]])
        let allowed: Set<String> = ["sequence", "resource", "prefix", "phase", "outcome", "errnoCode"]
        #expect(entries.allSatisfy { Set($0.keys).isSubset(of: allowed) })
    }
}

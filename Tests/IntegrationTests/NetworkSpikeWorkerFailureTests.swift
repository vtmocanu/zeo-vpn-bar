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
}

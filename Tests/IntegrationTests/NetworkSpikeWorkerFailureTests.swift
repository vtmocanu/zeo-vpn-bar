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

    private func conflictRow(_ flags: [NetworkSpikeRouteConflict.Flag] = [.up, .host, .gateway, .wascloned]) -> NetworkSpikeRouteConflict.Row {
        .init(expectedInterface: false, interfaceKindNow: .ethernet, flags: flags, otherFlagBits: false,
              gatewayFamily: .inet, gatewayIndexMatchesExpected: false)
    }

    @Test("a route refusal carries a bounded, allowlisted conflict that round-trips in the worker frame")
    func routeConflictFraming() throws {
        let rows = (0..<NetworkSpikeRouteConflict.maximumRows).map { _ in conflictRow(NetworkSpikeRouteConflict.Flag.allCases) }
        let conflict = try #require(NetworkSpikeRouteConflict(prefix: .ipv6Server, state: .changed, stage: nil, errnoCode: nil,
                                                              matchingRows: 70_000, rows: rows))
        #expect(conflict.matchingRows == UInt16.max)
        let failure = NetworkSpikeWorkerFailure(stage: .routeAdd, errorID: .routePresentBeforeAdd, routeConflict: conflict)
        let frame = try NetworkSpikeWorkerMessage.failed(failure).frame()
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .failed(failure))
        let encoded = try JSONEncoder().encode(failure)
        let object = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        let fields = try #require(object["routeConflict"] as? [String: Any])
        #expect(Set(fields.keys) == ["prefix", "state", "matchingRows", "rows"])
        let row = try #require((fields["rows"] as? [[String: Any]])?.first)
        #expect(Set(row.keys) == ["expectedInterface", "interfaceKindNow", "flags", "otherFlagBits", "gatewayFamily", "gatewayIndexMatchesExpected", "ignoredAsScopedClone"])
        // Older failures without a conflict still decode.
        let plain = NetworkSpikeWorkerFailure(stage: .routeAdd, errorID: .baseline)
        #expect(try JSONDecoder().decode(NetworkSpikeWorkerFailure.self, from: JSONEncoder().encode(plain)) == plain)
    }

    @Test("a route context reports only a positive count of ignored scoped clones and frames within bounds")
    func routeContext() throws {
        #expect(NetworkSpikeRouteContext(prefix: .secondServer, ignoredScopedClones: 0) == nil)
        let context = try #require(NetworkSpikeRouteContext(prefix: .secondServer, ignoredScopedClones: 70_000))
        #expect(context.ignoredScopedClones == UInt16.max)
        let frame = try NetworkSpikeWorkerMessage.routeContext(context).frame()
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .routeContext(context))
        let zero = String(decoding: try JSONEncoder().encode(context), as: UTF8.self)
            .replacingOccurrences(of: "\"ignoredScopedClones\":65535", with: "\"ignoredScopedClones\":0")
        #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeRouteContext.self, from: Data(zero.utf8)) }
        let record = NetworkSpikeRouteContextRecord(caseID: .nestedDomains, method: .dscacheutil, context: context)
        let object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(record)) as? [String: Any])
        #expect(Set(object.keys) == ["schemaVersion", "scope", "caseID", "method", "context"])
        #expect(object["scope"] as? String == "routeContext")
        // The supervisor accepts a context only while ready, and it changes nothing.
        var supervisor = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try supervisor.receive(.hello(supervisor.ledger.manifest.nonce), save: { _ in })
        #expect(try supervisor.receive(.routeContext(context), save: { _ in Issue.record("saved") }) == nil)
        #expect(supervisor.phase == .ready)
    }

    @Test("a server cover context frames, prints its fixed keys and changes no supervisor state")
    func serverCoverContext() throws {
        let covers = try NetworkSpikeServerCovers(complete: true, fixtureUnscoped: 0, fixtureScoped: 1, otherUnscoped: 1, otherScoped: 0,
                                                  unusable: 0, fixtureLongest: 24, otherLongest: 0)
        let context = NetworkSpikeServerCoverContext(variant: .scopedWithdrawn, point: .afterLookup, covers: covers, unscoped: .otherInterface, scoped: nil)
        let frame = try NetworkSpikeWorkerMessage.serverCoverContext(context).frame()
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .serverCoverContext(context))
        let record = NetworkSpikeServerCoverContextRecord(caseID: .trustedServerWithdrawn, method: .getaddrinfo, context: context)
        let object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(record)) as? [String: Any])
        #expect(Set(object.keys) == ["schemaVersion", "scope", "caseID", "method", "context"])
        #expect(object["scope"] as? String == "serverCoverContext")
        var supervisor = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try supervisor.receive(.hello(supervisor.ledger.manifest.nonce), save: { _ in })
        #expect(try supervisor.receive(.serverCoverContext(context), save: { _ in Issue.record("saved") }) == nil)
        #expect(supervisor.phase == .ready)
    }

    @Test("route conflicts reject excess rows, rows beyond the match count and invalid errno")
    func routeConflictBounds() throws {
        let row = conflictRow()
        #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: .changed, stage: nil, errnoCode: nil, matchingRows: 9,
                                          rows: Array(repeating: row, count: NetworkSpikeRouteConflict.maximumRows + 1)) == nil)
        #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: .changed, stage: nil, errnoCode: nil, matchingRows: 0, rows: [row]) == nil)
        #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: .unavailable, stage: .parse, errnoCode: EPROTO, matchingRows: 0, rows: [row]) == nil)
        #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: .unavailable, stage: .parse, errnoCode: EPROTO, matchingRows: 1, rows: [row]) != nil)
        for state in [NetworkSpikeRouteConflict.State.changed, .matches] {
            #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: state, stage: .dump, errnoCode: nil, matchingRows: 1, rows: [row]) == nil)
            #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: state, stage: nil, errnoCode: ENOMEM, matchingRows: 1, rows: [row]) == nil)
        }
        let changed = String(decoding: try JSONEncoder().encode(NetworkSpikeRouteConflict(prefix: .firstServer, state: .changed,
            stage: nil, errnoCode: nil, matchingRows: 1, rows: [row])), as: UTF8.self)
        for invalid in [changed.replacingOccurrences(of: "{\"", with: "{\"stage\":\"dump\",\""),
                        changed.replacingOccurrences(of: "{\"", with: "{\"errnoCode\":12,\""),
                        changed.replacingOccurrences(of: "\"changed\"", with: "\"unavailable\"").replacingOccurrences(of: "\"matchingRows\":1", with: "\"matchingRows\":0")] {
            #expect(invalid != changed)
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeRouteConflict.self, from: Data(invalid.utf8)) }
        }
        let unavailable = try #require(NetworkSpikeRouteConflict(prefix: .firstServer, state: .unavailable, stage: .dump,
                                                                 errnoCode: ENOMEM, matchingRows: 0, rows: []))
        #expect(NetworkSpikeRouteConflict(prefix: .firstServer, state: .unavailable, stage: .dump, errnoCode: 999, matchingRows: 0, rows: [])?.errnoCode == nil)
        let encoded = String(decoding: try JSONEncoder().encode(unavailable), as: UTF8.self)
        for invalid in [encoded.replacingOccurrences(of: "\"errnoCode\":\(ENOMEM)", with: "\"errnoCode\":999999"),
                        encoded.replacingOccurrences(of: "\"dump\"", with: "\"private\""),
                        encoded.replacingOccurrences(of: "firstServer", with: "203.0.113.9")] {
            #expect(invalid != encoded)
            #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeRouteConflict.self, from: Data(invalid.utf8)) }
        }
        let many = try JSONEncoder().encode(NetworkSpikeRouteConflict(prefix: .firstServer, state: .changed, stage: nil, errnoCode: nil,
                                                                       matchingRows: 4, rows: Array(repeating: row, count: 4)))
        let padded = String(decoding: many, as: UTF8.self).replacingOccurrences(of: "\"rows\":[", with: "\"rows\":[" +
            String(decoding: try JSONEncoder().encode(row), as: UTF8.self) + ",")
        #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeRouteConflict.self, from: Data(padded.utf8)) }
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

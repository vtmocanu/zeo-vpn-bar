import Foundation
import PrivilegedLaneProtocol
import Testing

/// Measurement 13 stage 2: the supervisor's live release of the /31 guard.
/// Nothing here needs root.
struct NetworkSpikeGuardReleaseTests {
    private enum SaveError: Error { case failed }
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private func digest(_ character: Character = "a") throws -> NetworkSpikeDigest { try .init(String(repeating: String(character), count: 64)) }
    private func manifest() throws -> NetworkSpikeManifest {
        try .init(nonce: nonce, baseline: .init(markedRoutes: digest(), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                                                 physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
    }
    private func pair() throws -> NetworkSpikeResource { try .guardRoute(.init(prefix: .secondServerPair, loopbackIndex: 1)) }
    private func host() throws -> NetworkSpikeResource { try .guardRoute(.init(prefix: .secondServerHost, loopbackIndex: 1)) }
    private func store() throws -> NetworkSpikeResource { try .store(.init(slot: 0, entity: .dns, valueDigest: digest())) }
    private func route() throws -> NetworkSpikeResource {
        try .route(.init(prefix: .firstNetwork, interface: .init(kind: .tunnel, unit: 256, index: 7)))
    }
    private func ledger(_ resources: [NetworkSpikeResource]) throws -> NetworkSpikeMutationLedger {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        for resource in resources {
            let sequence = try ledger.prepare(resource, save: { _ in })
            try ledger.applied(sequence: sequence, resource: resource, save: { _ in })
        }
        return ledger
    }
    private func phase(_ ledger: NetworkSpikeMutationLedger, _ sequence: UInt32) -> NetworkSpikeMutationPhase? {
        ledger.manifest.entries.first { $0.sequence == sequence }?.phase
    }

    /// A guard whose state flips to absent once the supervisor deletes it.
    private final class Kernel {
        var guardState: NetworkSpikeResourceState = .matches
        var storeState: NetworkSpikeResourceState = .absent
        var deleteSucceeds = true
        var stateAfterDelete: NetworkSpikeResourceState = .absent
        var deletes = 0
        var observedAfterIntent: ((NetworkSpikeResource) -> NetworkSpikeResourceState?)?
        func observe(_ resource: NetworkSpikeResource) -> NetworkSpikeResourceState {
            switch resource { case .guardRoute: guardState; case .store: storeState; default: .absent }
        }
        func remove(_ resource: NetworkSpikeResource) -> Bool {
            deletes += 1
            guard deleteSucceeds else { return false }
            guardState = stateAfterDelete
            return true
        }
    }

    @Test("Live release refuses the first server's pair guard; cleanup removes it only after every store key is absent")
    func firstPairOnlyThroughCleanup() throws {
        let first = try NetworkSpikeResource.guardRoute(.init(prefix: .firstServerPair, loopbackIndex: 1))
        var l = try ledger([try store(), first])
        let kernel = Kernel()
        kernel.storeState = .absent
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try l.releaseGuard(sequence: 2, resource: first, observe: kernel.observe, remove: kernel.remove, save: { _ in })
        }
        #expect(kernel.deletes == 0 && phase(l, 2) == .applied)
        // A present store key preserves it in cleanup; once absent, cleanup removes it.
        var held = try ledger([try store(), first])
        let present = held.cleanup(observe: { if case .store = $0 { return .matches }; return .matches },
                                   remove: { _ in true }, save: { _ in })
        #expect(present.last?.outcome == .preservedDependency && phase(held, 2) == .applied)
        var gone = try ledger([try store(), first])
        var live: Set<Int> = [1, 2]
        let results = gone.cleanup(observe: { resource in
            if case .store = resource { return live.contains(1) ? .matches : .absent }
            return live.contains(2) ? .matches : .absent
        }, remove: { resource in
            if case .store = resource { live.remove(1) } else { live.remove(2) }
            return true
        }, save: { _ in })
        #expect(results.map(\.outcome) == [.removed, .removed] && phase(gone, 2) == .removed)
    }

    @Test("Release writes a durable intent, deletes after an exact readback, verifies absence and saves removed")
    func released() throws {
        var l = try ledger([try route(), try pair()])
        let kernel = Kernel()
        var saved: [NetworkSpikeMutationPhase?] = []
        let result = try l.releaseGuard(sequence: 2, resource: try pair(), observe: kernel.observe, remove: kernel.remove,
                                        save: { saved.append($0.entries.first { $0.sequence == 2 }?.phase) })
        #expect(result == .released && kernel.deletes == 1)
        #expect(saved == [.removalIntent, .removed] && phase(l, 2) == .removed && phase(l, 1) == .applied)
        // A released guard is not touched again by cleanup; the route still is.
        #expect(NetworkSpikeCleanup.orderedEntries(l.manifest).map(\.sequence) == [1])
    }

    @Test("Only the exact applied pair guard entry can be released")
    func identity() throws {
        let kernel = Kernel()
        var l = try ledger([try store(), try route(), try pair()])
        for (sequence, resource) in [(UInt32(1), try store()), (2, try route()), (3, try host()), (9, try pair()), (1, try pair())] {
            #expect(throws: NetworkSpikeOwnershipError.transition) {
                _ = try l.releaseGuard(sequence: sequence, resource: resource, observe: kernel.observe, remove: kernel.remove, save: { _ in })
            }
        }
        var hostLedger = try ledger([try host()])
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            _ = try hostLedger.releaseGuard(sequence: 1, resource: try host(), observe: kernel.observe, remove: kernel.remove, save: { _ in })
        }
        // An intent that never applied cannot be released.
        var intent = NetworkSpikeMutationLedger(try manifest())
        _ = try intent.prepare(try pair(), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            _ = try intent.releaseGuard(sequence: 1, resource: try pair(), observe: kernel.observe, remove: kernel.remove, save: { _ in })
        }
        #expect(kernel.deletes == 0)
    }

    @Test("A present DNS publication or an inexact guard refuses before any intent or delete")
    func refusedBeforeIntent() throws {
        for (store, guardState, expected) in [(NetworkSpikeResourceState.matches, NetworkSpikeResourceState.matches, NetworkSpikeGuardRelease.refusedDependency),
                                              (.unavailable, .matches, .refusedDependency),
                                              (.absent, .changed, .refusedState), (.absent, .unavailable, .refusedState), (.absent, .absent, .refusedState)] {
            var l = try ledger([try self.store(), try pair()])
            let kernel = Kernel(); kernel.storeState = store; kernel.guardState = guardState
            var saves = 0
            #expect(try l.releaseGuard(sequence: 2, resource: try pair(), observe: kernel.observe, remove: kernel.remove, save: { _ in saves += 1 }) == expected)
            #expect(saves == 0 && kernel.deletes == 0 && phase(l, 2) == .applied)
        }
    }

    @Test("A dependency or readback that fails after the durable intent preserves the intent and deletes nothing")
    func preservedIntent() throws {
        for late in ["store", "guard"] {
            var l = try ledger([try store(), try pair()])
            let kernel = Kernel()
            let result = try l.releaseGuard(sequence: 2, resource: try pair(), observe: kernel.observe, remove: kernel.remove, save: { manifest in
                if manifest.entries.first(where: { $0.sequence == 2 })?.phase == .removalIntent {
                    if late == "store" { kernel.storeState = .matches } else { kernel.guardState = .changed }
                }
            })
            #expect(result == .preservedIntent && kernel.deletes == 0 && phase(l, 2) == .removalIntent)
        }
    }

    @Test("A failed save before the intent writes nothing; a failed delete or absence check keeps the intent")
    func failures() throws {
        var l = try ledger([try pair()])
        let kernel = Kernel()
        #expect(try l.releaseGuard(sequence: 1, resource: try pair(), observe: kernel.observe, remove: kernel.remove,
                                   save: { _ in throw SaveError.failed }) == .persistenceFailed)
        #expect(kernel.deletes == 0 && phase(l, 1) == .applied)

        for failure in ["delete", "stillPresent", "unreadable"] {
            var l = try ledger([try pair()])
            let kernel = Kernel()
            if failure == "delete" { kernel.deleteSucceeds = false }
            if failure == "stillPresent" { kernel.stateAfterDelete = .matches }
            if failure == "unreadable" { kernel.stateAfterDelete = .unavailable }
            #expect(try l.releaseGuard(sequence: 1, resource: try pair(), observe: kernel.observe, remove: kernel.remove, save: { _ in }) == .removalFailed)
            #expect(kernel.deletes == 1 && phase(l, 1) == .removalIntent)
        }
    }

    @Test("A failed final save after the delete is never a release, and cleanup later prunes the absent guard")
    func finalSaveFailure() throws {
        var l = try ledger([try pair()])
        let kernel = Kernel()
        let result = try l.releaseGuard(sequence: 1, resource: try pair(), observe: kernel.observe, remove: kernel.remove, save: { manifest in
            if manifest.entries.first?.phase == .removed { throw SaveError.failed }
        })
        #expect(result == .persistenceFailed && kernel.deletes == 1 && phase(l, 1) == .removalIntent)
        let outcomes = l.cleanup(observe: kernel.observe, remove: kernel.remove, save: { _ in }).map(\.outcome)
        #expect(outcomes == [.alreadyAbsent] && kernel.deletes == 1)
    }

    // MARK: - Protocol

    private func ready(authorized: Bool, kernel: Kernel?, resources: [NetworkSpikeResource] = []) throws -> NetworkSpikeSupervisorProtocol {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest(), releaseObserve: kernel.map { k in { k.observe($0) } },
                                                   releaseRemove: kernel.map { k in { k.remove($0) } })
        if authorized { state.authorizeGuardRelease() }
        _ = try state.receive(.hello(nonce), save: { _ in })
        for (index, resource) in resources.enumerated() {
            let sequence = UInt32(index + 1)
            #expect(try state.receive(.willMutate(sequence: sequence, resource: resource), save: { _ in }) == .grant(sequence: sequence))
            #expect(try state.receive(.applied(sequence: sequence, resource: resource), save: { _ in }) == .acknowledged(sequence: sequence))
        }
        return state
    }

    @Test("The supervisor releases only when the run authorized it, and acknowledges only a completed release")
    func protocolRelease() throws {
        let kernel = Kernel()
        var state = try ready(authorized: true, kernel: kernel, resources: [try route(), try pair()])
        #expect(try state.receive(.releaseGuard(sequence: 2, resource: try pair()), save: { _ in }) == .acknowledged(sequence: 2))
        #expect(state.phase == .ready && kernel.deletes == 1 && state.ledger.manifest.entries[1].phase == .removed)
        // Released once; a second request is a transition error.
        #expect(throws: NetworkSpikeOwnershipError.transition) { try state.receive(.releaseGuard(sequence: 2, resource: try pair()), save: { _ in }) }

        var unauthorized = try ready(authorized: false, kernel: Kernel(), resources: [try pair()])
        #expect(throws: NetworkSpikeOwnershipError.transition) { try unauthorized.receive(.releaseGuard(sequence: 1, resource: try pair()), save: { _ in }) }
        #expect(unauthorized.ledger.manifest.entries[0].phase == .applied)
        // The worker's own removal request stays refused even when release is authorized.
        var authorized = try ready(authorized: true, kernel: Kernel(), resources: [try pair()])
        #expect(throws: NetworkSpikeOwnershipError.transition) { try authorized.receive(.willRemove(sequence: 1, resource: try pair()), save: { _ in }) }
    }

    @Test("A refused release is answered with its result, and without root effects every release is refused")
    func protocolRefusal() throws {
        let kernel = Kernel(); kernel.deleteSucceeds = false
        var state = try ready(authorized: true, kernel: kernel, resources: [try pair()])
        #expect(try state.receive(.releaseGuard(sequence: 1, resource: try pair()), save: { _ in })
                == .releaseRefused(sequence: 1, result: .removalFailed))
        var noEffects = try ready(authorized: true, kernel: nil, resources: [try pair()])
        #expect(try noEffects.receive(.releaseGuard(sequence: 1, resource: try pair()), save: { _ in })
                == .releaseRefused(sequence: 1, result: .refusedState))
        #expect(noEffects.ledger.manifest.entries[0].phase == .applied)
        // During shutdown the worker is told to finish instead.
        var closing = try ready(authorized: true, kernel: Kernel(), resources: [try pair()])
        closing.beginShutdown()
        #expect(try closing.receive(.releaseGuard(sequence: 1, resource: try pair()), save: { _ in }) == .finish)
        #expect(closing.ledger.manifest.entries[0].phase == .applied)
    }

    @Test("An authorized case refuses every DNS publication, before and after release")
    func noPublication() throws {
        let kernel = Kernel()
        var state = try ready(authorized: true, kernel: kernel, resources: [try pair()])
        #expect(throws: NetworkSpikeOwnershipError.transition) { try state.receive(.willMutate(sequence: 2, resource: try store()), save: { _ in }) }
        _ = try state.receive(.releaseGuard(sequence: 1, resource: try pair()), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { try state.receive(.willMutate(sequence: 2, resource: try store()), save: { _ in }) }
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try state.receive(.willReplace(sequence: 2, previous: 1, resource: try store()), save: { _ in })
        }
        // Routes are still granted, and an unauthorized case may still publish.
        #expect(try state.receive(.willMutate(sequence: 2, resource: try route()), save: { _ in }) == .grant(sequence: 2))
        var ordinary = try ready(authorized: false, kernel: nil)
        #expect(try ordinary.receive(.willMutate(sequence: 1, resource: try store()), save: { _ in }) == .grant(sequence: 1))
    }

    @Test("Release frames round trip")
    func framing() throws {
        for message in [NetworkSpikeWorkerMessage.releaseGuard(sequence: 3, resource: try pair()),
                        .releaseRefused(sequence: 3, result: .persistenceFailed)] {
            #expect(try NetworkSpikeWorkerMessage.decode(LaneMessage.decode(message.frame().encoded())) == message)
        }
    }
}

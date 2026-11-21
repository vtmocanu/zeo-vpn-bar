import Foundation
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikeOwnershipTests {
    private enum SaveError: Error { case failed }
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private func digest(_ character: Character = "a") throws -> NetworkSpikeDigest { try .init(String(repeating: String(character), count: 64)) }
    private func baseline(keys: UInt32 = 0) throws -> NetworkSpikeBaseline {
        try .init(markedRoutes: digest(), defaultRoutes: digest("b"), primaryIdentity: digest("c"), physicalInterfaces: digest("d"), ownedStoreKeyCount: keys)
    }
    private func manifest(keys: UInt32 = 0) throws -> NetworkSpikeManifest { try .init(nonce: nonce, baseline: baseline(keys: keys)) }
    private func store(_ slot: UInt8 = 0) throws -> NetworkSpikeResource {
        try .store(.init(slot: slot, entity: .dns, valueDigest: digest()))
    }
    private func fake(index: UInt32 = 0) throws -> NetworkSpikeResource {
        try .interface(.init(kind: .fakeEthernet, unit: 4_096, index: index))
    }
    private func route() throws -> NetworkSpikeResource {
        try .route(.init(prefix: .firstNetwork, interface: .init(kind: .tunnel, unit: 256, index: 7)))
    }
    private func applied(_ resource: NetworkSpikeResource) throws -> NetworkSpikeMutationLedger {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        let sequence = try ledger.prepare(resource, save: { _ in })
        try ledger.applied(sequence: sequence, resource: resource, save: { _ in })
        return ledger
    }

    @Test("root worker frames round trip and refuse wrong frame kinds and invalid identities")
    func framing() throws {
        let messages: [NetworkSpikeWorkerMessage] = [.hello(nonce), .baselineRequest, .baseline(try baseline()),
            .willMutate(sequence: 1, resource: try store()), .grant(sequence: 1),
            .applied(sequence: 1, resource: try store()), .acknowledged(sequence: 1), .finish, .finished]
        for message in messages {
            #expect(try NetworkSpikeWorkerMessage.decode(LaneMessage.decode(message.frame().encoded())) == message)
        }
        #expect(throws: LaneMessageError.unknownKind) { try NetworkSpikeWorkerMessage.decode(.init(kind: .progress)) }
        #expect(throws: NetworkSpikeOwnershipError.interface) { try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: 256) }
        #expect(throws: NetworkSpikeOwnershipError.interface) { try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 255) }
        #expect(throws: NetworkSpikeOwnershipError.interface) { try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 1_024) }
        #expect(throws: NetworkSpikeOwnershipError.route) {
            try NetworkSpikeRouteIdentity(prefix: .firstServer, interface: .init(kind: .tunnel, unit: 256))
        }
        #expect(throws: NetworkSpikeOwnershipError.route) {
            try NetworkSpikeRouteIdentity(prefix: .firstServer, interface: .init(kind: .fakeEthernet, unit: 4_096, index: 7))
        }
        #expect(throws: NetworkSpikeOwnershipError.storeSlot) { try NetworkSpikeStoreIdentity(slot: 8, entity: .dns, valueDigest: digest()) }
        #expect(throws: NetworkSpikeOwnershipError.digest) { try NetworkSpikeDigest("host.test") }
    }

    @Test("tunnel identities accept production units; the allocation window lies inside them, above the old window")
    func tunnelUnitBounds() throws {
        let accepted = NetworkSpikeInterfaceIdentity.tunnelUnits, window = NetworkSpikeInterfaceIdentity.tunnelAllocationUnits
        #expect(accepted == 256...1_023)
        #expect(accepted.contains(window.lowerBound) && accepted.contains(window.upperBound))
        #expect(window.lowerBound > 383)
        for unit: UInt16 in [256, 383, 463, 767, 768, 895, 896, 1_023] {
            #expect(try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: unit, index: 7).name == "utun\(unit)")
        }
    }

    @Test("a manifest recorded under the old 256...383 window still decodes for recovery")
    func oldWindowManifest() throws {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        let old = try NetworkSpikeResource.interface(.init(kind: .tunnel, unit: 383))
        let sequence = try ledger.prepare(old, save: { _ in })
        let applied = try NetworkSpikeResource.interface(.init(kind: .tunnel, unit: 383, index: 9))
        try ledger.applied(sequence: sequence, resource: applied, save: { _ in })
        #expect(try NetworkSpikeManifest.decode(ledger.manifest.encoded()) == ledger.manifest)
    }

    @Test("no mutation grant before hello or durable intent; failed saves leave the protocol unchanged")
    func durableGrant() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        let resource = try store()
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try state.receive(.willMutate(sequence: 1, resource: resource), save: { _ in })
        }
        #expect(throws: NetworkSpikeOwnershipError.targetChanged) {
            try state.receive(.hello(.init(hex: "0000000000000000")), save: { _ in })
        }
        #expect(state.phase == .awaitingHello)
        _ = try state.receive(.hello(nonce), save: { _ in })
        #expect(throws: SaveError.failed) {
            try state.receive(.willMutate(sequence: 1, resource: resource), save: { _ in throw SaveError.failed })
        }
        #expect(state.phase == .ready && state.ledger.manifest.entries.isEmpty)
        var persisted: NetworkSpikeManifest?
        let grant = try state.receive(.willMutate(sequence: 1, resource: resource), save: { persisted = $0 })
        #expect(grant == .grant(sequence: 1))
        #expect(persisted?.entries.first?.phase == .intent)
        #expect(state.phase == .awaitingApplied(1))
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try state.receive(.willMutate(sequence: 2, resource: store(1)), save: { _ in })
        }
    }

    @Test("no applied acknowledgement until persistence; an altered store digest cannot be adopted")
    func appliedAcknowledgement() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        _ = try state.receive(.willMutate(sequence: 1, resource: store()), save: { _ in })
        #expect(throws: SaveError.failed) {
            try state.receive(.applied(sequence: 1, resource: store()), save: { _ in throw SaveError.failed })
        }
        #expect(state.phase == .awaitingApplied(1) && state.ledger.manifest.entries[0].phase == .intent)
        let changed = try NetworkSpikeResource.store(.init(slot: 0, entity: .dns, valueDigest: digest("b")))
        #expect(throws: NetworkSpikeOwnershipError.targetChanged) {
            try state.receive(.applied(sequence: 1, resource: changed), save: { _ in })
        }
        #expect(throws: NetworkSpikeOwnershipError.sequence) {
            try state.receive(.applied(sequence: 2, resource: store()), save: { _ in })
        }
        #expect(try state.receive(.applied(sequence: 1, resource: store()), save: { _ in }) == .acknowledged(sequence: 1))
        #expect(state.phase == .ready && state.ledger.manifest.entries[0].phase == .applied)
    }

    @Test("interface creation adopts only its new index and requires it for applied ownership")
    func interfaceIdentity() throws {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        let sequence = try ledger.prepare(fake(), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.targetChanged) { try ledger.applied(sequence: sequence, resource: fake(), save: { _ in }) }
        let other = try NetworkSpikeResource.interface(.init(kind: .fakeEthernet, unit: 4_097, index: 8))
        #expect(throws: NetworkSpikeOwnershipError.targetChanged) { try ledger.applied(sequence: sequence, resource: other, save: { _ in }) }
        try ledger.applied(sequence: sequence, resource: fake(index: 8), save: { _ in })
        #expect(ledger.manifest.entries[0].resource == (try fake(index: 8)))
    }

    @Test("crash before creation versus after creation preserves every ambiguous live intent")
    func uncertainIntent() throws {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        _ = try ledger.prepare(store(), save: { _ in })
        var removalCalls = 0
        let preserved = ledger.cleanup(observe: { _ in .matches }, remove: { _ in removalCalls += 1; return true }, save: { _ in })
        #expect(preserved.first?.outcome == .preservedIntent && removalCalls == 0)
        #expect(ledger.manifest.entries[0].phase == .intent)
        let absent = ledger.cleanup(observe: { _ in .absent }, remove: { _ in removalCalls += 1; return true }, save: { _ in })
        #expect(absent.first?.outcome == .alreadyAbsent && removalCalls == 0)
        #expect(ledger.manifest.entries[0].phase == .removed)
    }

    @Test("changed state and failed observation are preserved; absence permits idempotent cleanup")
    func foreignAndUnavailable() throws {
        for (observation, expected) in [(NetworkSpikeResourceState.changed, NetworkSpikeCleanupOutcome.preservedChanged),
                                        (.unavailable, .preservedUnavailable), (.absent, .alreadyAbsent)] {
            var ledger = try applied(store())
            var removalCalls = 0
            let result = ledger.cleanup(observe: { _ in observation }, remove: { _ in removalCalls += 1; return true }, save: { _ in })
            #expect(result.first?.outcome == expected && removalCalls == 0)
            if observation == .absent {
                #expect(ledger.cleanup(observe: { _ in .absent }, remove: { _ in false }, save: { _ in }).isEmpty)
            }
        }
    }

    @Test("cleanup persists removal intent before deletion and records only verified disappearance")
    func removalOrder() throws {
        var ledger = try applied(store())
        var events: [String] = []
        var current = NetworkSpikeResourceState.matches
        let result = ledger.cleanup(observe: { _ in current }, remove: { _ in
            events.append("delete"); current = .absent; return true
        }, save: { events.append($0.entries[0].phase.rawValue) })
        #expect(events == ["removalIntent", "delete", "removed"])
        #expect(result.first?.outcome == .removed)
        #expect(ledger.manifest.entries[0].phase == .removed)
    }

    @Test("failed removal-intent persistence cannot delete; failed completion cannot authorize a replacement")
    func removalCrashPoints() throws {
        var ledger = try applied(store())
        var calls = 0
        let before = ledger.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in throw SaveError.failed })
        #expect(before.first?.outcome == .persistenceFailed && calls == 0)
        #expect(ledger.manifest.entries[0].phase == .applied)
        var state = NetworkSpikeResourceState.matches
        let after = ledger.cleanup(observe: { _ in state }, remove: { _ in calls += 1; state = .absent; return true }, save: {
            if $0.entries[0].phase == .removed { throw SaveError.failed }
        })
        #expect(after.first?.outcome == .persistenceFailed && calls == 1)
        #expect(ledger.manifest.entries[0].phase == .removalIntent)
        // A replacement with equal fields is still ambiguous after this crash.
        let replacement = ledger.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in })
        #expect(replacement.first?.outcome == .preservedIntent && calls == 1)
    }

    @Test("takeover during manifest persistence is rechecked before deleting")
    func takeoverDuringSave() throws {
        var ledger = try applied(store())
        var current = NetworkSpikeResourceState.matches
        var calls = 0
        let result = ledger.cleanup(observe: { _ in current }, remove: { _ in calls += 1; return true }, save: { _ in current = .changed })
        #expect(result.first?.outcome == .removalFailed && calls == 0)
    }

    @Test("store keys precede routes and fake interfaces; live tunnel descriptors are never forcibly removed")
    func cleanupResources() throws {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        for resource in [try fake(index: 8), try route(), try store()] {
            let sequence = try ledger.prepare(resource, save: { _ in })
            try ledger.applied(sequence: sequence, resource: resource, save: { _ in })
        }
        #expect(NetworkSpikeCleanup.orderedEntries(ledger.manifest).map(\.sequence) == [3, 2, 1])
        let tunnel = try NetworkSpikeResource.interface(.init(kind: .tunnel, unit: 256, index: 7))
        var tunnelLedger = try applied(tunnel)
        var calls = 0
        let result = tunnelLedger.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in })
        #expect(result.first?.outcome == .preservedTunnelDescriptor && calls == 0)
    }

    private func guardRoute(loopback: UInt32 = 1) throws -> NetworkSpikeResource {
        try .guardRoute(.init(prefix: .secondServerPair, loopbackIndex: loopback))
    }

    @Test("a guard is a closed loopback identity that round trips and shares one kernel key whatever the index")
    func guardIdentity() throws {
        let identity = try NetworkSpikeGuardIdentity(prefix: .secondServerPair, loopbackIndex: 1)
        #expect(identity.flags == UInt32(0x8809) && identity.observedFlags == UInt32(0x18809) && identity.prefix.nativeID == 8 && identity.prefix.prefixLength == 31)
        #expect(identity.prefix.destination == "203.0.113.52" && identity.prefix.server == .secondServer)
        for index: UInt32 in [0, 65_536] {
            #expect(throws: NetworkSpikeOwnershipError.route) { try NetworkSpikeGuardIdentity(prefix: .secondServerPair, loopbackIndex: index) }
        }
        let resource = try guardRoute()
        #expect(try JSONDecoder().decode(NetworkSpikeResource.self, from: JSONEncoder().encode(resource)) == resource)
        #expect(throws: (any Error).self) {
            try JSONDecoder().decode(NetworkSpikeResource.self, from: Data(#"{"guardRoute":{"_0":{"prefix":"secondServerPair","loopbackIndex":0}}}"#.utf8))
        }
        let other = try guardRoute(loopback: 2), tunnelRoute = try route()
        #expect(resource.sameTarget(as: other) && !resource.sameTarget(as: tunnelRoute))
        var ledger = try applied(resource)
        #expect(throws: NetworkSpikeOwnershipError.duplicate) { _ = try ledger.prepare(try guardRoute(loopback: 2), save: { _ in }) }
    }

    /// Applied store, route and guard, in that order.
    private func guarded() throws -> NetworkSpikeMutationLedger {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        for resource in [try store(), try route(), try guardRoute()] {
            let sequence = try ledger.prepare(resource, save: { _ in })
            try ledger.applied(sequence: sequence, resource: resource, save: { _ in })
        }
        return ledger
    }

    @Test("the guard is removed last and only after every DNS publication is freshly observed absent")
    func guardDependency() throws {
        var ledger = try guarded()
        #expect(NetworkSpikeCleanup.orderedEntries(ledger.manifest).map(\.sequence) == [1, 2, 3])
        var live: Set<String> = ["store", "route", "guard"]
        func key(_ resource: NetworkSpikeResource) -> String {
            switch resource { case .store: "store"; case .route: "route"; case .guardRoute: "guard"; case .interface: "interface" }
        }
        var removed: [String] = []
        let results = ledger.cleanup(observe: { live.contains(key($0)) ? .matches : .absent },
                                     remove: { live.remove(key($0)); removed.append(key($0)); return true }, save: { _ in })
        #expect(results.map(\.outcome) == [.removed, .removed, .removed] && removed == ["store", "route", "guard"])
        // Each way a publication can fail to be confirmed absent preserves the guard.
        for failure in [NetworkSpikeResourceState.matches, .changed, .unavailable] {
            for removal in [true, false] {
                var ledger = try guarded()
                var guardRemoved = false
                let results = ledger.cleanup(observe: { resource in
                    if case .store = resource { return failure }
                    if case .guardRoute = resource { return guardRemoved ? .absent : .matches }
                    return .matches
                }, remove: { resource in
                    if case .guardRoute = resource { guardRemoved = true }
                    return removal
                }, save: { _ in })
                #expect(!guardRemoved && results.last?.outcome == .preservedDependency)
                #expect(ledger.manifest.entries[2].phase == .applied)
            }
        }
        // Failed persistence of the store removal leaves its key live: preserved.
        var failing = try guarded()
        var saves = 0
        var storeLive = true
        let saved = failing.cleanup(observe: { resource in
            if case .store = resource { return storeLive ? .matches : .absent }
            return .matches
        }, remove: { resource in
            if case .store = resource { storeLive = false }
            if case .guardRoute = resource { Issue.record("guard removed after failed persistence") }
            return true
        }, save: { _ in saves += 1; if saves == 1 { throw SaveError.failed } })
        #expect(saved.first?.outcome == .persistenceFailed && saved.last?.outcome == .preservedDependency)
        // A removed store entry still counts: a key that reappeared preserves the guard.
        var reappeared = try guarded()
        _ = reappeared.cleanup(observe: { resource in
            if case .guardRoute = resource { return .changed }
            if case .store = resource { return .absent }
            return .matches
        }, remove: { _ in true }, save: { _ in })
        let recheck = reappeared.cleanup(observe: { resource in
            if case .store = resource { return .matches }
            return .matches
        }, remove: { _ in Issue.record("guard removed while a recorded key is live"); return true }, save: { _ in })
        #expect(recheck.map(\.outcome) == [.preservedIntent, .preservedDependency])  // the route kept its interrupted removal
    }

    @Test("the dependency is rechecked after the guard's durable removal intent and before its delete")
    func guardDependencyRecheck() throws {
        for late in [NetworkSpikeResourceState.matches, .changed, .unavailable] {
            var ledger = try guarded()
            var storeState = NetworkSpikeResourceState.matches
            var persisted: NetworkSpikeManifest?
            var deletes = 0
            let results = ledger.cleanup(observe: { resource in
                switch resource { case .store: storeState; case .guardRoute: .matches; default: .absent }
            }, remove: { resource in
                if case .store = resource { storeState = .absent }
                if case .guardRoute = resource { deletes += 1 }
                return true
            }, save: { manifest in
                // The key reappears (or becomes unreadable) while the guard's removal intent is saved.
                if manifest.entries.last?.phase == .removalIntent, case .guardRoute = manifest.entries.last!.resource { storeState = late }
                persisted = manifest
            })
            #expect(deletes == 0 && results.last?.outcome == .preservedDependency)
            let reloaded = try NetworkSpikeManifest.decode(try #require(persisted).encoded())
            #expect(reloaded.entries.last?.phase == .removalIntent && ledger.manifest.entries.last?.phase == .removalIntent)
            var again = NetworkSpikeMutationLedger(reloaded)
            #expect(again.cleanup(observe: { _ in .matches }, remove: { _ in deletes += 1; return true }, save: { _ in }).last?.outcome == .preservedIntent)
            #expect(deletes == 0)
        }
    }

    @Test("an interrupted guard intent or removal is never adopted from flags alone")
    func guardAmbiguity() throws {
        var intent = NetworkSpikeMutationLedger(try manifest())
        _ = try intent.prepare(try guardRoute(), save: { _ in })
        var calls = 0
        #expect(intent.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in }).map(\.outcome) == [.preservedIntent])
        var removal = try applied(try guardRoute())
        try removal.prepareRemoval(sequence: 1, save: { _ in })
        let decoded = NetworkSpikeMutationLedger(try NetworkSpikeManifest.decode(removal.manifest.encoded()))
        var reloaded = decoded
        #expect(reloaded.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in }).map(\.outcome) == [.preservedIntent])
        #expect(calls == 0)
        // Absence prunes either way.
        #expect(intent.cleanup(observe: { _ in .absent }, remove: { _ in calls += 1; return true }, save: { _ in }).map(\.outcome) == [.alreadyAbsent])
        #expect(reloaded.cleanup(observe: { _ in .absent }, remove: { _ in calls += 1; return true }, save: { _ in }).map(\.outcome) == [.alreadyAbsent])
        #expect(calls == 0)
    }

    @Test("the worker cannot request removal of a guard")
    func guardWorkerRemoval() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        let resource = try guardRoute()
        #expect(try state.receive(.willMutate(sequence: 1, resource: resource), save: { _ in }) == .grant(sequence: 1))
        _ = try state.receive(.applied(sequence: 1, resource: resource), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try state.receive(.willRemove(sequence: 1, resource: resource), save: { _ in })
        }
        #expect(state.phase == .ready && state.ledger.manifest.entries[0].phase == .applied)
    }

    @Test("manifest bounds and decoding enforce sequence, phase, schema and identity validation")
    func manifestValidation() throws {
        var ledger = NetworkSpikeMutationLedger(try manifest())
        _ = try ledger.prepare(fake(), save: { _ in })
        let bytes = try ledger.manifest.encoded()
        #expect(try NetworkSpikeManifest.decode(bytes) == ledger.manifest)
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try NetworkSpikeManifest.decode(Data(repeating: 0, count: 65_537)) }
        var object = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        object["schemaVersion"] = 2
        #expect(throws: NetworkSpikeOwnershipError.schema) { try NetworkSpikeManifest.decode(JSONSerialization.data(withJSONObject: object)) }
        object["schemaVersion"] = 1
        var entries = try #require(object["entries"] as? [[String: Any]])
        entries[0]["phase"] = "applied"; object["entries"] = entries
        #expect(throws: NetworkSpikeOwnershipError.transition) { try NetworkSpikeManifest.decode(JSONSerialization.data(withJSONObject: object)) }
        entries[0]["phase"] = "intent"; entries[0]["sequence"] = 2; object["entries"] = entries
        #expect(throws: NetworkSpikeOwnershipError.sequence) { try NetworkSpikeManifest.decode(JSONSerialization.data(withJSONObject: object)) }
        var full = NetworkSpikeMutationLedger(try manifest())
        for unit in UInt16(256)...383 { _ = try full.prepare(.interface(.init(kind: .tunnel, unit: unit)), save: { _ in }) }
        #expect(try full.manifest.encoded().count < NetworkSpikeManifest.maximumBytes)
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try full.prepare(store(), save: { _ in }) }
    }

    @Test("preexisting keys prevent mutation; active targets cannot be duplicated, removed targets can be reused")
    func collisions() throws {
        var occupied = NetworkSpikeMutationLedger(try manifest(keys: 1))
        #expect(throws: NetworkSpikeOwnershipError.baseline) { try occupied.prepare(store(), save: { _ in }) }
        var ledger = NetworkSpikeMutationLedger(try manifest())
        let sequence = try ledger.prepare(store(), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.duplicate) { try ledger.prepare(store(), save: { _ in }) }
        #expect(throws: NetworkSpikeOwnershipError.transition) { try ledger.removed(sequence: sequence, state: .changed, save: { _ in }) }
        try ledger.removed(sequence: sequence, state: .absent, save: { _ in })
        #expect(try ledger.prepare(store(), save: { _ in }) == 2)
        #expect(try NetworkSpikeStoreIdentity(slot: 0, entity: .dns, valueDigest: digest()).key(nonce: nonce)
            == "State:/Network/Service/io.github.vtmocanu.zeo-vpn-bar.spike.n0123456789abcdef.0/DNS")
    }

    @Test("pending store replacements hide the old digest from cleanup until an outcome is durable")
    func replacementIntent() throws {
        var ledger = try applied(store())
        let changed = try NetworkSpikeResource.store(.init(slot: 0, entity: .dns, valueDigest: digest("b")))
        let sequence = try ledger.prepareReplacement(previous: 1, resource: changed, save: { _ in })
        #expect(sequence == 2 && ledger.manifest.entries[0].phase == .applied)
        #expect(NetworkSpikeCleanup.orderedEntries(ledger.manifest).map(\.sequence) == [2])
        var calls = 0
        let results = ledger.cleanup(observe: { _ in .matches }, remove: { _ in calls += 1; return true }, save: { _ in })
        #expect(results.count == 1 && results[0].outcome == .preservedIntent && calls == 0)
        #expect(throws: SaveError.failed) { try ledger.applied(sequence: 2, resource: changed, save: { _ in throw SaveError.failed }) }
        #expect(ledger.manifest.entries[1].phase == .intent)
        try ledger.applied(sequence: 2, resource: changed, save: { _ in })
        #expect(ledger.manifest.entries[0].phase == .superseded && ledger.manifest.entries[1].phase == .applied)
        #expect(try NetworkSpikeManifest.decode(ledger.manifest.encoded()) == ledger.manifest)
        try ledger.removed(sequence: 2, state: .absent, save: { _ in })
        #expect(try ledger.prepare(store(), save: { _ in }) == 3)
    }

    @Test("owned interface configuration requires exact applied identity and persistence before permission")
    func configureIdentity() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        _ = try state.receive(.willMutate(sequence: 1, resource: fake()), save: { _ in })
        _ = try state.receive(.applied(sequence: 1, resource: fake(index: 8)), save: { _ in })
        #expect(throws: SaveError.failed) {
            try state.receive(.willConfigure(sequence: 1, resource: fake(index: 8)), save: { _ in throw SaveError.failed })
        }
        #expect(state.phase == .ready)
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            try state.receive(.willConfigure(sequence: 1, resource: fake(index: 9)), save: { _ in })
        }
        #expect(try state.receive(.willConfigure(sequence: 1, resource: fake(index: 8)), save: { _ in }) == .grant(sequence: 1))
        #expect(state.phase == .awaitingConfigured(1))
        #expect(try state.receive(.configured(sequence: 1, resource: fake(index: 8)), save: { _ in }) == .acknowledged(sequence: 1))
        #expect(state.phase == .ready)
    }

    @Test("shutdown refuses every new intent without saving or granting")
    func shutdownPermission() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        state.beginShutdown()
        var saves = 0
        let resource = try store()
        for message in [NetworkSpikeWorkerMessage.willMutate(sequence: 1, resource: resource),
                        .willReplace(sequence: 1, previous: 1, resource: resource),
                        .willRemove(sequence: 1, resource: resource), .willConfigure(sequence: 1, resource: resource)] {
            #expect(try state.receive(message, save: { _ in saves += 1 }) == .finish)
        }
        #expect(saves == 0 && state.ledger.manifest.entries.isEmpty && state.phase == .ready)
        #expect(try state.receive(.finished, save: { _ in saves += 1 }) == nil)
    }

    @Test("live removal permission requires durable intent and exact identity; failed persistence cannot grant")
    func removalPermission() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        let resource = try store()
        _ = try state.receive(.willMutate(sequence: 1, resource: resource), save: { _ in })
        _ = try state.receive(.applied(sequence: 1, resource: resource), save: { _ in })
        #expect(throws: SaveError.failed) {
            try state.receive(.willRemove(sequence: 1, resource: resource), save: { _ in throw SaveError.failed })
        }
        #expect(state.phase == .ready && state.ledger.manifest.entries[0].phase == .applied)
        #expect(throws: NetworkSpikeOwnershipError.targetChanged) {
            try state.receive(.willRemove(sequence: 1, resource: fake(index: 8)), save: { _ in })
        }
        var persisted: NetworkSpikeManifest?
        #expect(try state.receive(.willRemove(sequence: 1, resource: resource), save: { persisted = $0 }) == .grant(sequence: 1))
        #expect(persisted?.entries[0].phase == .removalIntent && state.phase == .awaitingRemoval(1))
        #expect(throws: SaveError.failed) {
            try state.receive(.removed(sequence: 1, resource: resource), save: { _ in throw SaveError.failed })
        }
        #expect(state.phase == .awaitingRemoval(1))
        #expect(try state.receive(.removed(sequence: 1, resource: resource), save: { _ in }) == .acknowledged(sequence: 1))
        #expect(state.phase == .ready && state.ledger.manifest.entries[0].phase == .removed)
    }

    @Test("pairing requires two applied fake-interface identities and acknowledges only after the parent operation")
    func pairPermission() throws {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        _ = try state.receive(.hello(nonce), save: { _ in })
        let first = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: 4_096, index: 8)
        let second = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: 4_097, index: 9)
        for (sequence, identity) in [(UInt32(1), first), (2, second)] {
            _ = try state.receive(.willMutate(sequence: sequence, resource: .interface(identity)), save: { _ in })
            _ = try state.receive(.applied(sequence: sequence, resource: .interface(identity)), save: { _ in })
        }
        var saves = 0
        let request = NetworkSpikeWorkerMessage.pair(firstSequence: 1, secondSequence: 2, first: first, second: second)
        #expect(try NetworkSpikeWorkerMessage.decode(request.frame()) == request)
        #expect(try state.receive(request, save: { _ in saves += 1 }) == nil)
        #expect(saves == 2 && state.phase == .awaitingPair)
        #expect(try state.receive(.paired, save: { _ in }) == .paired)
        #expect(state.phase == .ready)
    }

    @Test("store values express only owned DNS and minimal tunnel IPv4 entities")
    func storeValues() throws {
        let configuration = try NetworkSpikeDNSConfiguration(match: .nested, search: .empty)
        let dns = configuration.dictionary(nonce: nonce)
        #expect(dns["SupplementalMatchDomains"] as? [String] == ["lab.n0123456789abcdef.a.test"])
        #expect(dns["SearchDomains"] as? [String] == [])
        #expect(dns["ServerAddresses"] as? [String] == ["198.51.100.53"])
        #expect(dns["InterfaceName"] == nil && dns["Router"] == nil && dns["OverridePrimary"] == nil)
        let empty = try NetworkSpikeDNSConfiguration(match: .emptyDefault, order: 1).dictionary(nonce: nonce)
        #expect(empty["SupplementalMatchDomains"] as? [String] == [""])
        let omitted = try NetworkSpikeDNSConfiguration(match: .omitted, order: 1).dictionary(nonce: nonce)
        #expect(omitted["SupplementalMatchDomains"] == nil)
        let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 256, index: 7)
        let ipv4 = try NetworkSpikeStoreValue.ipv4(interface: interface, host: .first).dictionary(nonce: nonce)
        #expect(Set(ipv4.keys) == Set(["InterfaceName", "Addresses", "SubnetMasks"]))
        #expect(ipv4["Addresses"] as? [String] == ["192.0.2.10"])
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try NetworkSpikeDNSConfiguration(order: 0) }
        #expect(throws: NetworkSpikeOwnershipError.bounds) {
            try NetworkSpikeDNSConfiguration(interface: .init(kind: .fakeEthernet, unit: 4_096, index: 8))
        }
    }

    @Test("a trusted entry names the service of the exact key it is written under")
    func trustedService() throws {
        let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        let trusted = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, interface: interface, productShape: true, confirmedService: true)
        func json(_ value: [String: Any]) throws -> String {
            String(decoding: try JSONSerialization.data(withJSONObject: value, options: .sortedKeys), as: UTF8.self)
        }
        #expect(try json(NetworkSpikeStoreValue.dns(trusted).dictionary(nonce: nonce, slot: 0))
            == #"{"ConfirmedServiceID":"io.github.vtmocanu.zeo-vpn-bar.spike.n0123456789abcdef.0","InterfaceName":"utun800","ServerAddresses":["203.0.113.53"],"SupplementalMatchDomains":["n0123456789abcdef.a.test"],"SupplementalMatchOrders":[100000]}"#)
        let other = try NetworkSpikeNonce(hex: "1122334455667788")
        for slot in UInt8(0)..<8 {
            for owner in [nonce, other] {
                let value = try NetworkSpikeStoreValue.dns(trusted).dictionary(nonce: owner, slot: slot)
                let service = try #require(value["ConfirmedServiceID"] as? String)
                let key = try NetworkSpikeStoreIdentity(slot: slot, entity: .dns, valueDigest: digest()).key(nonce: owner)
                // The ID is exactly the key's service component, so configd's
                // trust comparison matches this key and no other slot or nonce.
                #expect(key == "State:/Network/Service/" + service + "/DNS")
                #expect(service == NetworkSpikeStoreIdentity.serviceID(nonce: owner, slot: slot))
                for mismatch in UInt8(0)..<8 where mismatch != slot {
                    #expect(service != NetworkSpikeStoreIdentity.serviceID(nonce: owner, slot: mismatch))
                }
                #expect(service != NetworkSpikeStoreIdentity.serviceID(nonce: owner == nonce ? other : nonce, slot: slot))
            }
        }
        #expect(NetworkSpikeStoreIdentity.prefix(nonce: nonce) == "State:/Network/Service/io.github.vtmocanu.zeo-vpn-bar.spike.n0123456789abcdef.")
        // A trusted value needs the key's slot and is never written without one.
        #expect(throws: NetworkSpikeOwnershipError.storeSlot) { try NetworkSpikeStoreValue.dns(trusted).dictionary(nonce: nonce) }
        #expect(throws: NetworkSpikeOwnershipError.storeSlot) { try NetworkSpikeStoreValue.dns(trusted).dictionary(nonce: nonce, slot: 8) }
        // Only the scoped product shape can opt in.
        for invalid in [{ try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, productShape: true, confirmedService: true) },
                        { try NetworkSpikeDNSConfiguration(interface: interface, confirmedService: true) }] {
            #expect(throws: NetworkSpikeOwnershipError.bounds) { try invalid() }
        }
    }

    @Test("confinement entries are exactly the product shape; historical defaults are unchanged")
    func productShape() throws {
        let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        func json(_ value: [String: Any]) throws -> String {
            String(decoding: try JSONSerialization.data(withJSONObject: value, options: .sortedKeys), as: UTF8.self)
        }
        let scoped = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv4, interface: interface, productShape: true)
        #expect(try json(scoped.dictionary(nonce: nonce)) == #"{"InterfaceName":"utun800","ServerAddresses":["203.0.113.53"],"SupplementalMatchDomains":["n0123456789abcdef.a.test"],"SupplementalMatchOrders":[100000]}"#)
        let unscoped = try NetworkSpikeDNSConfiguration(server: .second, family: .ipv6, productShape: true)
        #expect(try json(unscoped.dictionary(nonce: nonce)) == #"{"ServerAddresses":["2001:db8::54"],"SupplementalMatchDomains":["n0123456789abcdef.a.test"],"SupplementalMatchOrders":[100000]}"#)
        for invalid in [{ try NetworkSpikeDNSConfiguration(match: .nested, productShape: true) },
                        { try NetworkSpikeDNSConfiguration(search: .empty, productShape: true) }] {
            #expect(throws: NetworkSpikeOwnershipError.bounds) { try invalid() }
        }
        // The product shape never carries the trusted-service field, with or without a slot.
        #expect(try NetworkSpikeStoreValue.dns(scoped).dictionary(nonce: nonce, slot: 3)["ConfirmedServiceID"] == nil)
        // Pinned so the opt-in cannot drift the earlier measurements' values.
        #expect(try json(NetworkSpikeDNSConfiguration().dictionary(nonce: nonce)) == #"{"SearchOrder":20000,"ServerAddresses":["198.51.100.53"],"SupplementalMatchDomains":["n0123456789abcdef.a.test"],"SupplementalMatchOrders":[20000]}"#)
        #expect(try json(NetworkSpikeDNSConfiguration(interface: interface).dictionary(nonce: nonce)) == #"{"InterfaceName":"utun800","SearchOrder":20000,"ServerAddresses":["198.51.100.53"],"SupplementalMatchDomains":["n0123456789abcdef.a.test"],"SupplementalMatchOrders":[20000]}"#)
    }
}

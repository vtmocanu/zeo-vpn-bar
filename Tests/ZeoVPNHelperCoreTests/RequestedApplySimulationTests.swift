import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: offline whole-batch apply simulation")
struct RequestedApplySimulationTests {
    typealias Model = RequestedApplySimulation

    @Test
    func completeBatchAppliesInDependencyOrderAndCleanupReversesIt() throws {
        let intent = try fixture()
        #expect(intent.operations.map(\.kind) == [.protection, .tunnel, .resolver])
        var world = Model.World()
        let result = try apply(intent, world: &world)
        #expect(result.committed && result.handle.originalCause == nil)
        #expect(result.events == [.begin] + intent.operations.map { .created($0.kind, $0.key) } + [.committed])
        let cleanup = try clean(result.handle, world: &world)
        let removed = cleanup.events.compactMap { if case .removed(let key) = $0 { key } else { nil } }
        #expect(removed == intent.operations.reversed().map(\.key))
        #expect(world.resources.isEmpty && cleanup.handle.pendingKeys.isEmpty)
        let repeated = try clean(cleanup.handle, world: &world)
        #expect(repeated.events.isEmpty && repeated.handle.pendingKeys.isEmpty)
    }

    @Test(arguments: [0, 1, 2])
    func everyWriteBoundaryFailureRestoresBaseline(index: Int) throws {
        let intent = try fixture()
        var world = try foreignWorld()
        let baseline = world.resources
        var faults = Model.Faults()
        faults.failBeforeOperation = index
        let result = try apply(intent, world: &world, faults: faults)
        #expect(!result.committed && result.handle.originalCause == .operationFailed(index))
        #expect(result.handle.pendingKeys.isEmpty && result.cleanupError == nil)
        #expect(world.resources == baseline && !result.events.contains(.committed))
    }

    @Test(arguments: [false, true])
    func beginAndCommitFailuresNeverReportApplied(commit: Bool) throws {
        var world = try foreignWorld()
        let baseline = world.resources
        var faults = Model.Faults()
        faults.failBegin = !commit
        faults.failCommit = commit
        let result = try apply(fixture(), world: &world, faults: faults)
        #expect(!result.committed && result.handle.originalCause == (commit ? .commitFailed : .beginFailed))
        #expect(world.resources == baseline && result.handle.pendingKeys.isEmpty)
    }

    @Test(arguments: 0...3)
    func cancellationAtEveryBoundaryRollsBackAndRefusesLateWork(point: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.cancelBeforeOperation = point
        let result = try apply(intent, world: &world, faults: faults)
        #expect(!result.committed && result.handle.originalCause == .cancelled)
        #expect(world.resources.isEmpty && result.handle.pendingKeys.isEmpty)
        #expect(throws: Model.Failure.closedAttempt) { try apply(intent, world: &world) }
    }

    @Test
    func knownForeignProtectionIsVerifiedWithoutAcquiringOwnership() throws {
        let intent = try fixture(reuseForeign: true)
        let verify = try #require(intent.operations.first)
        #expect(verify.kind == .verifyForeignProtection)
        var world = Model.World(resources: [verify.key: verify.value])
        let baseline = world.resources
        let result = try apply(intent, world: &world)
        #expect(result.committed && result.events.contains(.verifiedForeign(verify.key)))
        #expect(!result.handle.pendingKeys.contains(verify.key))
        let cleanup = try clean(result.handle, world: &world)
        #expect(world.resources == baseline && !cleanup.events.contains(.removed(verify.key)))
        var missing = Model.World()
        let failure = try apply(try fixture(reuseForeign: true), world: &missing)
        #expect(!failure.committed && failure.handle.originalCause == .missingForeignProtection(verify.key))
        #expect(missing.resources.isEmpty)
    }

    @Test
    func freshProtectionCollisionAndMarkedForeignRowsNeverGrantReceipts() throws {
        let intent = try fixture()
        let protection = intent.operations[0]
        let foreign = changed(protection.value)
        var world = Model.World(resources: [protection.key: foreign])
        let baseline = world.resources
        let result = try apply(intent, world: &world)
        #expect(result.committed && result.events.contains(.reusedForeign(protection.key)))
        #expect(!result.handle.pendingKeys.contains(protection.key))
        let cleanup = try clean(result.handle, world: &world)
        #expect(world.resources == baseline && cleanup.handle.pendingKeys.isEmpty)
    }

    @Test(arguments: [1, 2])
    func tunnelOrResolverCollisionAbortsWithoutTouchingForeignState(index: Int) throws {
        let intent = try fixture()
        let operation = intent.operations[index]
        var world = Model.World(resources: [operation.key: operation.value])
        let baseline = world.resources
        let result = try apply(intent, world: &world)
        #expect(!result.committed && result.handle.originalCause == .collision(operation.key))
        #expect(world.resources == baseline && result.handle.pendingKeys.isEmpty)
    }

    @Test(arguments: [0, 1, 2])
    func unacknowledgedWritesAreNeverDeletedOrClaimed(index: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.loseAcknowledgement = index
        let result = try apply(intent, world: &world, faults: faults)
        #expect(!result.committed && result.handle.originalCause == .ambiguousWrite(index))
        #expect(world.resources[intent.operations[index].key] == intent.operations[index].value)
        #expect(result.preservedForeign.contains(intent.operations[index].key))
        #expect(!result.events.contains(.removed(intent.operations[index].key)))
        if index == 1 {
            #expect(result.events.contains(.protectionBlocked(intent.operations[0].key)))
            #expect(world.resources[intent.operations[0].key] != nil)
            world.resources.removeValue(forKey: intent.operations[1].key)
            let retry = try clean(result.handle, world: &world)
            #expect(world.resources.isEmpty && retry.handle.pendingKeys.isEmpty)
            #expect(retry.handle.originalCause == .ambiguousWrite(index))
        }
    }

    @Test(arguments: [0, 1, 2])
    func cleanupFailureKeepsSafeResidualAndSupportsOneIdempotentRetry(index: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        let result = try apply(intent, world: &world)
        var faults = Model.Faults()
        faults.failRemovals = [intent.operations[index].key]
        let failed = try clean(result.handle, world: &world, faults: faults)
        #expect(failed.error == .cleanupFailed(intent.operations[index].key))
        #expect(failed.handle.pendingKeys.count == index + 1)
        if index >= 1 { #expect(world.resources[intent.operations[0].key] != nil) }
        let retry = try clean(failed.handle, world: &world)
        #expect(world.resources.isEmpty && retry.handle.pendingKeys.isEmpty)
        #expect(retry.handle.originalCause == failed.error)
        #expect(try clean(retry.handle, world: &world).events.isEmpty)
    }

    @Test
    func rollbackErrorDoesNotReplaceOriginalFailureOrAllowCommit() throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.failBeforeOperation = 2
        faults.failRemovals = [intent.operations[1].key]
        let result = try apply(intent, world: &world, faults: faults)
        #expect(!result.committed && !result.events.contains(.committed))
        #expect(result.handle.originalCause == .operationFailed(2))
        #expect(result.cleanupError == .cleanupFailed(intent.operations[1].key))
        #expect(world.resources[intent.operations[0].key] != nil)
        let retry = try clean(result.handle, world: &world)
        #expect(retry.handle.originalCause == .operationFailed(2) && world.resources.isEmpty)
    }

    @Test(arguments: [0, 1, 2])
    func changedFieldsObservedBeforeRemovalArePreserved(index: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        let result = try apply(intent, world: &world)
        let operation = intent.operations[index]
        let replacement = changed(operation.value)
        var faults = Model.Faults()
        faults.replaceBeforeRead = [operation.key: replacement]
        let cleanup = try clean(result.handle, world: &world, faults: faults)
        #expect(world.resources[operation.key] == replacement)
        #expect(cleanup.preservedForeign.contains(operation.key))
        #expect(!cleanup.events.contains(.removed(operation.key)))
        if index == 1 {
            #expect(world.resources[intent.operations[0].key] != nil)
            #expect(cleanup.events.contains(.protectionBlocked(intent.operations[0].key)))
        }
    }

    @Test(arguments: [0, 1, 2])
    func identicalForeignReplacementIsAnExplicitlyUndetectableLimitation(index: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        let result = try apply(intent, world: &world)
        // Another writer replaces it with exactly the observable same value.
        // There is no OS generation token, so the fresh read cannot distinguish it.
        world.resources[intent.operations[index].key] = intent.operations[index].value
        let cleanup = try clean(result.handle, world: &world)
        #expect(cleanup.events.contains(.removed(intent.operations[index].key)))
        #expect(world.resources.isEmpty)
    }

    @Test(arguments: [0, 1, 2])
    func replacementAfterTheReadDemonstratesTheDocumentedDeleteRace(index: Int) throws {
        let intent = try fixture()
        var world = Model.World()
        let result = try apply(intent, world: &world)
        var faults = Model.Faults()
        faults.replaceAfterRead = [intent.operations[index].key: changed(intent.operations[index].value)]
        let cleanup = try clean(result.handle, world: &world, faults: faults)
        #expect(cleanup.events.contains(.removed(intent.operations[index].key)))
        #expect(world.resources.isEmpty)
    }

    @Test
    func alreadyAbsentAtDeleteCountsAsSuccess() throws {
        let intent = try fixture()
        var world = Model.World()
        let result = try apply(intent, world: &world)
        var faults = Model.Faults()
        faults.disappearAfterRead = Set(intent.operations.map(\.key))
        let cleanup = try clean(result.handle, world: &world, faults: faults)
        #expect(cleanup.error == nil && cleanup.handle.pendingKeys.isEmpty && world.resources.isEmpty)
        #expect(cleanup.events.filter { if case .absent = $0 { true } else { false } }.count == 3)
    }

    @Test
    func rollbackAllowanceIsReservedRatherThanRechargedFromRawInput() throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.failCommit = true
        // Three operation rows plus the resolver's server/domain members.
        let result = try Model.apply(intent, world: &world, faults: faults, inputLimit: 5, actionLimit: 26)
        #expect(!result.committed && result.handle.pendingKeys.isEmpty && world.resources.isEmpty)
    }

    @Test
    func invalidInputOrderAndBudgetsFailBeforeAnyEffect() throws {
        let intent = try fixture()
        var world = Model.World()
        #expect(throws: Model.Failure.inputLimitExceeded) {
            try Model.apply(intent, world: &world, inputLimit: 0, actionLimit: 100)
        }
        #expect(world.resources.isEmpty)
        #expect(throws: Model.Failure.actionLimitExceeded) {
            try Model.apply(intent, world: &world, inputLimit: 100, actionLimit: 25)
        }
        let reversed = Model.Intent(attemptID: AttemptID(), operations: Array(intent.operations.reversed()))
        #expect(throws: Model.Failure.invalidPlan) { try apply(reversed, world: &world) }
        let duplicates = Model.Intent(attemptID: AttemptID(), operations: intent.operations + [intent.operations[2]])
        #expect(throws: Model.Failure.invalidPlan) { try apply(duplicates, world: &world) }
        #expect(world.resources.isEmpty)
        #expect(try apply(intent, world: &world).committed)
    }

    @Test
    func twoProfilesShareOneProtectionAndWholeBatchCleanupRemovesItLast() throws {
        let pair = try composition()
        let secondID = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-000000000002"))
        let first = RequestedNetworkComposition.Request(leaseID: pair.1, interfaceIndex: 501,
            families: .init(ipv4: true, ipv6: false), includes: [try prefix("203.0.113.0/24")], excludes: [],
            servers: [try address("203.0.113.53")], domains: [try domain("a.test")], searchDomains: [])
        let second = RequestedNetworkComposition.Request(leaseID: secondID, interfaceIndex: 502,
            families: .init(ipv4: true, ipv6: false), includes: [try prefix("198.51.100.0/24")], excludes: [],
            servers: [try address("198.51.100.53")], domains: [try domain("b.test")], searchDomains: [])
        let network = ProtectedRouteModel.Snapshot(routes: [try .init(id: 1, prefix: prefix("0.0.0.0/0"),
            nextHop: .interface, interfaceIndex: 7, onLink: true)], helperOwnedRouteIDs: [], helperTunnelInterfaces: [501, 502],
            gateways: [try .init(leaseID: pair.1, address: address("203.0.113.9")),
                       try .init(leaseID: secondID, address: address("203.0.113.9"))], systemResolvers: [])
        let result = try RequestedNetworkComposition.compose([first, second], context: .init(network: network,
            localNetworks: [], tunnelHosts: []), inputLimit: 1_000, operationLimit: 100_000)
        #expect(result.plan.protections.count == 1 && result.plan.protections[0].references == [pair.1, secondID])
        let intent = try Model.intent(from: result, attemptID: AttemptID(), interfaces: [pair.1: 501, secondID: 502], inputLimit: 1_000)
        #expect(intent.operations.filter { $0.kind == .protection }.count == 1)
        var world = Model.World()
        let applied = try apply(intent, world: &world)
        #expect(throws: Model.Failure.closedAttempt) { try apply(intent, world: &world) }
        let removed = try clean(applied.handle, world: &world)
        #expect(removed.events.last == .removed(intent.operations[0].key))
        #expect(world.resources.isEmpty)
    }

    @Test
    func mixedUnownedResolverAndChangedTunnelStayBoundedAcrossRetries() throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.loseAcknowledgement = 2
        faults.replaceBeforeRead = [intent.operations[1].key: changed(intent.operations[1].value)]
        let result = try apply(intent, world: &world, faults: faults)
        #expect(result.handle.pendingKeys.count == 3)
        let unchanged = try clean(result.handle, world: &world)
        #expect(unchanged.handle.pendingKeys.count == 3 && unchanged.handle.originalCause == .ambiguousWrite(2))
        world.resources.removeValue(forKey: intent.operations[1].key)
        world.resources.removeValue(forKey: intent.operations[2].key)
        let resolved = try clean(unchanged.handle, world: &world)
        #expect(world.resources.isEmpty && resolved.handle.pendingKeys.isEmpty)
        #expect(resolved.handle.originalCause == .ambiguousWrite(2))
    }

    @Test
    func invalidCancellationScriptDoesNotConsumeTheAttempt() throws {
        let intent = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.cancelBeforeOperation = intent.operations.count + 1
        #expect(throws: Model.Failure.invalidScript) { try apply(intent, world: &world, faults: faults) }
        #expect(world.resources.isEmpty)
        #expect(try apply(intent, world: &world).committed)
    }

    @Test
    func residualProtectionCannotBeBorrowedByAnotherAttempt() throws {
        let first = try fixture()
        let second = try fixture()
        var world = Model.World()
        let firstResult = try apply(first, world: &world)
        var faults = Model.Faults()
        faults.failRemovals = [first.operations[0].key]
        let residual = try clean(firstResult.handle, world: &world, faults: faults)
        let before = world.resources
        #expect(throws: Model.Failure.claimedResource(first.operations[0].key)) {
            try apply(second, world: &world)
        }
        #expect(world.resources == before)
        let finished = try clean(residual.handle, world: &world)
        #expect(finished.handle.pendingKeys.isEmpty)
        #expect(try apply(second, world: &world).committed)
    }

    @Test
    func staleReceiptHandleCannotDeleteANewerAttemptsIdenticalResources() throws {
        let first = try fixture()
        let second = try fixture()
        var world = Model.World()
        let stale = try apply(first, world: &world).handle
        #expect(try clean(stale, world: &world).handle.pendingKeys.isEmpty)
        let live = try apply(second, world: &world)
        let before = world.resources
        let replay = try clean(stale, world: &world)
        #expect(world.resources == before && replay.handle.pendingKeys.isEmpty)
        #expect(!replay.events.contains { if case .removed = $0 { true } else { false } })
        #expect(replay.events.filter { if case .noLongerClaimed = $0 { true } else { false } }.count == 3)
        #expect(try clean(live.handle, world: &world).handle.pendingKeys.isEmpty)
        #expect(world.resources.isEmpty)
    }

    @Test
    func staleUncertainHandleCannotRetainOrDeleteAnotherAttemptsClaim() throws {
        let first = try fixture()
        let second = try fixture()
        var world = Model.World()
        var faults = Model.Faults()
        faults.loseAcknowledgement = 0
        let stale = try apply(first, world: &world, faults: faults).handle
        world.resources.removeValue(forKey: first.operations[0].key)
        #expect(try clean(stale, world: &world).handle.pendingKeys.isEmpty)
        let live = try apply(second, world: &world)
        let before = world.resources
        let replay = try clean(stale, world: &world)
        #expect(world.resources == before && replay.handle.pendingKeys.isEmpty)
        #expect(replay.events == [.noLongerClaimed(first.operations[0].key)])
        #expect(try clean(live.handle, world: &world).handle.pendingKeys.isEmpty)
    }

    @Test
    func partialCompositionAndMissingInterfacesCannotProduceIntents() throws {
        let pair = try composition()
        let failed = RequestedNetworkComposition.Result(plan: pair.0.plan,
            failure: .init(leaseID: pair.1, requestIndex: 0, reason: .operationLimitExceeded), notEvaluatedFrom: nil)
        #expect(throws: Model.Failure.invalidPlan) {
            try Model.intent(from: failed, attemptID: AttemptID(), interfaces: [pair.1: 501], inputLimit: 100)
        }
        #expect(throws: Model.Failure.invalidPlan) {
            try Model.intent(from: pair.0, attemptID: AttemptID(), interfaces: [:], inputLimit: 100)
        }
    }

    private func composition(reuseForeign: Bool = false) throws -> (RequestedNetworkComposition.Result, LeaseID) {
        let id = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-000000000001"))
        let request = RequestedNetworkComposition.Request(leaseID: id, interfaceIndex: 501,
            families: .init(ipv4: true, ipv6: false), includes: [try prefix("203.0.113.0/24")], excludes: [],
            servers: [try address("203.0.113.53")], domains: [try domain("work.test")], searchDomains: [])
        var rows = [try ProtectedRouteModel.Route(id: 1, prefix: prefix("0.0.0.0/0"), nextHop: .interface,
            interfaceIndex: 7, onLink: true)]
        if reuseForeign {
            rows.append(try .init(id: 2, prefix: prefix("203.0.113.9/32"), nextHop: .interface,
                interfaceIndex: 7, onLink: true, hasProtocolMarker: true))
        }
        let context = RequestedNetworkComposition.Context(network: .init(routes: rows, helperOwnedRouteIDs: [],
            helperTunnelInterfaces: [501], gateways: [.init(leaseID: id, address: try address("203.0.113.9"))],
            systemResolvers: []), localNetworks: [], tunnelHosts: [])
        return (try RequestedNetworkComposition.compose([request], context: context, inputLimit: 100, operationLimit: 10_000), id)
    }

    private func fixture(reuseForeign: Bool = false) throws -> Model.Intent {
        let pair = try composition(reuseForeign: reuseForeign)
        return try Model.intent(from: pair.0, attemptID: AttemptID(), interfaces: [pair.1: 501], inputLimit: 100)
    }

    private func apply(_ intent: Model.Intent, world: inout Model.World, faults: Model.Faults = .init()) throws -> Model.Outcome {
        try Model.apply(intent, world: &world, faults: faults, inputLimit: 1_000, actionLimit: 10_000)
    }

    private func clean(_ handle: Model.Handle, world: inout Model.World, faults: Model.Faults = .init()) throws -> Model.Cleanup {
        try Model.cleanup(handle, world: &world, faults: faults, inputLimit: 1_000, actionLimit: 10_000)
    }

    private func foreignWorld() throws -> Model.World {
        let prefix = try prefix("198.51.100.0/24")
        return Model.World(resources: [.route(prefix, scope: nil): .route(.init(prefix: prefix, nextHop: .interface,
            interfaceIndex: 8, scope: nil, onLink: true, marked: true))])
    }

    private func changed(_ value: Model.Value) -> Model.Value {
        switch value {
        case .route(let route):
            return .route(.init(prefix: route.prefix, nextHop: route.nextHop, interfaceIndex: route.interfaceIndex + 1,
                scope: route.scope, onLink: route.onLink, marked: route.marked))
        case .resolver(let dns):
            return .resolver(.init(servers: dns.servers, domains: dns.domains,
                searchDomains: [DNSDomain(rawValue: "changed.test")!]))
        }
    }

    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
    private func domain(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }
}

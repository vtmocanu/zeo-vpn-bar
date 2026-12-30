import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Two live connections to one helper: neither may clean up what the other
// uses, and either may clean up what a gone connection left behind.

private let first = EngineConnectionToken(uid: 501)
private let second = EngineConnectionToken(uid: 502)

private func begin(_ coordinator: LeaseCoordinator, _ connection: EngineConnectionToken) -> ResponseBody {
    send(coordinator, .lifecycleBeginUnregister, beginPayload(), connection: connection)
}

private func cancel(_ coordinator: LeaseCoordinator, _ connection: EngineConnectionToken) -> ResponseBody {
    send(coordinator, .lifecycleCancelUnregister, cancelPayload(), connection: connection)
}

private func create(_ coordinator: LeaseCoordinator, _ profile: ProfileID, _ n: Int, _ connection: EngineConnectionToken) -> ResponseBody {
    send(coordinator, .leaseCreate, createPayload(profile, operationID(n)), connection: connection)
}

private func recover(_ coordinator: LeaseCoordinator, _ profile: ProfileID, _ n: Int, _ connection: EngineConnectionToken) -> ResponseBody {
    send(coordinator, .leaseRecover, recoverPayload(profile, operationID(n)), connection: connection)
}

/// Runs what a test sets once, from inside a seam.
private final class OneShotHook: @unchecked Sendable {
    private let lock = NSLock()
    private var body: (() -> Void)?
    private var ran = false

    var hasRun: Bool { lock.withLock { ran } }

    func set(_ body: @escaping () -> Void) {
        lock.withLock { self.body = body }
    }

    func run() {
        let next = lock.withLock {
            defer { body = nil }
            if body != nil { ran = true }
            return body
        }
        next?()
    }
}

private func outcome(_ body: ResponseBody) throws -> BeginUnregisterOutcome {
    try ResultPayloadDecoders.decodeBeginUnregister(try successResult(body)).outcome
}

@Suite("Helper: leases belong to a live connection")
struct LeaseOwnershipTests {
    @Test
    func anotherConnectionCannotRecoverALeaseUntilItsOwnerEnds() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        _ = try successResult(create(coordinator, profileA, 1, first))
        let before = sandbox.treeSnapshot()

        // Retryable: the app keeps the cleanup owed and does not store it as
        // permanently failed.
        guard case .failure(let refusal) = recover(coordinator, profileA, 1, second) else {
            Issue.record("recovered another connection's lease")
            return
        }
        #expect(refusal.code == .internalFailure)
        #expect(refusal.retryable)
        #expect(sandbox.treeSnapshot() == before)

        coordinator.connectionEnded(first)
        #expect(try recoverOutcome(recover(coordinator, profileA, 1, second)) == .removed)
    }

    /// The create failed and so did taking its record back: the record stays,
    /// and its creator is still connected.
    @Test
    func aLeaseLeftByAFailedCreateKeepsItsOwner() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        sandbox.fileSystem.inject(.makeDirectory)
        sandbox.fileSystem.inject(.rename, skip: 1)
        #expect(errorCode(create(coordinator, profileA, 1, first)) == .internalFailure)
        #expect(coordinator.currentHealth().activeLeaseCount == 1, "control: the record stayed")

        #expect(errorCode(recover(coordinator, profileA, 1, second)) == .internalFailure)
        #expect(errorCode(begin(coordinator, second)) == .conflict)
        coordinator.connectionEnded(first)
        #expect(try outcome(begin(coordinator, second)) == .complete)
    }

    @Test
    func theOwnerRecoversItsOwnLease() throws {
        let sandbox = try LeaseStoreSandbox()
        defer { withExtendedLifetime(sandbox) {} }
        let coordinator = sandbox.coordinator()
        _ = try successResult(create(coordinator, profileA, 1, first))
        #expect(try recoverOutcome(recover(coordinator, profileA, 1, first)) == .removed)
    }

    @Test("an unregister is refused and changes nothing, also for a connection with its own lease", arguments: [false, true])
    func anotherConnectionCannotBeginAnUnregister(ownsOne: Bool) throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        _ = try successResult(create(coordinator, profileA, 1, first))
        if ownsOne { _ = try successResult(create(coordinator, profileB, 2, second)) }
        let before = sandbox.treeSnapshot()

        #expect(errorCode(begin(coordinator, second)) == .conflict)
        #expect(sandbox.treeSnapshot() == before)
        #expect(coordinator.currentHealth().mode == .active)

        coordinator.connectionEnded(first)
        #expect(try outcome(begin(coordinator, second)) == .complete)
        #expect(sandbox.leaseDirectoryNames().isEmpty)
    }

    @Test
    func aRestoredLeaseHasNoOwner() throws {
        let sandbox = try LeaseStoreSandbox()
        _ = try successResult(create(sandbox.coordinator(), profileA, 1, first))
        #expect(try recoverOutcome(recover(sandbox.coordinator(), profileA, 1, second)) == .removed)
    }

    @Test
    func theEndOfOneConnectionKeepsTheOthersLeases() throws {
        let sandbox = try LeaseStoreSandbox()
        defer { withExtendedLifetime(sandbox) {} }
        let coordinator = sandbox.coordinator()
        _ = try successResult(create(coordinator, profileA, 1, first))
        _ = try successResult(create(coordinator, profileB, 2, second))
        coordinator.connectionEnded(second)
        #expect(errorCode(recover(coordinator, profileA, 1, second)) == .internalFailure)
        #expect(errorCode(begin(coordinator, second)) == .conflict)
    }
}

@Suite("Helper: a finished unregister belongs to a live connection")
struct UnregisterOwnershipTests {
    @Test
    func onlyTheOwnerReopensTheHelperAfterACompleteUnregister() throws {
        let sandbox = try LeaseStoreSandbox()
        defer { withExtendedLifetime(sandbox) {} }
        let coordinator = sandbox.coordinator()
        #expect(try outcome(begin(coordinator, first)) == .complete)

        #expect(errorCode(cancel(coordinator, second)) == .conflict)
        #expect(errorCode(begin(coordinator, second)) == .conflict)
        #expect(coordinator.currentHealth().mode == .quiescing)
        #expect(errorCode(create(coordinator, profileA, 1, second)) == .quiescing)

        _ = try successResult(cancel(coordinator, first))
        _ = try successResult(create(coordinator, profileA, 2, second))
        // The earlier unregister protects nothing any more.
        #expect(errorCode(begin(coordinator, first)) == .conflict)
    }

    @Test
    func theEndOfTheOwnerLetsOthersReopenTheHelper() throws {
        let sandbox = try LeaseStoreSandbox()
        defer { withExtendedLifetime(sandbox) {} }
        let coordinator = sandbox.coordinator()
        #expect(try outcome(begin(coordinator, first)) == .complete)
        coordinator.connectionEnded(first)
        _ = try successResult(cancel(coordinator, second))
        #expect(coordinator.currentHealth().mode == .active)
    }

    /// Nothing is about to be unregistered then, so nobody is locked out.
    @Test
    func aPartialUnregisterHasNoOwner() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        _ = try successResult(create(coordinator, profileA, 1, first))
        sandbox.fileSystem.inject(.removeDirectory)
        #expect(try outcome(begin(coordinator, first)) == .partial)
        _ = try successResult(cancel(coordinator, second))
        #expect(coordinator.currentHealth().mode == .active)
    }

    /// The owner's own later begin that fails to save gives the ownership up.
    @Test
    func aFailedLaterBeginHasNoOwner() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        #expect(try outcome(begin(coordinator, first)) == .complete)
        sandbox.fileSystem.inject(.rename)
        #expect(errorCode(begin(coordinator, first)) == .internalFailure)
        _ = try successResult(cancel(coordinator, second))
    }

    /// A cancel that cannot be saved leaves the helper paused and owned.
    @Test
    func aFailedCancelKeepsTheOwner() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        #expect(try outcome(begin(coordinator, first)) == .complete)
        sandbox.fileSystem.inject(.rename)
        #expect(errorCode(cancel(coordinator, first)) == .internalFailure)
        #expect(errorCode(cancel(coordinator, second)) == .conflict)
    }
}

@Suite("Helper: starting an engine moves the lease")
struct EngineLeaseOwnershipTests {
    /// The lease's creator ended; the start over a new connection protects it.
    @Test
    func aStartOverANewConnectionProtectsTheLease() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        fixture.coordinator.connectionEnded(fixtureConnection)
        guard case .success = try fixture.start(lease, profileA, attempt(1), connection: second) else {
            Issue.record("start refused")
            return
        }
        #expect(await fixture.launchedRunner() != nil)
        #expect(errorCode(recover(fixture.coordinator, profileA, 1, first)) == .internalFailure)
        #expect(errorCode(begin(fixture.coordinator, first)) == .conflict)
        #expect(fixture.supervisor.hasActiveEngines)
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == nil)
    }

    /// The old connection's end arrives after the start over the new one.
    @Test
    func aLateEndOfTheOldConnectionKeepsTheNewOwner() throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        guard case .success = try fixture.start(lease, profileA, attempt(1), connection: second) else {
            Issue.record("start refused")
            return
        }
        fixture.supervisor.stopEngines(startedBy: fixtureConnection)
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(errorCode(begin(fixture.coordinator, first)) == .conflict)
        #expect(fixture.exitReason(lease, profileA, attempt(1)) == nil)
    }

    @Test
    func aRefusedStartKeepsTheOwner() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        _ = try await fixture.startUp(lease, profileA, attempt(1))
        #expect(failureCode(try fixture.start(lease, profileA, attempt(2), connection: second)) == .conflict)
        #expect(errorCode(recover(fixture.coordinator, profileA, 1, second)) == .internalFailure)
        #expect(errorCode(begin(fixture.coordinator, second)) == .conflict)
        #expect(fixture.state(lease, profileA, attempt(1)) == .up)
    }

    /// The engine's own connection ended but the engine is still stopping:
    /// another connection's cleanup must be able to proceed.
    @Test
    func aStoppingEngineOfAGoneConnectionCanBeCleanedUp() async throws {
        // The test ends the runner; the kill must not come first.
        let fixture = try EngineFixture(stopTimeout: .seconds(600))
        let lease = try fixture.lease(profileA, 1)
        let runner = try await fixture.startUp(lease, profileA, attempt(1))
        runner.obeysStop = false
        fixture.supervisor.stopEngines(startedBy: fixtureConnection)
        fixture.coordinator.connectionEnded(fixtureConnection)
        #expect(try outcome(begin(fixture.coordinator, second)) == .partial)
        runner.end(.exited(0))
        #expect(await eventually { !fixture.supervisor.hasActiveEngines })
        #expect(try outcome(begin(fixture.coordinator, second)) == .complete)
    }

    /// An unregister that begins after the engine is registered and before the
    /// lease is claimed: the start is refused, launches nothing and leaves
    /// nothing behind. With `saves` false the unregister pauses the helper but
    /// stops no engine, so only the start itself can stop this one.
    @Test("an unregister that wins against a start", arguments: [true, false])
    func aStartWhoseClaimIsRefusedLeavesNothingBehind(saves: Bool) async throws {
        let hook = OneShotHook()
        let fixture = try EngineFixture(configure: { $0.leaseClaimProbe = { hook.run() } })
        let lease = try fixture.lease(profileA, 1)
        hook.set {
            if !saves { fixture.sandbox.fileSystem.inject(.rename) }
            let answer = begin(fixture.coordinator, fixtureConnection)
            if saves {
                #expect((try? outcome(answer)) == .partial, "the lease is still active")
            } else {
                #expect(errorCode(answer) == .internalFailure)
            }
        }
        // Reached only by an engine nobody stopped: it would end with
        // `runnerUntrusted` instead.
        fixture.harness.staging.lock.withLock { fixture.harness.staging.failure = true }
        #if ZEOVPN_ROUTE_SLICE
        let slice = true
        #else
        let slice = false
        #endif
        #expect(failureCode(fixture.supervisor.start(
            try startRequest(lease, profile: profileA, attempt: attempt(1)), connection: second, routeSlice: slice
        )) == .quiescing)
        #expect(hook.hasRun, "control")
        #expect(await eventually { !fixture.supervisor.hasActiveEngines })
        #expect(fixture.harness.processes.launches.isEmpty)
        #expect(try fixture.journalEngine(lease) == nil)
        let status = lease.capabilityBytes.withUnsafeBytes {
            fixture.supervisor.status(profileID: profileA, leaseID: lease.leaseID, attemptID: attempt(1),
                                      capability: $0, routeSliceSession: true)
        }
        guard case .success(let ended) = status else {
            Issue.record("no status")
            return
        }
        #expect(ended.exitReason == .helperStopped)
        // The lease still belongs to its creator.
        #expect(errorCode(recover(fixture.coordinator, profileA, 1, second)) == .internalFailure)

        fixture.harness.staging.lock.withLock { fixture.harness.staging.failure = false }
        // No registration is left that would refuse an ordinary start.
        _ = try successResult(cancel(fixture.coordinator, fixtureConnection))
        guard case .success = try fixture.start(lease, profileA, attempt(2), connection: fixtureConnection) else {
            Issue.record("the next start was refused")
            return
        }
        #expect(await fixture.launchedRunner() != nil)
        fixture.supervisor.stopEngines(startedBy: fixtureConnection)
        #expect(await eventually { !fixture.supervisor.hasActiveEngines })
        #expect(try outcome(begin(fixture.coordinator, fixtureConnection)) == .complete)
    }

    /// A claim moves nothing when it is refused.
    @Test
    func aClaimIsRefusedOnceAnUnregisterBegan() throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        let lease = try createLease(coordinator, profileA, operationID(1))
        #expect(coordinator.claimLease(profileID: profileA, leaseID: lease.leaseID, for: second), "control")
        #expect(!coordinator.claimLease(profileID: profileB, leaseID: lease.leaseID, for: first))

        sandbox.fileSystem.inject(.removeDirectory)
        #expect(try outcome(begin(coordinator, second)) == .partial)
        #expect(!coordinator.claimLease(profileID: profileA, leaseID: lease.leaseID, for: first))
        #expect(errorCode(recover(coordinator, profileA, 1, first)) == .internalFailure)
    }
}

@Suite("Helper: requests on an ended connection")
struct EndedConnectionRequestTests {
    private func frame(_ operation: PrivilegedIPCOperation, version: UInt16 = 1, _ payload: JSONValue) -> Data {
        WireEnvelopeCodec.encodeRequestFrame(requestID: RequestID(), protocolVersion: version, operation: operation, payload: payload)
    }

    private func body(_ router: HelperRequestRouter, _ frame: Data) throws -> ResponseBody {
        try WireEnvelopeCodec.decodeResponseFrame(try #require(router.handle(frame).0)).body
    }

    /// A late request would otherwise leave something owned by a connection
    /// that never ends again.
    @Test("a late change is refused and changes nothing", arguments: [
        PrivilegedIPCOperation.leaseCreate, .leaseRecover, .lifecycleBeginUnregister, .lifecycleCancelUnregister,
    ])
    func aLateChangeIsRefused(operation: PrivilegedIPCOperation) throws {
        let sandbox = try LeaseStoreSandbox()
        let coordinator = sandbox.coordinator()
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        let versions = NegotiateRequest(supportedProtocolVersions: try SupportedProtocolVersions([1]))
        _ = try successResult(try body(router, frame(.negotiate, version: 0, PayloadEncoders.negotiateRequestPayload(versions))))
        _ = try successResult(try body(router, frame(.leaseCreate, createPayload(profileA, operationID(1)))))
        router.connectionInvalidated()
        let before = sandbox.treeSnapshot()

        let payload: JSONValue = switch operation {
        case .leaseCreate: createPayload(profileB, operationID(2))
        case .leaseRecover: recoverPayload(profileA, operationID(1))
        case .lifecycleBeginUnregister: beginPayload()
        default: cancelPayload()
        }
        #expect(errorCode(try body(router, frame(operation, payload))) == .internalFailure)
        #expect(sandbox.treeSnapshot() == before)
        #expect(coordinator.currentHealth().mode == .active)
        // Nothing is owned by the gone connection.
        #expect(try outcome(begin(coordinator, second)) == .complete)
    }
}

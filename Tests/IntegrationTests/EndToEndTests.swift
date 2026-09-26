import Darwin
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNHelperCore

/// Brief D6 (H2): the app runtime, the real client, the production router,
/// and a real lease coordinator in one process, as a non-root user.
@Suite("Integration: runtime through client, router, and coordinator", .timeLimit(.minutes(1)))
struct EndToEndTests {
    private let idA = IntegrationFixtures.idA
    private let idB = IntegrationFixtures.idB

    @Test("two profiles connect and disconnect independently, each holding its own helper lease")
    func twoProfilesConnectAndDisconnect() async throws {
        let stack = try await RuntimeStack.make()

        let attemptA = try await stack.connectToConnected(idA)
        #expect(stack.sandbox.health.activeLeaseCount == 1)
        let attemptB = try await stack.connectToConnected(idB)
        #expect(stack.sandbox.health == (try HealthResult(mode: .active, buildVersion: HelperBuildMetadata.buildVersion, activeLeaseCount: 2)))
        #expect(try await stack.profileStore.leaseIntents().count == 2)
        // Each engine got its own profile's secret.
        #expect(stack.engine.session(attemptA)?.secretMatched == true)
        #expect(stack.engine.session(attemptB)?.secretMatched == true)

        await stack.coordinator.disconnect(profileID: idA)
        #expect(await stack.coordinator.state(of: idA) == .disconnected)
        #expect(await stack.coordinator.state(of: idB) == .connected(attemptB))
        #expect(stack.sandbox.health.activeLeaseCount == 1)
        #expect(try await stack.profileStore.leaseIntents().count == 1)

        await stack.coordinator.disconnect(profileID: idB)
        #expect(await stack.coordinator.state(of: idB) == .disconnected)
        #expect(stack.sandbox.health.activeLeaseCount == 0)
        #expect(try await stack.profileStore.leaseIntents().isEmpty)
        #expect(stack.engine.session(attemptA)?.isStopped == true)
        #expect(stack.engine.session(attemptB)?.isStopped == true)
    }

    /// The error code of a recorded reply, or nil for a success.
    private func replyCode(_ exchange: WireLog.Exchange) throws -> PrivilegedIPCErrorCode? {
        let frame = try WireEnvelopeCodec.decodeResponseFrame(try #require(exchange.response))
        guard case .failure(let payload) = frame.body else { return nil }
        return payload.code
    }

    @Test("a helper restart mid-session is healed: the runtime renegotiates, then recovers the lease whose verifier the restart dropped")
    func helperRestartIsHealedByRenegotiation() async throws {
        let stack = try await RuntimeStack.make()
        _ = try await stack.connectToConnected(idA)
        #expect(stack.sandbox.health.activeLeaseCount == 1)

        // The daemon restarts: a new router that has not negotiated, over the
        // same journal.
        stack.sandbox.restart()
        #expect(stack.sandbox.health.activeLeaseCount == 1)

        await stack.coordinator.disconnect(profileID: idA)
        #expect(await stack.coordinator.state(of: idA) == .disconnected)
        #expect(stack.sandbox.health.activeLeaseCount == 0)
        #expect(try await stack.profileStore.leaseIntents().isEmpty)
        // Verifiers live in memory only, so after a restart the capability no
        // longer matches and the runtime falls back to recover by operation ID.
        let tail = Array(stack.sandbox.wire.exchanges.suffix(4))
        #expect(tail.map(\.operation) == [.leaseRemove, .negotiate, .leaseRemove, .leaseRecover])
        #expect(try tail.map { try replyCode($0) } == [.notNegotiated, nil, .notFound, nil])
    }
}

/// Brief D6: lease isolation across profiles through the real stack. A lease
/// answers only to its own profile and capability; a wrong pairing neither
/// reveals nor disturbs it.
@Suite("Integration: lease isolation", .timeLimit(.minutes(1)))
struct LeaseIsolationTests {
    private let idA = IntegrationFixtures.idA
    private let idB = IntegrationFixtures.idB

    private struct Created: ~Copyable {
        let leaseID: LeaseID
        let capability: LeaseCapability
    }

    private func created(_ client: PrivilegedHelperClient, _ profileID: ProfileID, _ operationID: OperationID = OperationID()) async throws -> Created {
        let result = try await client.createLease(profileID: profileID, operationID: operationID)
        switch consume result {
        case .created(let leaseID, let capability):
            return Created(leaseID: leaseID, capability: capability)
        case .alreadyCreated:
            throw IntegrationError.unexpectedResult
        }
    }

    private func expectNotFound(_ body: () async throws -> Void, sourceLocation: SourceLocation = #_sourceLocation) async {
        do {
            try await body()
            Issue.record("a mismatched lease request succeeded", sourceLocation: sourceLocation)
        } catch let error as PrivilegedHelperClientError {
            guard case .protocolError(let payload) = error else {
                Issue.record("unexpected client error \(error)", sourceLocation: sourceLocation)
                return
            }
            #expect(payload.code == .notFound, sourceLocation: sourceLocation)
        } catch {
            Issue.record("unexpected error \(error)", sourceLocation: sourceLocation)
        }
    }

    @Test("a capability, profile, or lease ID from another profile is refused and changes nothing")
    func crossProfileRequestsAreRefused() async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        try await client.negotiate()
        let a = try await created(client, idA)
        let b = try await created(client, idB)
        let (leaseA, leaseB) = (a.leaseID, b.leaseID)
        #expect(leaseA != leaseB)
        #expect(a.capability.withUnsafeBytes { Array($0) } != b.capability.withUnsafeBytes { Array($0) })
        let journalBefore = FileManager.default.contents(atPath: sandbox.root + "/journal.json")

        // B's capability on A's lease; A's profile on B's lease; A's lease
        // under B's profile with A's own capability.
        await expectNotFound { _ = try await client.queryLease(profileID: idA, leaseID: leaseA, capability: b.capability) }
        await expectNotFound { _ = try await client.queryLease(profileID: idA, leaseID: leaseB, capability: b.capability) }
        await expectNotFound { _ = try await client.queryLease(profileID: idB, leaseID: leaseA, capability: a.capability) }
        // Only the lease ID swapped: A's profile and capability on B's lease.
        await expectNotFound { _ = try await client.queryLease(profileID: idA, leaseID: leaseB, capability: a.capability) }
        await expectNotFound { _ = try await client.removeLease(profileID: idA, leaseID: leaseB, capability: a.capability) }
        await expectNotFound { _ = try await client.removeLease(profileID: idA, leaseID: leaseA, capability: b.capability) }
        await expectNotFound { _ = try await client.removeLease(profileID: idB, leaseID: leaseA, capability: a.capability) }

        #expect(sandbox.health.activeLeaseCount == 2)
        #expect(FileManager.default.contents(atPath: sandbox.root + "/journal.json") == journalBefore)
        #expect(try await client.queryLease(profileID: idA, leaseID: leaseA, capability: a.capability).state == .active)
        #expect(try await client.queryLease(profileID: idB, leaseID: leaseB, capability: b.capability).state == .active)

        // Positive control: the right pairing removes exactly its own lease.
        #expect(try await client.removeLease(profileID: idA, leaseID: leaseA, capability: a.capability).outcome == .removed)
        #expect(sandbox.health.activeLeaseCount == 1)
        #expect(try await client.queryLease(profileID: idB, leaseID: leaseB, capability: b.capability).state == .active)
    }

    @Test("recovering by operation ID under the wrong profile is a conflict and leaves the lease")
    func recoverUnderWrongProfileLeavesTheLease() async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        try await client.negotiate()
        let operation = OperationID()
        let a = try await created(client, idA, operation)
        do {
            _ = try await client.recoverLease(profileID: idB, operationID: operation)
            Issue.record("another profile recovered the lease")
        } catch PrivilegedHelperClientError.protocolError(let payload) {
            #expect(payload.code == .conflict)
        }
        #expect(sandbox.health.activeLeaseCount == 1)
        #expect(try await client.queryLease(profileID: idA, leaseID: a.leaseID, capability: a.capability).state == .active)
    }
}

/// Brief D6: app/helper version skew through the real router.
@Suite("Integration: app and helper version skew", .timeLimit(.minutes(1)))
struct VersionSkewTests {
    private func protocolErrorCode(_ body: () async throws -> Void) async -> PrivilegedIPCErrorCode? {
        do {
            try await body()
            return nil
        } catch PrivilegedHelperClientError.protocolError(let payload) {
            return payload.code
        } catch {
            Issue.record("unexpected error \(error)")
            return nil
        }
    }

    @Test("an app that speaks only a newer protocol is refused at negotiation, and nothing else is served")
    func newerAppIsRefused() async throws {
        let sandbox = try HelperSandbox()
        let future = try sandbox.client(supportedProtocolVersions: [PrivilegedIPCWireContract.supportedProtocolVersions.last! + 1])
        #expect(await protocolErrorCode { try await future.negotiate() } == .noCommonProtocolVersion)
        #expect(await protocolErrorCode { _ = try await future.health() } == .notNegotiated)
        #expect(await protocolErrorCode { _ = try await future.createLease(profileID: IntegrationFixtures.idA, operationID: OperationID()) } == .notNegotiated)
        #expect(sandbox.health.activeLeaseCount == 0)
        #expect(sandbox.random.fillCount == 0)
    }

    @Test("an app that also speaks the helper's version negotiates it")
    func overlappingAppNegotiatesTheCommonVersion() async throws {
        let sandbox = try HelperSandbox()
        let current = PrivilegedIPCWireContract.supportedProtocolVersions.last!
        let client = try sandbox.client(supportedProtocolVersions: [current, current + 1])
        #expect(try await client.negotiate().selectedProtocolVersion == current)
        #expect(try await client.health().mode == .active)
    }

    @Test("a frame at a version other than the negotiated one is refused with a version mismatch")
    func mismatchedFrameVersionIsRefused() async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        try await client.negotiate()
        let router = sandbox.router
        let frame = WireEnvelopeCodec.encodeRequestFrame(
            requestID: RequestID(),
            protocolVersion: PrivilegedIPCWireContract.supportedProtocolVersions.last! + 1,
            operation: .health,
            payload: PayloadEncoders.healthRequestPayload()
        )
        let (reply, transportError) = router.handle(frame)
        #expect(transportError == nil)
        let response = try #require(reply)
        let decoded = try WireEnvelopeCodec.decodeResponseFrame(response)
        guard case .failure(let payload) = decoded.body else {
            Issue.record("a mismatched version was served")
            return
        }
        #expect(payload.code == .protocolVersionMismatch)
    }
}

/// Brief D6: the production helper, run as a non-root user, starts degraded
/// without touching the file system; it reports quiescing and refuses to
/// begin an unregister it cannot account for.
@Suite("Integration: non-root production helper", .timeLimit(.minutes(1)))
struct NonRootProductionHelperTests {
    @Test("health reads quiescing with no leases, and begin unregister is an internal failure", .enabled(if: geteuid() != 0))
    func nonRootHelperIsDegraded() async throws {
        let coordinator = HelperServiceFactory.makeLeaseCoordinator()
        let router = HelperServiceFactory.makeRouter(sharing: coordinator)
        let client = try PrivilegedHelperClient(transport: InProcessTransport { router.handle($0) })
        try await client.negotiate()
        let health = try await client.health()
        #expect(health.mode == .quiescing)
        #expect(health.activeLeaseCount == 0)
        do {
            _ = try await client.beginUnregister(operationID: OperationID())
            Issue.record("a degraded helper began an unregister")
        } catch PrivilegedHelperClientError.protocolError(let payload) {
            #expect(payload.code == .internalFailure)
            #expect(payload.retryable)
        }
        do {
            _ = try await client.createLease(profileID: IntegrationFixtures.idA, operationID: OperationID())
            Issue.record("a degraded helper created a lease")
        } catch PrivilegedHelperClientError.protocolError(let payload) {
            #expect(payload.code == .quiescing)
        }
    }
}

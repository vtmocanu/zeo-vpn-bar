import AppControl
import Foundation
import HelperClient
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #20: `zeovpn status --refresh` reads the helper afresh through the
/// app's one serialized read, then answers. It only reads.
@Suite("App control: status --refresh", .timeLimit(.minutes(1)))
@MainActor
struct AppControlFreshStatusTests {
    nonisolated static let notRegistered = AppControlHelperInstallTests.notRegistered
    nonisolated static let needsApproval = AppControlHelperInstallTests.needsApproval
    nonisolated static let unreachable = HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted)

    static func app(_ answer: ControlAnswer) -> ControlAppStatus? {
        guard case .statusBegin(let app, _)? = answer.frames.first else { return nil }
        return app
    }

    static let refresh = ControlRequest(operation: .status, refresh: true)

    @Test("refresh reads the helper exactly once and marks the answer fresh")
    func oneFreshRead() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
        let reads = rig.harness.status.observeCount
        let answer = await AppControlHandler(model: rig.model).answer(Self.refresh, stillWanted: { true })
        #expect(rig.harness.status.observeCount == reads + 1)
        #expect(Self.app(answer)?.helper == "ready")
        #expect(Self.app(answer)?.helperFresh == true)
        #expect(answer.frames.last == .end(profileCount: 0))
    }

    @Test("an older helper that holds VPNs is incompatible, and its leases are still counted")
    func outdatedHelperLeases() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(AppControlHelperInstallTests.outdated)
        let answer = await AppControlHandler(model: rig.model).answer(Self.refresh, stillWanted: { true })
        #expect(Self.app(answer)?.helper == "incompatible")
        #expect(Self.app(answer)?.helperLeases == 2)
    }

    @Test("plain status reads nothing and is not marked fresh")
    func plainStatusDoesNotRead() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
        let reads = rig.harness.status.observeCount
        let answer = await AppControlHandler(model: rig.model).answer(ControlRequest(operation: .status), stillWanted: { true })
        #expect(rig.harness.status.observeCount == reads)
        #expect(Self.app(answer)?.helper == "ready")
        #expect(Self.app(answer)?.helperFresh == nil)
    }

    @Test("refresh never registers, installs or removes, in any helper state", arguments: [
        notRegistered,
        HelperObservation(registration: .notFound, probe: nil),
        needsApproval,
        unreachable,
        HelperObservation(registration: .unknown, probe: nil),
        AppControlHelperInstallTests.paused,
        AppControlHelperInstallTests.incompatible,
        AppControlHelperInstallTests.outdated,
        FixedHelperStatusSource.ready,
    ])
    func neverRegisters(_ observation: HelperObservation) async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(observation)
        let before = rig.model.helperStatus
        let answer = await AppControlHandler(model: rig.model).answer(Self.refresh, stillWanted: { true })
        #expect(Self.app(answer)?.helperFresh == true)
        #expect(Self.app(answer)?.helper == AppModel.controlToken(before))
        #expect(rig.harness.status.registerCount == 0)
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperRegistration == nil)
        #expect(rig.model.helperRemovalPhase == nil)
        #expect(rig.model.helperWaitLoop == nil)
        #expect(rig.model.controlHelperWaiters.isEmpty)
    }

    @Test("refreshes while a read is out join it: one read, and both answer what it found")
    func concurrentRefreshesJoin() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let model = rig.model
        let handler = AppControlHandler(model: model)
        let reads = rig.harness.status.observeCount
        let joins = model.helperReadJoins
        source.holdNext()
        let first = Task { await handler.answer(Self.refresh, stillWanted: { true }) }
        #expect(await eventually { source.isHolding })
        let second = Task { await handler.answer(Self.refresh, stillWanted: { true }) }
        #expect(await eventually { model.helperReadJoins == joins + 1 })
        source.release()
        let answers = [await first.value, await second.value]
        #expect(rig.harness.status.observeCount == reads + 1)
        #expect(answers.map { Self.app($0)?.helper } == ["approvalRequired", "approvalRequired"])
        #expect(answers.allSatisfy { Self.app($0)?.helperFresh == true })
    }

    @Test("a refresh after a read has finished starts its own; reads never overlap")
    func sequentialRefreshesRead() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let model = rig.model
        let handler = AppControlHandler(model: model)
        let reads = rig.harness.status.observeCount
        source.holdNext()
        let first = Task { await handler.answer(Self.refresh, stillWanted: { true }) }
        #expect(await eventually { source.isHolding })
        source.release()
        #expect(Self.app(await first.value)?.helper == "approvalRequired")
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let second = await handler.answer(Self.refresh, stillWanted: { true })
        #expect(rig.harness.status.observeCount == reads + 2)
        #expect(Self.app(second)?.helper == "ready")
    }

    @Test("an approval given after the last reading is seen by refresh, not by plain status")
    func lateApproval() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let handler = AppControlHandler(model: rig.model)
        // Approved in System Settings; the app has not read since.
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let plain = await handler.answer(ControlRequest(operation: .status), stillWanted: { true })
        #expect(Self.app(plain)?.helper == "approvalRequired")
        let fresh = await handler.answer(Self.refresh, stillWanted: { true })
        #expect(Self.app(fresh)?.helper == "ready")
        #expect(Self.app(fresh)?.helperFresh == true)
    }

    @Test("a read that fails reports what it found, never the earlier reading", arguments: [
        (unreachable, "unreachableOrUntrusted"),
        (HelperObservation(registration: .unknown, probe: nil), "unavailable"),
        (HelperObservation(registration: .enabled, probe: .malformedResponse), "unavailable"),
    ])
    func failedReadIsReported(_ observation: HelperObservation, _ token: String) async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
        rig.harness.status.set(observation)
        let fresh = await AppControlHandler(model: rig.model).answer(Self.refresh, stillWanted: { true })
        #expect(Self.app(fresh)?.helper == token)
        #expect(Self.app(fresh)?.helperFresh == true)
    }

    @Test("a read discarded by a phase change is not answered: refresh waits for a read of the new phase")
    func discardedReadIsNotAnswered() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let model = rig.model
        source.holdNext()
        let earlier = Task { await model.refreshHelperStatus() }
        #expect(await eventually { source.isHolding })
        let joins = model.helperReadJoins
        let fresh = Task { await AppControlHandler(model: model).answer(Self.refresh, stillWanted: { true }) }
        #expect(await eventually { model.helperReadJoins == joins + 1 })
        model.setHelperRemovalPhase(nil)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        source.release()
        await earlier.value
        #expect(Self.app(await fresh.value)?.helper == "ready")
    }

    @Test("refresh reads count toward and clear an unresponsive episode exactly as plain fresh reads do, and start no waiter or extra delayed read")
    func refreshAndUnresponsiveEpisodes() async throws {
        let (refreshed, refreshedClock) = try await HelperNotRespondingTests.model()
        let (plain, plainClock) = try await HelperNotRespondingTests.model()
        let handler = AppControlHandler(model: refreshed.model)
        func step(_ observation: HelperObservation, at offset: Duration) async -> ControlAppStatus? {
            refreshed.status.set(observation)
            plain.status.set(observation)
            refreshedClock.now = HelperNotRespondingTests.t0 + offset
            plainClock.now = HelperNotRespondingTests.t0 + offset
            await plain.model.readFreshHelperStatus()
            return Self.app(await handler.answer(Self.refresh, stillWanted: { true }))
        }
        func expectSame() {
            #expect(refreshed.model.helperStatus == plain.model.helperStatus)
            #expect(refreshed.model.helperUnresponsive == plain.model.helperUnresponsive)
            #expect((refreshed.model.helperUnresponsiveCheck == nil) == (plain.model.helperUnresponsiveCheck == nil))
            #expect(refreshed.model.controlHelperWaiters.isEmpty)
            #expect(refreshed.model.helperWaitLoop == nil)
            #expect(refreshed.status.registerCount == 0)
        }

        // The first failed read starts the episode and its one delayed read.
        #expect(await step(Self.unreachable, at: .zero)?.helper == "unreachableOrUntrusted")
        expectSame()
        let check = try #require(refreshed.model.helperUnresponsiveCheck)
        // A counted read inside the episode keeps that delayed read.
        let reads = refreshed.status.observeCount
        #expect(await step(Self.unreachable, at: .seconds(10))?.helper == "unreachableOrUntrusted")
        expectSame()
        #expect(refreshed.status.observeCount == reads + 1)
        #expect(refreshed.model.helperUnresponsiveCheck == check)
        #expect(!check.isCancelled)
        // At the threshold the refresh read confirms notResponding, still
        // with the same delayed read and nothing new.
        #expect(await step(Self.unreachable, at: HelperNotRespondingTests.threshold)?.helper == "notResponding")
        expectSame()
        #expect(refreshed.model.helperUnresponsiveCheck == check)
        // A healthy read ends the episode and cancels its delayed read.
        #expect(await step(FixedHelperStatusSource.ready, at: HelperNotRespondingTests.threshold + .seconds(1))?.helper == "ready")
        expectSame()
        #expect(refreshed.model.helperUnresponsive == nil)
        #expect(refreshed.model.helperUnresponsiveCheck == nil)
        #expect(check.isCancelled)
    }

    @Test("a connection that gave up while the read was out gets timedOut, never a status")
    func abandonedDuringRead() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let wanted = LockedValue(true)
        source.holdNext()
        let fresh = Task { await AppControlHandler(model: rig.model).answer(Self.refresh, stillWanted: { wanted.get() }) }
        #expect(await eventually { source.isHolding })
        wanted.set(false)
        source.release()
        #expect(await fresh.value.frames == [.error(ControlError(.timedOut))])
    }

    @Test("over the real socket: a read the server stops waiting for is answered timedOut, not with the earlier reading")
    func stalledReadOverTheSocket() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        var limits = ControlServer.Limits.standard
        limits.freshStatusTimeoutSeconds = 1
        let server = ControlServer(
            listener: try ControlListener(location: location), handler: AppControlHandler(model: rig.model), limits: limits
        )
        try server.start()
        defer {
            source.release()
            _ = server.stop(timeout: 1, waitingFor: .followers)
        }
        let client = ControlSocketClient(location: location, answerTimeoutSeconds: 30)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        source.holdNext()
        let outcome = await onOwnThread { Result { () throws(ControlClientError) in try client.freshStatus() } }
        #expect(throws: ControlClientError.timedOut) { try outcome.get() }
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("over the real socket: refresh returns the fresh reading; plain status the last one")
    func overTheSocket() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.needsApproval)
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        var limits = ControlServer.Limits.standard
        limits.requestTimeoutSeconds = 60
        let server = ControlServer(
            listener: try ControlListener(location: location), handler: AppControlHandler(model: rig.model), limits: limits
        )
        try server.start()
        defer { _ = server.stop(timeout: 1, waitingFor: .followers) }
        let client = ControlSocketClient(location: location, answerTimeoutSeconds: 60)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let plain = try await onOwnThread { Result { () throws(ControlClientError) in try client.status() } }.get()
        #expect(plain.app.helper == "approvalRequired")
        #expect(plain.app.helperFresh == nil)
        let fresh = try await onOwnThread { Result { () throws(ControlClientError) in try client.freshStatus() } }.get()
        #expect(fresh.app.helper == "ready")
        #expect(fresh.app.helperFresh == true)
        #expect(rig.harness.status.registerCount == 0)
    }
}

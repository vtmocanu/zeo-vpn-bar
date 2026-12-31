import AppControl
import Foundation
import HelperClient
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #17: `zeovpn helper install` registers through the window's own
/// Install, once, and waits for the helper with a loop that runs only while
/// someone waits.
@Suite("App control: helper install", .timeLimit(.minutes(1)))
@MainActor
struct AppControlHelperInstallTests {
    nonisolated static let notRegistered = HelperObservation(registration: .notRegistered, probe: nil)
    nonisolated static let needsApproval = HelperObservation(registration: .requiresApproval, probe: nil)
    nonisolated static let starting = HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted)
    nonisolated static let paused = HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 0))
    nonisolated static let outdated = HelperObservation(registration: .enabled, probe: .outdated(mode: .active, activeLeaseCount: 2))
    nonisolated static let incompatible = HelperObservation(registration: .enabled, probe: .protocolError(.noCommonProtocolVersion))

    /// A model whose status reads come through a ``HeldStatusSource`` and
    /// whose wait loop re-reads every 20 ms.
    static func rig(_ start: HelperObservation = notRegistered) async throws -> (RemovalRig, HeldStatusSource) {
        var held: HeldStatusSource?
        let rig = try await RemovalRig.make(statusSource: { base in
            let source = HeldStatusSource(base: base)
            held = source
            return source
        })
        rig.harness.status.set(start)
        rig.model.helperWaitInterval = .milliseconds(20)
        await rig.model.refreshHelperStatus()
        return (rig, try #require(held))
    }

    /// Reads the answer's stream on its own thread until it ends.
    static func drain(_ answer: ControlAnswer) -> Task<[ControlResponse], Never> {
        Task { await controlFrames(answer) }
    }

    static func result(_ frames: [ControlResponse]) -> ControlHelperResult? {
        guard case .helperResult(let result)? = frames.last else { return nil }
        return result
    }

    static func states(_ frames: [ControlResponse]) -> [String] {
        frames.compactMap { frame in
            switch frame {
            case .helperBegin(let state), .helperEvent(let state): return state.state
            default: return nil
            }
        }
    }

    @Test("from not installed: registers once, reports approval, and ends ready once approved")
    func installsThroughApproval() async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.needsApproval
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let all = await frames.value
        #expect(Self.result(all)?.outcome == .ready)
        #expect(Self.states(all).first == "notInstalled")
        #expect(Self.states(all).contains("approvalRequired"))
        #expect(rig.harness.status.registerCount == 1)
        #expect(await eventually { rig.model.helperWaitLoop == nil })
        #expect(rig.model.controlHelperWaiters.isEmpty)
    }

    @Test("already ready: ready at once and nothing is registered")
    func alreadyReady() async throws {
        let (rig, _) = try await Self.rig(FixedHelperStatusSource.ready)
        let all = await Self.drain(rig.model.controlHelperInstall()).value
        #expect(Self.result(all)?.outcome == .ready)
        #expect(rig.harness.status.registerCount == 0)
        #expect(rig.model.helperWaitLoop == nil)
    }

    @Test("a state without Install is refused and registers nothing",
          arguments: [incompatible, outdated, HelperObservation(registration: .unknown, probe: nil)])
    func refused(_ observation: HelperObservation) async throws {
        let (rig, _) = try await Self.rig(observation)
        let result = Self.result(await Self.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .refused)
        #expect(result?.message?.contains(rig.model.helperStatus.summary) == true)
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("an approved helper still starting when the command arrives is waited for, not refused or registered again",
          arguments: [starting, HelperObservation(registration: .enabled, probe: nil)])
    func startingAtEntry(_ observation: HelperObservation) async throws {
        let (rig, _) = try await Self.rig(observation)
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let all = await frames.value
        #expect(Self.result(all)?.outcome == .ready)
        #expect(!Self.states(all).contains("approvalRequired"))
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("an approved helper passes through startup states and ends ready with no approval")
    func approvedStartsUp() async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.starting
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .unreachableOrUntrusted })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let all = await frames.value
        #expect(Self.result(all)?.outcome == .ready)
        #expect(!Self.states(all).contains("approvalRequired"))
    }

    @Test("a register error followed by an approval read keeps waiting; followed by not installed it fails")
    func registerErrorResolvedByTheRead() async throws {
        let (rig, source) = try await Self.rig()
        rig.harness.status.replyToRegistration(.failed)
        source.afterRegister = Self.needsApproval
        let waiting = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        #expect(rig.model.helperMessage == nil)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        #expect(Self.result(await waiting.value)?.outcome == .ready)

        let (other, otherSource) = try await Self.rig()
        other.harness.status.replyToRegistration(.failed)
        otherSource.afterRegister = Self.notRegistered
        let failed = Self.result(await Self.drain(other.model.controlHelperInstall()).value)
        #expect(failed?.outcome == .failed)
        #expect(failed?.message == UIMessage.helperRegistrationFailed.text)
    }

    @Test("terminal states while waiting fail the waiter", arguments: [incompatible, outdated, notRegistered])
    func terminalWhileWaiting(_ observation: HelperObservation) async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.needsApproval
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        rig.harness.status.set(observation)
        #expect(Self.result(await frames.value)?.outcome == .failed)
    }

    @Test("an unknown registration while waiting is transient; a fresh not installed after it fails the wait")
    func unknownThenNotInstalledWhileWaiting() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        rig.harness.status.set(HelperObservation(registration: .unknown, probe: nil))
        #expect(await eventually { rig.model.helperStatus == .unavailable })
        rig.harness.status.set(Self.notRegistered)
        let all = await frames.value
        #expect(Self.states(all).contains("unavailable"))
        #expect(Self.result(all)?.outcome == .failed)
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("two commands and the window's Install register exactly once")
    func registersOnce() async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.needsApproval
        source.holdRegister()
        let first = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { source.isRegisterWaiting })
        let second = Self.drain(rig.model.controlHelperInstall())
        let model = rig.model
        let window = Task { await model.performHelperAction(.installHelper) }
        source.releaseRegister()
        await window.value
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        #expect(Self.result(await first.value)?.outcome == .ready)
        let secondFrames = await second.value
        #expect(Self.result(secondFrames)?.outcome == .ready, "\(secondFrames)")
        #expect(rig.harness.status.registerCount == 1)
    }

    @Test("waiters share one loop, which stops when the last one leaves by disconnect")
    func loopStopsOnDisconnect() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        let a = rig.model.controlHelperInstall()
        let b = rig.model.controlHelperInstall()
        #expect(rig.model.controlHelperWaiters.count == 2)
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        let loop = try #require(rig.model.helperWaitLoop)
        a.unsubscribe?()
        b.unsubscribe?()
        #expect(await eventually { rig.model.controlHelperWaiters.isEmpty })
        await loop.value
        #expect(rig.model.helperWaitLoop == nil)
        let reads = rig.harness.status.observeCount
        try await Task.sleep(for: .milliseconds(200))
        #expect(rig.harness.status.observeCount == reads)
    }

    @Test("the app's waiter lifetime ends a wait as timedOut and stops the wait loop")
    func lifetime() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        rig.model.helperWaiterLifetime = .milliseconds(100)
        let result = Self.result(await Self.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .timedOut)
        // The lifetime and the waiter's fresh read race on the main actor:
        // expiring first leaves no fresh state, which is never the stale one.
        #expect(result?.helper == nil || result?.helper?.state == "approvalRequired")
        #expect(await eventually { rig.model.helperWaitLoop == nil })
        #expect(rig.model.controlHelperWaiters.isEmpty)
    }

    @Test("a wait that expires after its fresh read carries the last state")
    func expiryCarriesLastState() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        rig.model.helperWaiterLifetime = .seconds(3600)
        let frames = Self.drain(rig.model.controlHelperInstall())
        // The loop starts only after the waiter has decided and recorded the
        // fresh state.
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        let waiter = try #require(rig.model.controlHelperWaiters.values.first)
        // What the lifetime does when it ends.
        waiter.expire()
        let result = Self.result(await frames.value)
        #expect(result?.outcome == .timedOut)
        #expect(result?.helper?.state == "approvalRequired")
        #expect(await eventually { rig.model.helperWaitLoop == nil })
    }

    @Test("quit ends a waiting install without a result")
    func quit() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        let frames = Self.drain(rig.model.controlHelperInstall())
        rig.model.finishControlFollows()
        #expect(Self.result(await frames.value) == nil)
        #expect(rig.model.controlHelperWaiters.isEmpty)
    }

    @Test("registration resolves from a read started after its submit, not one held from before")
    func resolvesFromAFreshRead() async throws {
        let (rig, source) = try await Self.rig()
        // A read from before the submit, still out when it returns.
        source.holdNext()
        let model = rig.model
        let stale = Task { await model.refreshHelperStatus() }
        #expect(await eventually { source.isHolding })
        source.afterRegister = Self.needsApproval
        let install = Task { await model.installHelper() }
        source.release()
        await stale.value
        #expect(await install.value == .submitted)
        #expect(rig.model.helperStatus == .approvalRequired)
    }

    // MARK: Fresh decisions

    @Test("a cached ready is read again before answering: a helper gone since is registered")
    func cachedReadyIsReadAgain() async throws {
        let (rig, source) = try await Self.rig(FixedHelperStatusSource.ready)
        rig.harness.status.set(Self.notRegistered)
        source.afterRegister = Self.needsApproval
        let frames = Self.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let all = await frames.value
        #expect(Self.states(all).first == "ready")
        #expect(Self.result(all)?.outcome == .ready)
        #expect(rig.harness.status.registerCount == 1)
    }

    @Test("a cached approval is read again: a helper approved since ends ready with no approval event")
    func cachedApprovalIsReadAgain() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let all = await Self.drain(rig.model.controlHelperInstall()).value
        #expect(Self.result(all)?.outcome == .ready)
        #expect(Self.states(all) == ["approvalRequired"])
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("a fresh approval is always sent as an event, even when the begin frame showed it")
    func freshApprovalIsSent() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        let answer = rig.model.controlHelperInstall()
        let frames = Self.drain(answer)
        #expect(await eventually { rig.model.controlHelperWaiters.values.contains { $0.last?.state == "approvalRequired" } })
        try await Task.sleep(for: .milliseconds(100))
        answer.unsubscribe?()
        #expect(Self.states(await frames.value) == ["approvalRequired", "approvalRequired"])
    }

    @Test("a waiter that found approval pending fails when a fresh read later shows not installed")
    func joinedApprovalThenNotInstalled() async throws {
        let (rig, _) = try await Self.rig(Self.needsApproval)
        let frames = Self.drain(rig.model.controlHelperInstall())
        // The loop starts only once the waiter has decided on its fresh read,
        // here approval pending; a fixed pause raced that read.
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        rig.harness.status.set(Self.notRegistered)
        let result = Self.result(await frames.value)
        #expect(result?.outcome == .failed)
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("a caller arriving after register returns but before its fresh read joins, and registers nothing more")
    func joinsUntilTheFreshRead() async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.needsApproval
        source.holdRegister()
        let model = rig.model
        let first = Task { await model.installHelper() }
        #expect(await eventually { source.isRegisterWaiting })
        source.holdNext()
        source.releaseRegister()
        #expect(await eventually { source.isHolding })
        #expect(rig.model.helperStatus == .notInstalled)
        // The late call's first main-actor job sets the flag and then, with
        // no suspension in between, finds the registration in flight and
        // waits on it. This main-actor test sees the flag only after that
        // job has suspended, so the late caller has joined before release.
        let lateStarted = LockedValue(false)
        let late = Task { @MainActor in
            lateStarted.mutate { $0 = true }
            return await model.installHelper()
        }
        #expect(await eventually { lateStarted.get() })
        source.release()
        #expect(await first.value == .submitted)
        #expect(await late.value == .submitted)
        #expect(rig.harness.status.registerCount == 1)
        #expect(rig.model.helperStatus == .approvalRequired)
    }

    @Test("the waiter lifetime ends a wait held in its registration")
    func lifetimeWithHeldRegistration() async throws {
        let (rig, source) = try await Self.rig()
        rig.model.helperWaiterLifetime = .milliseconds(100)
        source.holdRegister()
        let result = Self.result(await Self.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .timedOut)
        // No state read for this command was published: nothing to act on.
        #expect(result?.helper == nil)
        #expect(rig.model.controlHelperWaiters.isEmpty)
        source.releaseRegister()
    }

    @Test("the waiter lifetime ends a wait held in a status read")
    func lifetimeWithHeldProbe() async throws {
        let (rig, source) = try await Self.rig(Self.needsApproval)
        rig.model.helperWaiterLifetime = .milliseconds(100)
        source.holdNext()
        let result = Self.result(await Self.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .timedOut)
        // The cached approval in the begin frame is not a fresh one.
        #expect(result?.helper == nil)
        #expect(rig.model.controlHelperWaiters.isEmpty)
        source.release()
    }

    @Test("a read discarded by a phase change does not count as fresh: the command waits for a published one")
    func discardedReadIsNotFresh() async throws {
        let (rig, source) = try await Self.rig(Self.needsApproval)
        let model = rig.model
        // A read already out, which the command's read joins.
        source.holdNext()
        let earlier = Task { await model.refreshHelperStatus() }
        #expect(await eventually { source.isHolding })
        let joins = rig.model.helperReadJoins
        let frames = Self.drain(rig.model.controlHelperInstall())
        // The command's read joined the held one before the phase changes.
        #expect(await eventually { rig.model.helperReadJoins == joins + 1 })
        // The phase changes while that read is out; the helper is ready now.
        rig.model.setHelperRemovalPhase(nil)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        source.release()
        await earlier.value
        let all = await frames.value
        #expect(Self.result(all)?.outcome == .ready)
        // Only the begin frame showed approval: the command never treated
        // the discarded read's cached approval as fresh.
        #expect(Self.states(all) == ["approvalRequired"])
    }

    // MARK: Over the socket

    @Test("over the real socket and client: install waits through approval to ready")
    func overTheSocket() async throws {
        let (rig, source) = try await Self.rig()
        source.afterRegister = Self.needsApproval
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

        let seen = LockedValue<[String]>([])
        let install = Task {
            await onOwnThread {
                Result { () throws(ControlClientError) in
                    try client.helper(.helperInstall, deadline: .after(seconds: 50)) { state in
                        seen.mutate { $0.append(state.state) }
                        return true
                    }
                }
            }
        }
        #expect(await eventually { seen.get().contains("approvalRequired") })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let result = try #require(try await install.value.get())
        #expect(result.outcome == .ready)
        #expect(rig.harness.status.registerCount == 1)
    }

    @Test("over the real socket: --no-wait style waiting through an approved helper's startup ends ready with no approval")
    func noWaitThroughStartupOverTheSocket() async throws {
        let (rig, _) = try await Self.rig(Self.starting)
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

        let seen = LockedValue<[String]>([])
        let install = Task {
            await onOwnThread {
                Result { () throws(ControlClientError) in
                    // As `--no-wait`: stop on a fresh approval, never before.
                    try client.helper(.helperInstall, deadline: .after(seconds: 50)) { state in
                        let fresh = !seen.get().isEmpty
                        seen.mutate { $0.append(state.state) }
                        return !(fresh && state.state == "approvalRequired")
                    }
                }
            }
        }
        #expect(await eventually { seen.get().count >= 2 })
        rig.harness.status.set(FixedHelperStatusSource.ready)
        let result = try #require(try await install.value.get())
        #expect(result.outcome == .ready)
        #expect(!seen.get().contains("approvalRequired"))
        #expect(rig.harness.status.registerCount == 0)
    }
}

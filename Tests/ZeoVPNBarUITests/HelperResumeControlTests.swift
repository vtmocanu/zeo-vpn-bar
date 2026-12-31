import AppControl
import Foundation
import HelperClient
import PrivilegedIPC
import Testing
@testable import ZeoVPNBarUI

/// Issue #31: a helper installed again after a removal comes back paused
/// (PRD #1, 2026-09-24). `helper install` then ends refused and names the
/// resume; `helper resume` is the window's Resume Helper.
@Suite("Helper resume and paused install", .timeLimit(.minutes(1)))
@MainActor
struct HelperResumeControlTests {
    static let paused = AppControlHelperInstallTests.paused
    static let quiescingRefusal = PrivilegedHelperClientError.protocolError(PrivilegedIPCErrorPayload(code: .quiescing, retryable: false))

    static func resume(_ model: AppModel) async -> [ControlResponse] {
        await AppControlHelperInstallTests.drain(model.controlHelperResume()).value
    }

    // MARK: install at paused

    @Test("install arriving at a paused helper is refused with the resume message and registers nothing")
    func installArrivesPaused() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        let result = AppControlHelperInstallTests.result(await AppControlHelperInstallTests.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .refused, "\(String(describing: result))")
        #expect(result?.helper?.state == "paused")
        #expect(result?.message == HelperInstallWaiter.pausedMessage)
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("install whose own registration ends paused is refused with the resume message, not failed")
    func ownRegistrationEndsPaused() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig()
        source.afterRegister = Self.paused
        let result = AppControlHelperInstallTests.result(await AppControlHelperInstallTests.drain(rig.model.controlHelperInstall()).value)
        #expect(result?.outcome == .refused, "\(String(describing: result))")
        #expect(result?.helper?.state == "paused")
        #expect(result?.message == HelperInstallWaiter.pausedMessage)
        #expect(rig.harness.status.registerCount == 1)
    }

    @Test("install waiting on an approval that then starts paused is refused with the resume message")
    func approvalThenPaused() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig()
        source.afterRegister = AppControlHelperInstallTests.needsApproval
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        rig.harness.status.set(Self.paused)
        let result = AppControlHelperInstallTests.result(await frames.value)
        #expect(result?.outcome == .refused, "\(String(describing: result))")
        #expect(result?.message == HelperInstallWaiter.pausedMessage)
    }

    @Test("paused after a removal started during the wait stays failed")
    func pausedByRemovalDuringWaitFails() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig()
        source.afterRegister = AppControlHelperInstallTests.needsApproval
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperStatus == .approvalRequired })
        // A removal that started and stopped between two reads: the waiter
        // never saw `removing`, only the paused helper it left.
        rig.model.setHelperRemovalPhase(.removing)
        rig.model.setHelperRemovalPhase(nil)
        rig.harness.status.set(Self.paused)
        let result = AppControlHelperInstallTests.result(await frames.value)
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.message == "The helper was removed or paused while waiting.")
    }

    @Test("a removal that runs during install's first fresh read and leaves the helper paused fails the install")
    func removalDuringFirstReadFails() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(Self.paused)
        let partial = try BeginUnregisterResult(
            outcome: .partial,
            leases: [LeaseCleanupResult(leaseID: LeaseID(), outcome: .failed(.cleanupFailed))]
        )
        rig.helper.replyToBegin(.success(partial))
        source.holdNext()
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { source.isHolding })
        let model = rig.model
        let removal = Task { await model.performHelperAction(.removeHelper) }
        #expect(await eventually { model.helperRemovalsStarted == 1 })
        #expect(await eventually { model.helperRemovalPhase != .removing })
        source.release()
        await removal.value
        #expect(model.helperStatus == .paused)
        let result = AppControlHelperInstallTests.result(await frames.value)
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.helper?.state == "paused")
        #expect(result?.message == "The helper was removed or paused while waiting.")
        #expect(rig.harness.status.registerCount == 0)
    }

    @Test("a removal started by the window during the wait fails the install at removing")
    func windowRemovalDuringWaitFails() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
        // Waiting needs a non-ready state: an approved helper still starting.
        rig.harness.status.set(AppControlHelperInstallTests.starting)
        await rig.model.refreshHelperStatus()
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        rig.model.setHelperRemovalPhase(.removing)
        rig.model.evaluateHelperWaiters()
        let result = AppControlHelperInstallTests.result(await frames.value)
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.helper?.state == "removing")
    }

    // MARK: resume

    @Test("resume of a paused helper runs the window's Resume: resumed, ready, one cancel call")
    func resumesPaused() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        let all = await Self.resume(rig.model)
        guard case .helperBegin(let begin)? = all.first else { Issue.record("no begin frame"); return }
        #expect(begin.state == "paused")
        let result = AppControlHelperInstallTests.result(all)
        #expect(result?.outcome == .resumed, "\(String(describing: result))")
        #expect(result?.helper?.state == "ready")
        #expect(result?.message == nil)
        #expect(rig.helper.calls.filter { $0 == "cancel" }.count == 1)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(rig.model.controlHelperQueues.isEmpty)
    }

    @Test("resume of a ready helper answers resumed and calls nothing")
    func resumeReady() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .resumed, "\(String(describing: result))")
        #expect(result?.helper?.state == "ready")
        #expect(!rig.helper.calls.contains("cancel"))
    }

    @Test("an older helper that is paused can be resumed, and removed, from the window and the tool")
    func resumeAnOlderHelper() async throws {
        let paused = HelperObservation(registration: .enabled, probe: .outdated(mode: .quiescing, activeLeaseCount: 1))
        let (rig, _) = try await AppControlHelperInstallTests.rig(paused)
        #expect(rig.model.helperStatus == .paused)
        #expect(rig.model.helperStatus.actions == [.resumeHelper, .removeHelper])
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .resumed, "\(String(describing: result))")
        #expect(rig.helper.calls.contains("cancel"))
        #expect(HelperStatus.outdated(activeLeaseCount: 1).actions.contains(.removeHelper))
        #expect(HelperStatus.overlay(.outdated(activeLeaseCount: 1), phase: .needsAttention(.retryLimitReached))
            == .removalNeedsAttention(.retryLimitReached))
    }

    @Test("resume where the window offers no Resume is refused with the state's own text", arguments: [
        AppControlHelperInstallTests.notRegistered, AppControlHelperInstallTests.needsApproval, AppControlHelperInstallTests.incompatible,
    ])
    func resumeNotOffered(_ observation: HelperObservation) async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(observation)
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .refused, "\(String(describing: result))")
        #expect(result?.message == "Resume Helper is not available now. " + rig.model.helperStatus.summary)
        #expect(!rig.helper.calls.contains("cancel"))
    }

    @Test("resume during a removal is refused: the window offers no Resume while removing")
    func resumeDuringRemoval() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        let model = rig.model
        var answer: [ControlResponse] = []
        rig.helper.duringService = {
            answer = await Self.resume(model)
        }
        _ = await AppControlHelperTests.frames(rig.model.controlHelperRemove())
        let result = AppControlHelperInstallTests.result(answer)
        #expect(result?.outcome == .refused, "\(String(describing: result))")
        #expect(result?.helper?.state == "removing")
        #expect(result?.message == "Resume Helper is not available now. " + HelperStatus.removing.summary)
        #expect(!rig.helper.calls.contains("cancel"))
    }

    @Test("the helper's own answers map as the window's: busy is refused, unreachable is failed")
    func resumeOutcomes() async throws {
        for (reply, outcome, message) in [
            (HelperResumeOutcome.busy, ControlHelperOutcome.refused, UIMessage.helperRemovalBusy.text),
            (.helperUnreachable(.unavailable), .failed, UIMessage.helperUnreachable(.unavailable).text),
        ] {
            let rig = try await RemovalRig.make(removal: { _ in ScriptedResume(reply) })
            rig.harness.status.set(Self.paused)
            await rig.model.refreshHelperStatus()
            let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
            #expect(result?.outcome == outcome, "\(reply): \(String(describing: result))")
            #expect(result?.message == message)
            #expect(rig.model.helperMessage != nil)
        }
    }

    @Test("resume refused as quiescing needs manual recovery: failed, with the window's text and state")
    func resumeManualRecovery() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        rig.helper.replyToCancel(.failure(Self.quiescingRefusal))
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.message == HelperStatus.removalNeedsAttention(.manualRecovery).summary)
        #expect(result?.helper?.state == "removalNeedsAttention")
        #expect(rig.model.helperStatus == .removalNeedsAttention(.manualRecovery))
    }

    @Test("resume refused for another reason fails with the window's message")
    func resumeRefused() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .internalFailure, retryable: false))))
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.message == UIMessage.helperResumeRefused(.internalFailure).text)
    }

    @Test("resume refused because another copy is removing the helper says so")
    func resumeOwnedElsewhere() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.paused)
        rig.helper.replyToCancel(.failure(.protocolError(PrivilegedIPCErrorPayload(code: .conflict, retryable: false))))
        let result = AppControlHelperInstallTests.result(await Self.resume(rig.model))
        #expect(result?.outcome == .failed, "\(String(describing: result))")
        #expect(result?.message == UIMessage.helperRemovalOwnedElsewhere.text)
    }

    // MARK: The whole cycle, over the socket

    @Test("over the real socket: remove, then install ends paused (refused), resume makes it ready, install is ready")
    func cycleOverTheSocket() async throws {
        let (rig, source) = try await AppControlHelperInstallTests.rig(FixedHelperStatusSource.ready)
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
        func helper(_ operation: ControlRequest.Operation) async throws -> ControlHelperResult? {
            try await onOwnThread {
                Result { () throws(ControlClientError) in try client.helper(operation, deadline: nil) { _ in true } }
            }.get()
        }

        let removed = try #require(try await helper(.helperRemove))
        #expect(removed.outcome == .removed)
        #expect(removed.helper?.state == "notInstalled")

        // The reinstalled helper restores the paused mode its removal left.
        source.afterRegister = Self.paused
        let installed = try #require(try await helper(.helperInstall))
        #expect(installed.outcome == .refused, "\(installed)")
        #expect(installed.helper?.state == "paused")
        #expect(installed.message == HelperInstallWaiter.pausedMessage)

        let resumed = try #require(try await helper(.helperResume))
        #expect(resumed.outcome == .resumed, "\(resumed)")
        #expect(resumed.helper?.state == "ready")

        let again = try #require(try await helper(.helperInstall))
        #expect(again.outcome == .ready, "\(again)")
        #expect(rig.harness.status.registerCount == 1)
    }
}

/// A removal source whose resume answers one scripted outcome.
private final class ScriptedResume: HelperRemovalSource, @unchecked Sendable {
    let reply: HelperResumeOutcome
    init(_ reply: HelperResumeOutcome) { self.reply = reply }
    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        .helperUnreachable(.unavailable)
    }
    func resume() async -> HelperResumeOutcome { reply }
}

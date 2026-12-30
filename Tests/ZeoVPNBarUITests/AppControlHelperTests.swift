import AppControl
import Foundation
import HelperClient
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNBarUI

/// PRD #17: `zeovpn helper remove` runs the window's own removal, with its
/// checks, against the real model and a real removal actor.
@Suite("App control: helper removal", .timeLimit(.minutes(1)))
@MainActor
struct AppControlHelperTests {
    /// Every frame of an answer, reading its stream off the main actor until
    /// it ends.
    static func frames(_ answer: ControlAnswer) async -> [ControlResponse] { await controlFrames(answer) }

    static func begin(_ frames: [ControlResponse]) -> ControlHelperState? {
        guard case .helperBegin(let state)? = frames.first else { return nil }
        return state
    }

    static func result(_ frames: [ControlResponse]) -> ControlHelperResult? {
        guard case .helperResult(let result)? = frames.last else { return nil }
        return result
    }

    @Test("remove on a ready helper opens with ready, removes it, and ends removed with notInstalled")
    func removesAReadyHelper() async throws {
        let rig = try await RemovalRig.make(profiles: [try UIFixtures.profile(UIFixtures.nameA)])
        let frames = await Self.frames(rig.model.controlHelperRemove())
        #expect(Self.begin(frames)?.state == "ready")
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .removed)
        #expect(result.helper?.state == "notInstalled")
        #expect(rig.helper.calls == ["begin", "health", "service"])
        #expect(rig.model.controlHelperQueues.isEmpty)
    }

    @Test("remove while a profile is connected is refused in the window's words and never reaches the helper")
    func refusedWhileConnected() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.connect(a)
        let frames = await Self.frames(rig.model.controlHelperRemove())
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .refused)
        #expect(result.message == UIMessage.helperRemovalBlocked(profiles: [UIFixtures.nameA]).text)
        #expect(result.helper?.state == "ready")
        #expect(rig.helper.calls.isEmpty)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))
    }

    @Test("a stale mirror cannot slip past: the runtime's gate refuses with the attempt's profile")
    func runtimeGateRefuses() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.connect(a)
        rig.model.runtimeStates[a.id] = .disconnected
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(result.outcome == .refused)
        #expect(result.message == UIMessage.helperRemovalBlocked(profiles: [UIFixtures.nameA]).text)
        #expect(rig.helper.calls.isEmpty)
    }

    @Test("remove where the window offers no Remove is refused with the helper's state")
    func notOffered() async throws {
        let rig = try await RemovalRig.make()
        rig.harness.status.set(HelperObservation(registration: .notRegistered, probe: nil))
        await rig.model.refreshHelperStatus()
        let frames = await Self.frames(rig.model.controlHelperRemove())
        #expect(Self.begin(frames)?.state == "notInstalled")
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .refused)
        #expect(result.message?.contains(HelperStatus.notInstalled.summary) == true)
        #expect(rig.helper.calls.isEmpty)
    }

    @Test("lease records left: incomplete, naming the profile, helper paused; Retry from the command removes")
    func incompleteThenRetry() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
        try await rig.leaveLeaseIntent(a)
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(result.outcome == .incomplete)
        #expect(result.helper?.state == "removalIncomplete")
        #expect(result.helper?.profiles == [UIFixtures.nameA])
        #expect(!rig.helper.calls.contains("service"))

        // The command retries as the window's Retry; its drain clears the record.
        #expect(rig.model.helperStatus.actions.contains(.retryRemoval))
        rig.harness.helper.replyToRecover(.alreadyAbsent)
        let retried = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(retried.outcome == .removed)
        #expect(try await rig.model.profileStore.leaseIntents().isEmpty)
        #expect(rig.model.helperStatus == .notInstalled)
    }

    @Test("known records stay reported when the read after the removal fails: the removal's own result is used")
    func incompleteWithUnavailableFinalRead() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        var held: HeldStatusSource?
        let rig = try await RemovalRig.make(profiles: [a], statusSource: { base in
            let source = HeldStatusSource(base: base)
            held = source
            return source
        })
        let source = try #require(held)
        try await rig.leaveLeaseIntent(a)
        // Every read after the removal starts fails to reach the helper.
        rig.helper.duringBegin = { source.override = HelperObservation(registration: .unknown, probe: nil) }
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(rig.model.helperStatus == .unavailable)
        #expect(result.outcome == .incomplete)
        #expect(result.helper?.state == "removalIncomplete")
        #expect(result.helper?.profiles == [UIFixtures.nameA])
        #expect(result.message == HelperStatus.removalIncomplete(profiles: [a.id]).summary)
    }

    @Test("a cached ready is read again before removing: a helper gone since is refused, never removed")
    func removeReadsAgain() async throws {
        let rig = try await RemovalRig.make()
        rig.harness.status.set(HelperObservation(registration: .notRegistered, probe: nil))
        let frames = await Self.frames(rig.model.controlHelperRemove())
        #expect(Self.begin(frames)?.state == "ready")
        let result = try #require(Self.result(frames))
        #expect(result.outcome == .refused)
        #expect(result.helper?.state == "notInstalled")
        #expect(rig.helper.calls.isEmpty)
    }

    @Test("unreadable lease records: incomplete with no profile list, distinct from known profiles")
    func incompleteUnreadable() async throws {
        let rig = try await RemovalRig.make(beforeLoad: { directory in
            try Data("not json".utf8).write(to: directory.appendingPathComponent("cleanup-manifest.json"))
        })
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(result.outcome == .incomplete)
        #expect(result.helper?.state == "removalIncomplete")
        #expect(result.helper?.profiles == nil)
        #expect(result.helper?.text.contains("could not be read") == true)
    }

    @Test("each removal outcome maps to the command's outcome and the window's message", arguments: [
        (HelperRemovalOutcome.busy, ControlHelperOutcome.refused, UIMessage.helperRemovalBusy.text),
        (.needsAttention(.retryLimitReached), .failed, HelperStatus.removalNeedsAttention(.retryLimitReached).summary),
        (.needsAttention(.permanentCleanupFailure), .failed, HelperStatus.removalNeedsAttention(.permanentCleanupFailure).summary),
        (.cleanupIncomplete(failedLeaseCount: 2, attemptsRemaining: 1), .failed,
         UIMessage.helperRemovalCleanupFailed(failedLeases: 2, attemptsRemaining: 1).text),
        (.helperRefused(.quiescing, attemptsRemaining: 2), .failed, UIMessage.helperRemovalRefused(.quiescing, attemptsRemaining: 2).text),
        (.inUseElsewhere, .failed, UIMessage.helperInUseElsewhere.text),
        (.helperUnreachable(.malformedResponse), .failed, UIMessage.helperUnreachable(.malformedResponse).text),
        (.gateRefused, .failed, UIMessage.helperRemovalNotConfirmed.text),
        (.serviceUnregisterFailed, .failed, UIMessage.helperRemovalServiceFailed.text),
    ])
    func outcomeMapping(_ outcome: HelperRemovalOutcome, _ expected: ControlHelperOutcome, _ message: String) async throws {
        let rig = try await RemovalRig.make(removal: { _ in ScriptedRemovalOutcomes([outcome]) })
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(result.outcome == expected)
        #expect(result.message == message)
    }

    @Test("a window action during the command's removal does not change the command's result")
    func ownedResult() async throws {
        let rig = try await RemovalRig.make()
        let model = rig.model
        rig.helper.duringService = {
            // The window's Remove while this removal runs: refused busy,
            // which sets the window's message.
            await model.performHelperAction(.removeHelper)
        }
        let result = try #require(Self.result(await Self.frames(rig.model.controlHelperRemove())))
        #expect(result.outcome == .removed)
        #expect(result.message == nil)
    }

    @Test("quit ends a waiting removal command without a result")
    func quitEndsTheStream() async throws {
        let rig = try await RemovalRig.make()
        let model = rig.model
        rig.helper.duringService = { model.finishControlFollows() }
        let frames = await Self.frames(rig.model.controlHelperRemove())
        #expect(Self.begin(frames) != nil)
        #expect(Self.result(frames) == nil)
    }

    @Test("status reports the helper's machine token")
    func statusToken() async throws {
        let rig = try await RemovalRig.make()
        guard case .statusBegin(let app, _)? = rig.model.controlAnswer(ControlRequest(operation: .status)).frames.first else {
            Issue.record("no status begin frame")
            return
        }
        #expect(app.helper == "ready")
        #expect(app.helperText == HelperStatus.ready(activeLeaseCount: 0).summary)
    }

    // MARK: Freshness

    @Test("a status read started before a removal never publishes ready after it; the removal's own read publishes notInstalled")
    func staleReadDiscarded() async throws {
        var held: HeldStatusSource?
        let rig = try await RemovalRig.make(statusSource: { base in
            let source = HeldStatusSource(base: base)
            held = source
            return source
        })
        let source = try #require(held)
        #expect(rig.model.helperStatus == .ready(activeLeaseCount: 0))

        // A read (activation, say) that sees ready and is then held.
        source.holdNext()
        let model = rig.model
        let stale = Task { await model.refreshHelperStatus() }
        #expect(await eventually { source.isHolding })

        // The removal's own reads queue behind the held one.
        let removal = Task { await model.removeHelper(ledgerPolicy: .requireEmpty) }
        #expect(await eventually { rig.helper.calls.contains("service") })
        #expect(model.helperStatus == .removing)

        source.release()
        await stale.value
        #expect(await removal.value == .removed)
        #expect(model.helperStatus == .notInstalled)
    }

    // MARK: Over the socket

    @Test("over the real socket and client: a refused remove, then a remove, then status shows notInstalled")
    func overTheSocket() async throws {
        let a = try UIFixtures.profile(UIFixtures.nameA)
        let rig = try await RemovalRig.make(profiles: [a])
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

        try await rig.connect(a)
        let refused = try #require(try await onOwnThread { Result { () throws(ControlClientError) in try client.helper(.helperRemove, deadline: nil) { _ in true } } }.get())
        #expect(refused.outcome == .refused)
        #expect(refused.message == UIMessage.helperRemovalBlocked(profiles: [UIFixtures.nameA]).text)

        await rig.model.disconnect(a.id)
        #expect(await eventually { rig.model.runtimeStates[a.id] == .disconnected })
        let removed = try #require(try await onOwnThread { Result { () throws(ControlClientError) in try client.helper(.helperRemove, deadline: nil) { _ in true } } }.get())
        #expect(removed.outcome == .removed)
        let status = try await onOwnThread { Result { () throws(ControlClientError) in try client.status() } }.get()
        #expect(status.app.helper == "notInstalled")
    }
}

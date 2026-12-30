import AppControl
import Foundation
import PrivilegedIPC
import Testing
@testable import ZeoVPNBarUI

/// Issue #29: a registered helper that keeps failing as unreachable is
/// reported `notResponding` once a fresh read confirms it past the
/// threshold, with two counted failed reads, within one registration
/// generation; `helper install` then ends refused when the registration was
/// already enabled as it arrived, and keeps waiting otherwise.
@Suite("Helper not responding", .timeLimit(.minutes(1)))
@MainActor
struct HelperNotRespondingTests {
    static let unreachable = HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted)
    static let t0 = ContinuousClock.now
    static let threshold = HelperUnresponsiveness.threshold

    static func apply(
        _ resolved: HelperStatus,
        _ registration: HelperRegistrationObservation? = .enabled,
        removing: Bool = false,
        episode: HelperUnresponsiveEpisode?,
        generation: UInt64 = 1,
        at offset: Duration,
        threshold: Duration = HelperUnresponsiveness.threshold,
        spacing: Duration = HelperUnresponsiveness.spacing
    ) -> (status: HelperStatus, episode: HelperUnresponsiveEpisode?) {
        HelperUnresponsiveness.apply(
            resolved, registration: registration, removing: removing, episode: episode,
            generation: generation, now: t0 + offset, threshold: threshold, spacing: spacing
        )
    }

    /// Applies failed reads at `offsets` in turn, from no episode.
    static func failedReads(
        _ offsets: [Duration], threshold: Duration, spacing: Duration = HelperUnresponsiveness.spacing
    ) -> (status: HelperStatus, episode: HelperUnresponsiveEpisode?) {
        var last: (status: HelperStatus, episode: HelperUnresponsiveEpisode?) = (.unreachableOrUntrusted, nil)
        for offset in offsets {
            last = apply(.unreachableOrUntrusted, episode: last.episode, at: offset, threshold: threshold, spacing: spacing)
        }
        return last
    }

    // MARK: The pure rule

    @Test("the first unreachable read starts an episode and stays unreachableOrUntrusted")
    func firstReadStartsAnEpisode() {
        let (status, episode) = Self.apply(.unreachableOrUntrusted, episode: nil, at: .zero)
        #expect(status == .unreachableOrUntrusted)
        #expect(episode == HelperUnresponsiveEpisode(generation: 1, since: Self.t0))
    }

    @Test("a read in the same episode escalates exactly at the threshold, not before")
    func threshold() {
        let episode = HelperUnresponsiveEpisode(generation: 1, since: Self.t0)
        let before = Self.apply(.unreachableOrUntrusted, episode: episode, at: Self.threshold - .milliseconds(1))
        #expect(before.status == .unreachableOrUntrusted)
        #expect(before.episode?.isSameEpisode(as: episode) == true)
        #expect(before.episode?.countedReads == 2)
        #expect(Self.apply(.unreachableOrUntrusted, episode: episode, at: Self.threshold).status == .notResponding)
        #expect(Self.apply(.unreachableOrUntrusted, episode: episode, at: Self.threshold * 4).status == .notResponding)
    }

    @Test("the production rule: 60 s, two counted reads, 5 s apart")
    func constants() {
        #expect(HelperUnresponsiveness.threshold == .seconds(60))
        #expect(HelperUnresponsiveness.spacing == .seconds(5))
        #expect(HelperUnresponsiveness.requiredReads == 2)
        // The idle path: the start read and the delayed read at the threshold
        // are the two counted reads.
        #expect(Self.failedReads([.zero, .seconds(60)], threshold: .seconds(60)).status == .notResponding)
        #expect(Self.failedReads([.zero, .seconds(60) - .milliseconds(1)], threshold: .seconds(60)).status == .unreachableOrUntrusted)
    }

    @Test("one counted read is never enough, however old the episode")
    func oneReadIsNotEnough() {
        // A threshold below the spacing, so age alone would confirm.
        let one = Self.failedReads([.zero], threshold: .zero)
        #expect(one.status == .unreachableOrUntrusted)
        #expect(one.episode?.countedReads == 1)
        let early = Self.failedReads([.zero, .seconds(2)], threshold: .seconds(1))
        #expect(early.status == .unreachableOrUntrusted)
        #expect(early.episode?.countedReads == 1)
    }

    @Test("failed reads under 5 s apart do not count; the first read 5 s after the last counted one does")
    func spacing() {
        let close = Self.failedReads([.zero, .seconds(1), .seconds(3), .milliseconds(4999)], threshold: .seconds(1))
        #expect(close.status == .unreachableOrUntrusted)
        #expect(close.episode?.countedReads == 1)
        let spaced = Self.failedReads([.zero, .seconds(1), .seconds(3), .seconds(5)], threshold: .seconds(1))
        #expect(spaced.status == .notResponding)
        #expect(spaced.episode?.countedReads == 2)
        #expect(spaced.episode?.lastCounted == Self.t0 + .seconds(5))
    }

    @Test("the spacing runs from the last counted read, not from the last read")
    func spacingFromLastCounted() {
        let reads = Self.failedReads([.zero, .seconds(4), .seconds(8), .seconds(9), .seconds(12)], threshold: .seconds(3600))
        // 8 s counts (8 s after 0); 9 s and 12 s do not (under 5 s after 8 s).
        #expect(reads.episode?.countedReads == 2)
        #expect(reads.episode?.lastCounted == Self.t0 + .seconds(8))
        #expect(Self.failedReads([.zero, .seconds(4), .seconds(8), .seconds(13)], threshold: .seconds(3600)).episode?.countedReads == 3)
    }

    @Test("an episode from another generation never counts: a new one starts")
    func generationKeyed() {
        let old = HelperUnresponsiveEpisode(generation: 1, since: Self.t0)
        let (status, episode) = Self.apply(.unreachableOrUntrusted, episode: old, generation: 2, at: Self.threshold * 2)
        #expect(status == .unreachableOrUntrusted)
        #expect(episode == HelperUnresponsiveEpisode(generation: 2, since: Self.t0 + Self.threshold * 2))
    }

    @Test("any other read, or a removal phase, ends the episode and keeps its own status", arguments: [
        (HelperStatus.ready(activeLeaseCount: 0), HelperRegistrationObservation.enabled, false),
        (.unavailable, .enabled, false),
        (.incompatible, .enabled, false),
        (.paused, .enabled, false),
        (.approvalRequired, .requiresApproval, false),
        (.notInstalled, .notRegistered, false),
        (.unreachableOrUntrusted, .enabled, true),
    ])
    func endsTheEpisode(_ resolved: HelperStatus, _ registration: HelperRegistrationObservation, _ removing: Bool) {
        let episode = HelperUnresponsiveEpisode(generation: 1, since: Self.t0)
        let (status, next) = Self.apply(resolved, registration, removing: removing, episode: episode, at: Self.threshold * 2)
        #expect(status == resolved)
        #expect(next == nil)
    }

    @Test("notResponding offers only Open System Settings and Check Again and allows no privileged action")
    func actionsAndText() {
        let status = HelperStatus.notResponding
        #expect(status.actions == [.openSystemSettings, .checkAgain])
        #expect(!status.allowsPrivilegedActions)
        #expect(status.title == "Helper: not responding")
        #expect(status.summary.contains("sudo launchctl kickstart -k system/\(PeerCodeSigningRequirements.helperIdentifier)"))
        #expect(status.summary.contains("can interrupt a VPN tunnel that an earlier copy of the app opened"))
        #expect(status.summary.contains("Login Items"))
        #expect(AppModel.controlToken(status) == "notResponding")
        #expect(HelperInstallWaiter.notRespondingMessage.hasSuffix(status.summary))
    }

    // MARK: The model

    /// A started model whose helper reads come from `status`, measured on a
    /// clock the test moves, with delayed reads that never fire by
    /// themselves unless `realSleep` is set.
    static func model(realSleep: Bool = false) async throws -> (UIHarness, Box) {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notRegistered, probe: nil))
        let box = Box(now: Self.t0)
        h.model.helperUnresponsiveThreshold = Self.threshold
        h.model.helperNow = { box.now }
        if !realSleep {
            h.model.helperSleep = { _ in try await Task.sleep(for: .seconds(3600)) }
        }
        return (h, box)
    }

    @MainActor final class Box {
        var now: ContinuousClock.Instant
        init(now: ContinuousClock.Instant) { self.now = now }
    }

    @Test("the shared test rigs never escalate: the real-clock rule cannot leak into tests that do not test it")
    func sharedRigsAreIsolated() async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notRegistered, probe: nil))
        let removal = try await RemovalRig.make()
        for model in [h.model, removal.model] {
            let box = Box(now: Self.t0)
            model.helperNow = { box.now }
            model.helperSleep = { _ in try await Task.sleep(for: .seconds(3600)) }
            (model === h.model ? h.status : removal.harness.status).set(Self.unreachable)
            await model.refreshHelperStatus()
            box.now = Self.t0 + .seconds(3600)
            await model.refreshHelperStatus()
            #expect(model.helperStatus == .unreachableOrUntrusted)
        }
    }

    @Test("published reads escalate within one generation, and a healthy read clears the episode and its delayed read")
    func modelEscalates() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
        #expect(h.model.helperUnresponsive == HelperUnresponsiveEpisode(generation: h.model.helperPhaseGeneration, since: Self.t0))
        #expect(h.model.helperUnresponsiveCheck != nil)

        box.now = Self.t0 + Self.threshold - .seconds(1)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
        box.now = Self.t0 + Self.threshold
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .notResponding)
        #expect(!h.model.helperStatus.allowsPrivilegedActions)

        h.status.set(FixedHelperStatusSource.ready)
        await h.model.performHelperAction(.checkAgain)
        #expect(h.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(h.model.helperUnresponsive == nil)
        #expect(h.model.helperUnresponsiveCheck == nil)
    }

    @Test("a counted read between keeps the episode's one delayed read, which still confirms it at the threshold")
    func countedReadKeepsTheDelayedRead() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let start = try #require(h.model.helperUnresponsive)
        let task = try #require(h.model.helperUnresponsiveCheck)
        box.now = Self.t0 + .seconds(10)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperUnresponsive?.countedReads == 2)
        #expect(h.model.helperUnresponsiveCheck == task)
        #expect(!task.isCancelled)

        // The delayed read scheduled for the start read still runs.
        box.now = Self.t0 + Self.threshold
        let reads = h.status.observeCount
        await h.model.checkUnresponsiveHelper(start)
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .notResponding)
    }

    @Test("a generation change restarts the count: an old episode's age never escalates a new generation")
    func generationRestartsTheCount() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        h.model.setHelperRemovalPhase(nil)
        box.now = Self.t0 + Self.threshold * 2
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
        #expect(h.model.helperUnresponsive?.since == box.now)
    }

    @Test("an ended episode's delayed read, firing during a new episode of the same generation, reads nothing and escalates nothing")
    func oldDelayedReadIsInert() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let old = try #require(h.model.helperUnresponsive)

        h.status.set(FixedHelperStatusSource.ready)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperUnresponsive == nil)

        box.now = Self.t0 + .seconds(20)
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let current = try #require(h.model.helperUnresponsive)
        #expect(current.generation == old.generation)
        #expect(current.since == box.now)

        // The old task fires late, past the old episode's threshold.
        box.now = current.since + .seconds(1)
        let reads = h.status.observeCount
        await h.model.checkUnresponsiveHelper(old)
        #expect(h.status.observeCount == reads)
        #expect(h.model.helperStatus == .unreachableOrUntrusted)

        // The current episode's own read escalates once its threshold passes.
        box.now = current.since + Self.threshold
        await h.model.checkUnresponsiveHelper(current)
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .notResponding)
    }

    @Test("advancing the phase ends the episode and cancels its delayed read before any read is published")
    func phaseAdvanceEndsTheEpisode() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let old = try #require(h.model.helperUnresponsive)
        let task = try #require(h.model.helperUnresponsiveCheck)

        h.model.advanceHelperPhase()
        #expect(h.model.helperUnresponsive == nil)
        #expect(h.model.helperUnresponsiveCheck == nil)
        #expect(task.isCancelled)

        // The old task waking now, past its threshold, neither probes nor escalates.
        box.now = old.since + Self.threshold * 2
        let reads = h.status.observeCount
        await h.model.checkUnresponsiveHelper(old)
        #expect(h.status.observeCount == reads)
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
    }

    @Test("a delayed read that wakes after the generation changed, before a new read is published, does nothing")
    func wakeUpChecksTheGeneration() async throws {
        let (h, box) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let old = try #require(h.model.helperUnresponsive)

        // A generation change seen by the wake-up check alone: the stored
        // episode and the published status still match the old episode.
        h.model.helperPhaseGeneration &+= 1
        #expect(h.model.helperUnresponsive == old)
        box.now = old.since + Self.threshold * 2
        let reads = h.status.observeCount
        await h.model.checkUnresponsiveHelper(old)
        #expect(h.status.observeCount == reads)
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
    }

    @Test("an idle app confirms notResponding with exactly one delayed read, and never polls after it")
    func idleConfirmation() async throws {
        let (h, _) = try await Self.model(realSleep: true)
        h.model.helperNow = { ContinuousClock.now }
        h.model.helperUnresponsiveThreshold = .milliseconds(150)
        h.model.helperUnresponsiveSpacing = .milliseconds(50)
        h.model.helperUnresponsiveMargin = .milliseconds(20)
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let reads = h.status.observeCount
        #expect(await eventually { h.model.helperStatus == .notResponding })
        #expect(h.status.observeCount == reads + 1)
        try await Task.sleep(for: .milliseconds(500))
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .notResponding)
    }

    @Test("quit cancels the delayed read")
    func quitCancels() async throws {
        let (h, _) = try await Self.model()
        h.status.set(Self.unreachable)
        await h.model.refreshHelperStatus()
        let task = try #require(h.model.helperUnresponsiveCheck)
        h.model.finishControlHelpers()
        #expect(task.isCancelled)
        #expect(h.model.helperUnresponsiveCheck == nil)
    }

    // MARK: helper install

    static func installRig(
        threshold: Duration, from start: HelperObservation = unreachable
    ) async throws -> (RemovalRig, HeldStatusSource) {
        let (rig, source) = try await AppControlHelperInstallTests.rig(start)
        rig.model.helperUnresponsiveThreshold = threshold
        rig.model.helperUnresponsiveSpacing = .milliseconds(50)
        return (rig, source)
    }

    @Test("install already at notResponding is refused at once, names the recovery, and registers nothing")
    func installRefusedAtEntry() async throws {
        let (rig, _) = try await AppControlHelperInstallTests.rig(Self.unreachable)
        let box = Box(now: Self.t0)
        rig.model.helperUnresponsiveThreshold = Self.threshold
        rig.model.helperNow = { box.now }
        rig.model.helperSleep = { _ in try await Task.sleep(for: .seconds(3600)) }
        rig.model.setHelperRemovalPhase(nil)
        await rig.model.refreshHelperStatus()
        box.now = Self.t0 + Self.threshold
        await rig.model.refreshHelperStatus()
        #expect(rig.model.helperStatus == .notResponding)

        let all = await AppControlHelperInstallTests.drain(rig.model.controlHelperInstall()).value
        let result = AppControlHelperInstallTests.result(all)
        #expect(result?.outcome == .refused)
        #expect(result?.helper?.state == "notResponding")
        #expect(result?.message == HelperInstallWaiter.notRespondingMessage)
        #expect(rig.harness.status.registerCount == 0)
        #expect(rig.model.controlHelperWaiters.isEmpty)
    }

    /// Ends every waiting command after `bound` unless cancelled first, so a
    /// waiter that never ends fails the test's assertions instead of hanging.
    /// The bound is no part of what is tested: long enough for a loaded host.
    static func watchdog(_ model: AppModel, _ bound: Duration = .seconds(45)) -> Task<Void, Never> {
        Task { @MainActor in
            try? await Task.sleep(for: bound)
            if !Task.isCancelled { model.finishControlHelpers() }
        }
    }

    @Test("install waiting on an unreachable helper ends refused once the threshold passes, instead of timing out")
    func installRefusedWhileWaiting() async throws {
        let (rig, _) = try await Self.installRig(threshold: .milliseconds(200))
        let watchdog = Self.watchdog(rig.model)
        defer { watchdog.cancel() }
        let all = await AppControlHelperInstallTests.drain(rig.model.controlHelperInstall()).value
        let result = AppControlHelperInstallTests.result(all)
        #expect(result?.outcome == .refused)
        #expect(result?.helper?.state == "notResponding")
        #expect(result?.message == HelperInstallWaiter.notRespondingMessage)
        #expect(AppControlHelperInstallTests.states(all).contains("unreachableOrUntrusted"))
        #expect(rig.harness.status.registerCount == 0)
        #expect(await eventually { rig.model.helperWaitLoop == nil })
    }

    /// Waits, with no real-time bound racing it, until the command's waiter
    /// has itself seen `notResponding` and three more reads after it; checks
    /// that it is still waiting; then ends it the way its lifetime does, and
    /// returns the command's frames.
    static func outlivesNotResponding(_ rig: RemovalRig, _ frames: Task<[ControlResponse], Never>) async throws -> [ControlResponse] {
        #expect(await eventually { rig.model.controlHelperWaiters.values.first?.last?.state == "notResponding" })
        let reads = rig.harness.status.observeCount
        #expect(await eventually { rig.harness.status.observeCount >= reads + 3 })
        let waiter = try #require(rig.model.controlHelperWaiters.values.first, "the waiter ended before its deadline")
        #expect(!waiter.done)
        #expect(rig.model.helperStatus == .notResponding)
        waiter.expire()
        return await frames.value
    }

    @Test("install that registers the helper itself keeps waiting through notResponding to its own deadline")
    func freshRegistrationWaits() async throws {
        let (rig, source) = try await Self.installRig(threshold: .milliseconds(200), from: AppControlHelperInstallTests.notRegistered)
        source.afterRegister = Self.unreachable
        let watchdog = Self.watchdog(rig.model)
        defer { watchdog.cancel() }
        let all = try await Self.outlivesNotResponding(rig, AppControlHelperInstallTests.drain(rig.model.controlHelperInstall()))
        let result = AppControlHelperInstallTests.result(all)
        #expect(result?.outcome == .timedOut, "result: \(String(describing: result))")
        #expect(result?.helper?.state == "notResponding", "result: \(String(describing: result))")
        #expect(AppControlHelperInstallTests.states(all).contains("notResponding"))
        #expect(rig.harness.status.registerCount == 1)
    }

    @Test("install that waits on an approval keeps waiting through notResponding too")
    func approvalWaitWaits() async throws {
        let (rig, _) = try await Self.installRig(threshold: .milliseconds(200), from: AppControlHelperInstallTests.needsApproval)
        let watchdog = Self.watchdog(rig.model)
        defer { watchdog.cancel() }
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        rig.harness.status.set(Self.unreachable)
        let all = try await Self.outlivesNotResponding(rig, frames)
        let result = AppControlHelperInstallTests.result(all)
        #expect(result?.outcome == .timedOut, "result: \(String(describing: result))")
        #expect(result?.helper?.state == "notResponding", "result: \(String(describing: result))")
        #expect(AppControlHelperInstallTests.states(all).contains("notResponding"))
    }

    @Test("install below the threshold keeps waiting, and ends ready when the helper answers")
    func installBelowThresholdWaits() async throws {
        let (rig, _) = try await Self.installRig(threshold: .seconds(3600))
        let frames = AppControlHelperInstallTests.drain(rig.model.controlHelperInstall())
        #expect(await eventually { rig.model.helperWaitLoop != nil })
        try await Task.sleep(for: .milliseconds(200))
        #expect(rig.model.helperStatus == .unreachableOrUntrusted)
        rig.harness.status.set(FixedHelperStatusSource.ready)
        #expect(AppControlHelperInstallTests.result(await frames.value)?.outcome == .ready)
    }

    // MARK: Over the socket

    @Test("over the real socket and client: install on a helper that never answers ends refused with notResponding")
    func overTheSocket() async throws {
        let (rig, _) = try await Self.installRig(threshold: .milliseconds(200))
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
        let watchdog = Self.watchdog(rig.model)
        defer { watchdog.cancel() }

        let answer = try #require(try await onOwnThread {
            Result { () throws(ControlClientError) in try client.helper(.helperInstall, deadline: nil) { _ in true } }
        }.get())
        #expect(answer.outcome == .refused)
        #expect(answer.helper?.state == "notResponding")
        #expect(answer.message == HelperInstallWaiter.notRespondingMessage)
        let status = try await onOwnThread { Result { () throws(ControlClientError) in try client.status() } }.get()
        #expect(status.app.helper == "notResponding")
    }
}

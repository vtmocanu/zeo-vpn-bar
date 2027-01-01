import Foundation
import HelperClient
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// What the app says while the helper is paused and one of its VPNs still has
/// an open cleanup.
@MainActor
@Suite("Cleanup that holds the helper")
struct CleanupHoldTests {
    static let paused = HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 1))
    nonisolated static func owed(_ code: CleanupFailureCode = .internalFailure) -> ProfileRuntimeState {
        .cleanupPending(CleanupSummary(scope: .leaseRelease, retryable: code.isRetryable, failures: [.helper(code)]))
    }

    /// Two VPNs with a paused helper; the first one is in `state`. No extra
    /// status read comes by itself.
    static func rig(_ state: ProfileRuntimeState) async throws -> (UIHarness, VPNProfile, VPNProfile) {
        let a = try UIFixtures.profile("Work VPN")
        let b = try UIFixtures.profile("Lab")
        let h = try await UIHarness.make(profiles: [a, b])
        h.model.helperSleep = { _ in try await Task.sleep(for: .seconds(3600)) }
        h.model.runtimeStates[a.id] = state
        h.status.set(Self.paused)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .paused)
        return (h, a, b)
    }

    @Test("the VPN with the open cleanup and the other one each say why they wait")
    func texts() async throws {
        let (h, a, b) = try await Self.rig(Self.owed())
        #expect(h.model.cleanupHold == CleanupHold(ids: [a.id], names: ["Work VPN"]))
        #expect(h.model.connectControl(for: a) == .unavailable(.ownCleanupOpen))
        #expect(h.model.connectControl(for: b) == .unavailable(.waitsForCleanup(["Work VPN"])))

        let own = StatusCardDisplay(state: Self.owed(), control: h.model.connectControl(for: a))
        #expect(own.title == "Cleanup not finished")
        #expect(own.body == [
            "A route or a DNS setting of this VPN may still be in place.",
            "This VPN's last connection is not cleaned up yet. Wait a few seconds. If nothing changes, choose Retry Cleanup on this VPN's page. "
                + "Once the cleanup has succeeded, you can try to connect again.",
        ])
        #expect(own.actions.isEmpty)

        let text = "The helper accepts no new connections now. The likely reason: the last connection of Work VPN is not cleaned up yet. "
            + "Wait a few seconds. If nothing changes, retry the cleanup of Work VPN."
        #expect(StatusCardDisplay(state: .disconnected, control: h.model.connectControl(for: b)).body == [text])
        // A start that the helper refused keeps its own text; the reason follows.
        let refused = StatusCardDisplay(state: .failed(.launchFailed), control: h.model.connectControl(for: b))
        #expect(refused.body.last == text && refused.actions.isEmpty)
        #expect(AppModel.controlRefusal(h.model.connectControl(for: b)) == text)
        await h.model.stop()
    }

    @Test("with the helper ready, an open cleanup promises no connection, and Connect stays")
    func ready() {
        let card = StatusCardDisplay(state: Self.owed(), control: .connect)
        #expect(card.body.last == CleanupHold.own)
        #expect(!card.body.joined().contains("You can still connect"))
        #expect(card.actions == [.connect])
    }

    @Test("the Helper page names the VPN and offers no Resume; every other pause keeps it")
    func helperPage() async throws {
        let (h, _, _) = try await Self.rig(Self.owed())
        let page = HelperPageDisplay(model: h.model)
        #expect(page.title == "Waiting for a cleanup" && page.tone == .needsUser)
        #expect(page.body == CleanupHold.text(["Work VPN"]))
        #expect(page.actions == [.checkAgain, .removeHelper] && page.leading == nil)
        #expect(page.profileNotice == "Connecting is not possible now. Helper: waiting for a cleanup.")
        // The page's Check Again works, although "paused" alone has none.
        let reads = h.status.observeCount
        await h.model.performHelperAction(.checkAgain)
        #expect(h.status.observeCount == reads + 1)
        // Not paused: the hold says nothing.
        let hold = try #require(h.model.cleanupHold)
        #expect(HelperPageDisplay(status: .notInstalled, hold: hold) == HelperPageDisplay(status: .notInstalled))
        await h.model.stop()
    }

    @Test("no open cleanup, a permanent failure, or a deletion: the present text and Resume stay", arguments: [
        ProfileRuntimeState.disconnected, owed(.conflict),
        .cleanupPending(CleanupSummary(scope: .profileDeletion, retryable: true, failures: [.helper(.internalFailure)])),
    ])
    func otherPauses(_ state: ProfileRuntimeState) async throws {
        let (h, _, b) = try await Self.rig(state)
        #expect(h.model.cleanupHold == nil)
        #expect(h.model.connectControl(for: b) == .unavailable(.helperNotReady))
        let page = HelperPageDisplay(model: h.model)
        #expect(page == HelperPageDisplay(status: .paused))
        #expect(page.leading == .resumeHelper)
        await h.model.stop()
    }

    @Test("a removal of the helper explains the pause until the helper is ready again")
    func removal() async throws {
        let (h, _, _) = try await Self.rig(Self.owed())
        h.model.setHelperRemovalPhase(.removing)
        #expect(h.model.cleanupHold == nil)
        // Read before the removal has paused the helper: that ends nothing.
        h.status.set(FixedHelperStatusSource.ready)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .removing)
        h.status.set(Self.paused)
        // The removal failed and left the helper paused.
        h.model.setHelperRemovalPhase(nil)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .paused && h.model.cleanupHold == nil)
        #expect(HelperPageDisplay(model: h.model).actions.contains(.resumeHelper))
        h.status.set(FixedHelperStatusSource.ready)
        await h.model.refreshHelperStatus()
        #expect(h.model.cleanupHold == nil)
        h.status.set(Self.paused)
        await h.model.refreshHelperStatus()
        #expect(h.model.cleanupHold != nil)
        await h.model.stop()
    }

    @Test("several open cleanups are all named, with names safe to show")
    func several() async throws {
        let (h, _, b) = try await Self.rig(Self.owed())
        h.model.runtimeStates[b.id] = Self.owed()
        #expect(h.model.cleanupHold?.names == ["Work VPN", "Lab"])
        #expect(h.model.connectControl(for: b) == .unavailable(.ownCleanupOpen))
        await h.model.stop()
    }

    @Test("the status is read three more times and no more, and nothing is connected or cleaned up")
    func rereads() async throws {
        let (h, _, _) = try await Self.rig(.disconnected)
        let slept = Slept()
        h.model.helperSleep = { slept.add($0) }
        h.model.runtimeStates[h.model.profiles[0].id] = Self.owed()
        let reads = h.status.observeCount
        await h.model.refreshHelperStatus()
        #expect(await eventually { h.model.helperCleanupCheck == nil })
        #expect(h.status.observeCount == reads + 1 + CleanupHold.rereads.count)
        #expect(slept.all == CleanupHold.rereads)
        #expect(h.helper.calls.isEmpty)
        await h.model.stop()
    }

    @Test("a helper that is ready again ends the reads, and Connect returns by itself")
    func readyAgain() async throws {
        let (h, _, b) = try await Self.rig(.disconnected)
        let slept = Slept()
        let source = h.status
        h.model.helperSleep = { slept.add($0); source.set(FixedHelperStatusSource.ready) }
        h.model.runtimeStates[h.model.profiles[0].id] = Self.owed()
        await h.model.refreshHelperStatus()
        #expect(await eventually { h.model.helperCleanupCheck == nil })
        #expect(h.model.helperStatus.allowsPrivilegedActions)
        // The second wait finds nothing that holds the helper any more.
        #expect(slept.all == Array(CleanupHold.rereads.prefix(2)))
        #expect(h.model.connectControl(for: b) == .connect)
        await h.model.stop()
    }

    @Test("quitting cancels a waiting read, waits for its end, and reads nothing more")
    func quitting() async throws {
        let (h, _, _) = try await Self.rig(.disconnected)
        let (began, ended) = (Slept(), Slept())
        h.model.helperSleep = {
            began.add($0)
            try? await Task.sleep(for: .seconds(3600))
            // Slow to end: stop() must not return before this.
            for _ in 0..<200 { await Task.yield() }
            ended.add($0)
        }
        h.model.runtimeStates[h.model.profiles[0].id] = Self.owed()
        await h.model.refreshHelperStatus()
        #expect(await eventually { began.all.count == 1 })
        let reads = h.status.observeCount
        await h.model.stop()
        #expect(ended.all.count == 1)
        for _ in 0..<20 { await Task.yield() }
        #expect(h.status.observeCount == reads)
    }

    final class Slept: @unchecked Sendable {
        private let lock = NSLock()
        private var delays: [Duration] = []
        func add(_ delay: Duration) { lock.withLock { delays.append(delay) } }
        var all: [Duration] { lock.withLock { delays } }
    }
}

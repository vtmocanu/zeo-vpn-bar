import AppControl
import AppKit
import Foundation
import ProfileStore
import SwiftUI
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Holds every retry delay until the test releases it. A delay whose timer was
/// cancelled still ends then, as one that had just fired would.
final class HeldDelays: @unchecked Sendable {
    private let lock = NSLock()
    private var log: [Duration] = []
    private var held: [CheckedContinuation<Void, Never>] = []

    var requested: [Duration] { lock.withLock { log } }

    func sleep(_ duration: Duration) async {
        await withCheckedContinuation { continuation in
            lock.withLock {
                log.append(duration)
                held.append(continuation)
            }
        }
    }

    func release() {
        let ready = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            defer { held = [] }
            return held
        }
        for continuation in ready { continuation.resume() }
    }
}

/// PRD #47: automatic reconnect through the real model, runtime and store,
/// with a fake engine and helper.
@Suite("Automatic reconnect wiring", .timeLimit(.minutes(1)))
@MainActor
struct ReconnectWiringTests {
    @MainActor
    private struct World {
        let h: M8UIHarness
        let delays: HeldDelays
        let profile: VPNProfile

        var id: ProfileID { profile.id }
        var model: AppModel { h.model }
        var status: ReconnectStatus? { h.model.reconnect.statuses[profile.id] }
        /// Attempts that reached the helper.
        var attempts: Int { h.rig.helper.count(.create(profile.id)) }

        func cleanUp() {
            delays.release()
            try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory)
        }
    }

    private static func world(enabled: Bool = true) async throws -> World {
        let profile = try UIFixtures.profile("Profile A")
        let delays = HeldDelays()
        let h = try await M8UIHarness.make(profiles: [profile]) { model in
            model.reconnectSleep = { await delays.sleep($0) }
        }
        if enabled { #expect(await h.model.setReconnectAutomatically(true, for: profile.id) == nil) }
        return World(h: h, delays: delays, profile: profile)
    }

    /// Brings up the attempt that is current or about to be.
    private static func bringUp(_ w: World, after old: AttemptID? = nil) async throws -> M8EngineSession {
        #expect(await eventually {
            guard let attempt = w.model.runtimeStates[w.id]?.attemptID, attempt != old else { return false }
            return w.h.engine.session(attempt) != nil
        })
        let attempt = try #require(w.model.runtimeStates[w.id]?.attemptID)
        let session = try #require(w.h.engine.session(attempt))
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await w.h.wait(w.id, for: .connected(attempt)))
        return session
    }

    /// Connects by hand and drops the tunnel, up to the waiting retry.
    private static func dropped(_ w: World) async throws -> M8EngineSession {
        #expect(await w.model.connect(w.id) != nil)
        let session = try await bringUp(w)
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { !w.delays.requested.isEmpty })
        guard case .waiting(number: 1, next: _)? = w.status else {
            Issue.record("no retry is waiting")
            return session
        }
        return session
    }

    private static func settle() async {
        try? await Task.sleep(for: .milliseconds(50))
    }

    @Test("with the option off, a drop starts nothing")
    func offByDefault() async throws {
        let w = try await Self.world(enabled: false)
        defer { w.cleanUp() }
        await w.model.connect(w.id)
        let session = try await Self.bringUp(w)
        session.emit(.failed(.gatewayUnreachable))
        #expect(await w.h.wait(w.id, for: .failed(.gatewayUnreachable)))
        await Self.settle()
        #expect(w.delays.requested.isEmpty)
        #expect(w.status == nil)
        #expect(w.attempts == 1)
    }

    @Test("a drop waits 2 seconds, then connects again as a new attempt")
    func reconnects() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let first = try await Self.dropped(w)
        #expect(w.delays.requested == [.seconds(2)])
        #expect(w.attempts == 1)
        w.delays.release()
        let second = try await Self.bringUp(w, after: first.attemptID)
        #expect(second.attemptID != first.attemptID)
        #expect(w.status == nil)
        #expect(w.attempts == 2)
        await w.model.disconnect(w.id)
        await Self.settle()
        #expect(w.status == nil)
        #expect(w.attempts == 2)
    }

    /// The world with a fake notification centre, and the wait of a restored
    /// connection under the test's control.
    private static func notifying() async throws -> (World, FakeDelivery, hold: HeldDelays) {
        let w = try await world(), delivery = FakeDelivery(), hold = HeldDelays()
        delivery.current = .allowed
        w.model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        w.model.applyNotificationProfiles()
        w.model.reconnectionHold = { await hold.sleep(.seconds(60)) }
        return (w, delivery, hold)
    }

    private static func titles(_ delivery: FakeDelivery) -> [String] { delivery.shown.values.map(\.title) }

    @Test("a drop, a failed retry and the end of the retries give two notifications")
    func gaveUpNotification() async throws {
        let (w, delivery, hold) = try await Self.notifying()
        defer { hold.release(); w.cleanUp() }
        let first = try await Self.dropped(w)
        #expect(await eventually { Self.titles(delivery) == ["A VPN disconnected"] })
        w.delays.release()
        #expect(await eventually {
            guard let attempt = w.model.runtimeStates[w.id]?.attemptID, attempt != first.attemptID else { return false }
            return w.h.engine.session(attempt) != nil
        })
        let attempt = try #require(w.model.runtimeStates[w.id]?.attemptID)
        try #require(w.h.engine.session(attempt)).emit(.failed(.sessionRejected))
        #expect(await eventually { Self.titles(delivery) == ["A VPN stays disconnected"] })
        #expect(delivery.presented == 2 && hold.requested.isEmpty)
    }

    @Test("a certificate that does not open ends the retries: the same saved passphrase would fail again")
    func certificatePassphraseEndsTheRetries() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let first = try await Self.dropped(w)
        w.delays.release()
        #expect(await eventually {
            guard let attempt = w.model.runtimeStates[w.id]?.attemptID, attempt != first.attemptID else { return false }
            return w.h.engine.session(attempt) != nil
        })
        let attempt = try #require(w.model.runtimeStates[w.id]?.attemptID)
        try #require(w.h.engine.session(attempt)).emit(.failed(.certificatePassphrase))
        #expect(await eventually { w.status == .stopped(.policy(.causeNotEligible(.certificatePassphrase))) })
    }

    /// #127: the runtime's events reach the sounds.
    @Test("a drop sounds only after its wait, and the connection after it then too", arguments: [true, false])
    func sounds(lasts: Bool) async throws {
        let (w, delivery, hold) = try await Self.notifying()
        let drop = HeldDelays()
        defer { hold.release(); drop.release(); w.cleanUp() }
        let preferences = try #require(w.model.localPreferences)
        w.model.applyNotificationSettings(preferences)
        w.model.notifications.sounds.untilGathered = {}
        w.model.notifications.sounds.untilDropHeld = { await drop.sleep(.seconds(5)) }
        let first = try await Self.dropped(w)
        #expect(await eventually { drop.requested == [.seconds(5)] && delivery.played == [.connected] })
        if lasts {
            drop.release()
            #expect(await eventually { delivery.played == [.connected, .dropped] })
        }
        w.delays.release()
        _ = try await Self.bringUp(w, after: first.attemptID)
        if lasts {
            #expect(await eventually { delivery.played == [.connected, .dropped, .connected] })
        } else {
            drop.release()
            await Self.settle()
            #expect(delivery.played == [.connected])
        }
        await w.model.disconnect(w.id)
        await Self.settle()
        #expect(delivery.played.count == (lasts ? 3 : 1))
    }

    @Test("a restored connection is told after its minute, and not if it dropped before", arguments: [true, false])
    func reconnectedNotification(holds: Bool) async throws {
        let (w, delivery, hold) = try await Self.notifying()
        defer { hold.release(); w.cleanUp() }
        let first = try await Self.dropped(w)
        #expect(await eventually { delivery.presented == 1 })
        w.delays.release()
        let second = try await Self.bringUp(w, after: first.attemptID)
        #expect(await eventually { hold.requested == [.seconds(60)] && delivery.shown.isEmpty })
        if !holds {
            second.emit(.failed(.gatewayUnreachable))
            #expect(await eventually { Self.titles(delivery) == ["A VPN disconnected"] })
        }
        #expect(w.model.notifications.restoredConnection(of: w.id) == (holds ? second.attemptID : nil))
        if holds {
            hold.release()
            #expect(await eventually { Self.titles(delivery) == ["A VPN reconnected"] })
            await w.model.disconnect(w.id)
            #expect(await eventually { delivery.shown.isEmpty })
        }
        #expect(delivery.presented == 2)
    }

    @Test("a restored connection that dropped is not told while the app has not heard of the drop")
    func dropOnItsWay() async throws {
        let (w, _, hold) = try await Self.notifying()
        defer { hold.release(); w.cleanUp() }
        let first = try await Self.dropped(w)
        w.delays.release()
        let second = try await Self.bringUp(w, after: first.attemptID)

        /// Notifications that heard of the connection and of nothing since.
        func behind() -> NotificationDispatcher {
            let dispatcher = NotificationDispatcher(delivery: FakeDelivery(), settle: {})
            w.model.notifications = dispatcher
            w.model.applyNotificationProfiles()
            dispatcher.automaticTryWillStart(w.id, second.attemptID)
            dispatcher.handle { $0.stateChanged(w.id, .connected(second.attemptID), visible: $1) }
            return dispatcher
        }
        let up = behind()
        await w.model.connectionHeld(w.id, second.attemptID)
        #expect(up.restoredConnection(of: w.id) == nil)

        second.emit(.failed(.gatewayUnreachable))
        #expect(await w.h.wait(w.id, for: .failed(.gatewayUnreachable)))
        let down = behind()
        await w.model.connectionHeld(w.id, second.attemptID)
        // Still not told, so nothing was posted.
        #expect(down.restoredConnection(of: w.id) == second.attemptID)
    }

    @Test("nothing is told while the engine repairs the tunnel, and the page then does not show a connection")
    func repairAtTheEndOfTheMinute() async throws {
        let (w, _, hold) = try await Self.notifying()
        defer { hold.release(); w.cleanUp() }
        let first = try await Self.dropped(w)
        w.delays.release()
        let second = try await Self.bringUp(w, after: first.attemptID)
        let state = ProfileRuntimeState.connected(second.attemptID)
        let page = ProfilePageProbe.Content(profileID: w.id, state: state)
        #expect(w.model.visible(onPage: page) == .init(connectedProfile: w.id))

        second.emit(.reconnecting)
        #expect(await eventually { w.model.connectionDetails[w.id]?.isReconnecting == true })
        #expect(w.model.runtimeStates[w.id] == state)
        // Drawn before the repair, and during it.
        #expect(w.model.visible(onPage: page) == .init())
        #expect(w.model.visible(onPage: .init(profileID: w.id, state: state, isRepairing: true)) == .init())
        await w.model.connectionHeld(w.id, second.attemptID)
        #expect(w.model.notifications.restoredConnection(of: w.id) == second.attemptID)

        second.emit(.metadataReceived(try ConnectionDetailsUITests.metadata()))
        #expect(await eventually { w.model.connectionDetails[w.id]?.isReconnecting == false })
        #expect(w.model.visible(onPage: .init(profileID: w.id, state: state, isRepairing: true)) == .init())
        #expect(hold.requested.count == 1)
        await w.model.connectionHeld(w.id, second.attemptID)
        #expect(w.model.notifications.restoredConnection(of: w.id) == nil)
    }

    /// PRD #92.
    @Test("a profile hidden in the popup shows while a retry waits or runs, and is hidden again once it is idle")
    func hiddenDuringRetry() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        #expect(await w.model.setHiddenInPopup(true, for: w.id) == nil)
        #expect(w.model.popoverDisplay.content == .allHidden)
        func shownPhase() -> ConnectionPhase? {
            guard case .rows(let rows) = w.model.popoverDisplay.content else { return nil }
            return rows.first?.phase
        }
        let first = try await Self.dropped(w)
        #expect(shownPhase() == .reconnecting)
        // The retry alone keeps the row, whatever the state beside it says.
        let ended = w.model.runtimeStates[w.id]
        w.model.runtimeStates[w.id] = .disconnected
        #expect(shownPhase() == .reconnecting)
        w.model.runtimeStates[w.id] = ended

        w.delays.release()
        #expect(await eventually { w.status == .trying(number: 1) && w.model.runtimeStates[w.id]?.attemptID != first.attemptID })
        #expect(shownPhase() == .reconnecting)
        _ = try await Self.bringUp(w, after: first.attemptID)
        #expect(shownPhase() == .up)
        await w.model.disconnect(w.id)
        #expect(await eventually { w.model.popoverDisplay.content == .allHidden })
    }

    @Test("owed cleanup stops automatic reconnect, although the cause alone would allow it")
    func owedCleanup() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.id)
        let session = try await Self.bringUp(w)
        w.h.rig.helper.setReleaseReply(.failed(.unavailable))
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { w.status == .stopped(.policy(.cleanupUnconfirmed)) })
        guard case .cleanupPending? = w.model.runtimeStates[w.id] else {
            Issue.record("cleanup is not shown as pending")
            return
        }
        #expect(w.delays.requested.isEmpty)
        #expect(w.attempts == 1)
    }

    enum Stop: CaseIterable {
        case disconnect, toolDisconnect, optionOff, edit, toolRename, delete, helperRemoval, quit, terminate
    }

    @Test("everything that stops the profile also cancels a waiting retry", arguments: Stop.allCases)
    func stops(_ stop: Stop) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        _ = try await Self.dropped(w)
        switch stop {
        case .disconnect: await w.model.disconnect(w.id)
        case .toolDisconnect:
            _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profile.displayName))
        case .optionOff: #expect(await w.model.setReconnectAutomatically(false, for: w.id) == nil)
        case .edit:
            var draft = ProfileDraft(w.profile)
            draft.displayName = "Profile C"
            #expect(await w.model.save(draft, mode: .edit(w.id)) == .saved(w.id))
        case .toolRename: _ = await w.model.controlRenameProfile(w.id.rawValue, to: "Profile C")
        case .delete: await w.model.deleteProfile(w.id)
        case .helperRemoval: _ = await w.model.removeHelper(ledgerPolicy: .requireEmpty)
        case .quit: w.model.acceptQuit()
        case .terminate: AppControlEndpoint.shutDown(model: w.model, endpoint: nil)
        }
        #expect(w.status == nil)
        // The delay ends late, as if its timer had already fired.
        w.delays.release()
        await Self.settle()
        #expect(w.attempts == 1)
        #expect(w.status == nil)
    }

    @Test("a manual Connect replaces a waiting retry: one new attempt, not two", arguments: [false, true])
    func manualConnectWins(tool: Bool) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let first = try await Self.dropped(w)
        if tool {
            _ = w.model.controlAnswer(ControlRequest(operation: .connect, profile: w.profile.displayName))
        } else {
            await w.model.connect(w.id)
        }
        #expect(w.status == nil)
        let second = try await Self.bringUp(w, after: first.attemptID)
        w.delays.release()
        await Self.settle()
        #expect(w.attempts == 2)
        #expect(w.model.runtimeStates[w.id] == .connected(second.attemptID))
    }

    @Test("while the app shows examples, the user's VPN drops, reconnects and reports as usual, and the examples do not notice")
    func duringDemo() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let place = UIFixtures.makeBase()
        defer { try? FileManager.default.removeItem(at: place) }
        let shown = ShownModel(own: w.model) { try await DemoComposition.start(in: place, quit: $0) }
        #expect(await w.model.connect(w.id) != nil)
        let first = try await Self.bringUp(w)
        await shown.turnOn()
        #expect(shown.phase == .on)
        let demo = shown.model
        // What `zeovpn status` gets from the running app, over its own socket.
        let base = try ShortTemporaryDirectory()
        defer { base.remove() }
        let location = ControlEndpointLocation(directory: base.path + "/ep")
        var limits = ControlServer.Limits.standard
        limits.requestTimeoutSeconds = 60
        let server = ControlServer(listener: try ControlListener(location: location), handler: AppControlHandler(model: shown.own), limits: limits)
        try server.start()
        defer { _ = server.stop(timeout: 1, waitingFor: .followers) }
        func reported() async throws -> [ControlProfileStatus] {
            try await offPoolTask { try ControlSocketClient(location: location, answerTimeoutSeconds: 60).status().profiles }.value
        }
        first.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { !w.delays.requested.isEmpty })
        #expect(await eventually { shown.ownTrouble == .init(disconnected: 1) })
        let failed = try await reported()
        #expect(failed.map(\.name) == [w.profile.displayName] && failed.first?.state == "failed" && failed.first?.reconnect?.number == 1)
        w.delays.release()
        let second = try await Self.bringUp(w, after: first.attemptID)
        #expect(await eventually { shown.ownTrouble == .init() })
        let connected = try await reported()
        #expect(connected.map(\.name) == [w.profile.displayName] && connected.first?.state == "connected")
        #expect(shown.model === demo && demo.runtimeStates[w.id] == nil && !demo.profiles.contains { $0.id == w.id })
        shown.turnOff()
        await shown.ending?.value
        #expect(shown.model === w.model && w.model.runtimeStates[w.id] == .connected(second.attemptID))
        await w.model.disconnect(w.id)
    }

    @Test("status reports the waiting retry, and zeovpn disconnect says that it cancelled it")
    func commandLine() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        #expect(w.model.controlStatus(of: w.profile).reconnect == nil)
        _ = try await Self.dropped(w)
        let now = ReconnectClockReading.current()
        w.model.reconnectNow = { now }
        guard case .waiting(_, let next)? = w.status else { return }
        let seconds = ReconnectText.seconds(until: next, from: now.continuous)
        #expect((0...2).contains(seconds))
        let status = w.model.controlStatus(of: w.profile)
        #expect(status.state == "failed")
        #expect(status.reconnect?.number == 1)
        #expect(status.reconnect?.limit == 5)
        #expect(status.reconnect?.secondsToNext == seconds)
        #expect(status.reconnect?.text.hasPrefix("Reconnecting, try 1 of 5") == true)
        #expect(status.reconnectStopped == nil)

        func disconnect() async -> ControlActionResult? {
            AppControlActionTests.result(await AppControlActionTests.drain(
                w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profile.displayName))
            ))
        }
        let first = await disconnect()
        #expect(first?.outcome == .failed)
        #expect(first?.message == "The waiting automatic reconnect was cancelled.")
        #expect(w.model.controlStatus(of: w.profile).reconnect == nil)
        // Nothing left to cancel: the answer is the same as before PRD #47.
        #expect(await disconnect()?.message == nil)
    }

    @Test("the popover shows the waiting retry, and its Cancel ends it")
    func popoverCancel() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        _ = try await Self.dropped(w)
        let waiting = try #require(w.model.popoverRows.first)
        #expect(waiting.line == "Reconnecting, try 1 of 5")
        #expect(waiting.primary == .cancel)
        #expect(w.model.shownReconnect(w.id) == w.status)
        let page = NSHostingView(rootView: ReconnectStatusView(model: w.model, profileID: w.id))
        page.layoutSubtreeIfNeeded()
        #expect(page.fittingSize.height > 0)

        await PopoverActions(model: w.model).perform(.disconnect, on: w.id)
        #expect(w.status == nil)
        let cancelled = try #require(w.model.popoverRows.first)
        #expect(cancelled.mark == .failed)
        #expect(cancelled.primary == .connect)
        w.delays.release()
        await Self.settle()
        #expect(w.attempts == 1)
    }

    @Test("a stopped sequence is reported with its reason and never as a retry")
    func commandLineStopped() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.id)
        let session = try await Self.bringUp(w)
        session.emit(.failed(.sessionRejected))
        #expect(await eventually { w.status == .stopped(.policy(.causeNotEligible(.sessionRejected))) })
        let status = w.model.controlStatus(of: w.profile)
        #expect(status.reconnect == nil)
        #expect(status.reconnectStopped == "Not reconnecting: the gateway ended the session; sign in again")
    }

    @Test("the wait is shown in whole seconds, rounded up, and every stop has its own text")
    func texts() {
        let now = ContinuousClock.now
        func waiting(_ left: Duration) -> String {
            ReconnectText.status(.waiting(number: 2, next: now.advanced(by: left)), at: now)
        }
        #expect(waiting(.milliseconds(4_200)) == "Reconnecting, try 2 of 5, in 5 s")
        #expect(waiting(.seconds(5)) == "Reconnecting, try 2 of 5, in 5 s")
        #expect(waiting(.zero) == "Reconnecting, try 2 of 5")
        #expect(waiting(.seconds(-3)) == "Reconnecting, try 2 of 5")
        #expect(ReconnectText.status(.trying(number: 3), at: now) == "Reconnecting, try 3 of 5")
        let stops: [ReconnectStop] = [
            .policy(.triesUsed), .policy(.hourlyLimit(.tries)), .policy(.hourlyLimit(.signInAttempts)),
            .policy(.cleanupUnconfirmed), .policy(.causeNotEligible(.engineExited)), .needsUser,
            .connectUnavailable(.unavailable(.helperNotReady)), .connectUnavailable(.notInstalled(.openVPN)), .refused,
        ]
        #expect(ReconnectText.stopped(stops[0]) == "Gave up after 5 tries")
        #expect(Set(stops.map(ReconnectText.stopped)).count == stops.count)
    }

    @Test("a withdrawn start is refused by the runtime and leaves no message", arguments: [true, false])
    func withdrawnStart(automatic: Bool) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let permit = ReconnectPermit()
        permit.revoke()
        #expect(await w.model.startAttempt(
            w.id, promptingFor: [], attemptID: AttemptID(), permit: permit, automatic: automatic
        ) == .withdrawn)
        #expect(w.model.profileMessages[w.id] == nil)
        #expect(w.attempts == 0)
    }

    @Test("a try that asked the user and was cancelled does not clear a newer message")
    func cancelledTryKeepsTheMessage() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let first = try await Self.dropped(w)
        let (gate, open) = AsyncStream.makeStream(of: Void.self)
        defer { open.finish() }
        let form = try GatewayChallengeUITests.form()
        // Asks from inside start, so the try's own call stays suspended.
        w.h.engine.onStart { session in
            session.emit(.authenticationChallenge(form))
            for await _ in gate {}
        }
        w.delays.release()
        #expect(await eventually { w.status == .stopped(.needsUser) })
        let attempt = try #require(w.model.runtimeStates[w.id]?.attemptID)
        #expect(attempt != first.attemptID)
        #expect(w.model.connectionStarts[w.id] == 1)
        await w.model.disconnect(w.id)
        #expect(await w.h.wait(w.id, for: .failed(.userCancelled)))

        w.model.profileMessages[w.id] = .promptNoLongerActive
        open.finish()
        #expect(await eventually { w.model.connectionStarts[w.id] == nil })
        #expect(w.model.profileMessages[w.id] == .promptNoLongerActive)
    }

    @Test("an automatic try is refused while the runtime owes cleanup the app does not show yet")
    func cleanupOwedUnseen() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.id)
        let session = try await Self.bringUp(w)
        w.h.rig.helper.setReleaseReply(.failed(.unavailable))
        session.emit(.failed(.gatewayUnreachable))
        #expect(await eventually {
            if case .cleanupPending? = w.model.runtimeStates[w.id] { return true }
            return false
        })
        // As when the retry was sent just before that state arrived.
        w.model.runtimeStates[w.id] = .failed(.gatewayUnreachable)
        #expect(w.model.connectControl(for: w.profile) == .connect)
        #expect(await w.model.startAttempt(
            w.id, promptingFor: [], attemptID: AttemptID(), permit: ReconnectPermit(), automatic: true
        ) == .refused(.runtime(.cleanupOwed)))
        #expect(w.attempts == 1)
    }

    /// Waits without giving up the main actor, so the model sees no new state.
    private static func holdMainActor(until condition: () -> Bool) -> Bool {
        for _ in 0..<2_000 {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.005)
        }
        return condition()
    }

    @Test("zeovpn disconnect ends a Connect the runtime admitted before the app shows it", .offCooperativePool)
    func disconnectAfterAdmission() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let (id, coordinator, attempt) = (w.id, w.model.coordinator, AttemptID())
        let permit = w.model.beginManualConnect(id, attempt).permit
        // Off the main actor, as the runtime's side of a Connect runs, and off
        // the shared threads, because this test holds the main actor for it.
        let admitted = offPoolTask {
            try await coordinator.connect(profileID: id, attemptID: attempt, stillWanted: { permit.isValid })
        }
        #expect(Self.holdMainActor { w.attempts == 1 })
        #expect(w.model.runtimeStates[id]?.attemptID == nil)
        _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profile.displayName))

        #expect(try await admitted.value == attempt)
        #expect(await w.h.wait(id, for: .failed(.userCancelled)))
        #expect(await coordinator.state(of: id).attemptID == nil)
        #expect(w.attempts == 1)
    }

    @Test("zeovpn disconnect right after zeovpn connect wins, before the connect reached the runtime")
    func disconnectBeforeTheConnectRuns() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        // Both on the main actor with no suspension between them.
        let connect = w.model.controlAnswer(ControlRequest(operation: .connect, profile: w.profile.displayName))
        _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profile.displayName))
        let result = AppControlActionTests.result(await AppControlActionTests.drain(connect))
        #expect(result?.outcome == .refused)
        #expect(result?.message == UIText.runtime(.startWithdrawn))
        #expect(w.attempts == 0)
    }

    enum Withdrawal: CaseIterable {
        case disconnect, toolDisconnect, quit, delete, storageRecovery
    }

    @Test("everything that withdraws a Connect on its way leaves no attempt and no message",
          arguments: Withdrawal.allCases)
    func withdrawsAManualConnect(_ withdrawal: Withdrawal) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let attempt = AttemptID()
        let begun = w.model.beginManualConnect(w.id, attempt)
        #expect(begun.permit.isValid)
        switch withdrawal {
        case .disconnect: await w.model.disconnect(w.id)
        case .toolDisconnect:
            _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profile.displayName))
        case .quit: w.model.acceptQuit()
        case .delete: await w.model.deleteProfile(w.id)
        case .storageRecovery:
            try Data("{".utf8).write(
                to: AccFixtures.storeDirectory(w.h.rig.paths).appendingPathComponent("profiles.json")
            )
            await w.model.loadStores()
            guard case .recovery = w.model.storeStatus else {
                Issue.record("not in recovery")
                return
            }
        }
        #expect(!begun.permit.isValid)

        let start = await w.model.connect(w.id, attemptID: attempt, begun: begun)
        switch withdrawal {
        case .quit: #expect(start == .refused(.runtime(.appQuitting)))
        case .disconnect, .toolDisconnect, .delete, .storageRecovery: #expect(start == .withdrawn)
        }
        #expect(w.attempts == 0)
        #expect(w.model.profileMessages[w.id] == nil)
        #expect(w.model.runtimeStates[w.id]?.attemptID == nil)
        if case .failed? = w.model.runtimeStates[w.id] { Issue.record("shown as failed") }
    }

    /// A Connect that already waits for a withdrawn try to end.
    private static func waitingConnect(
        _ w: World, ending: AttemptID = AttemptID()
    ) async -> (Task<AttemptStart?, Never>, finish: () -> Void) {
        let (gate, open) = AsyncStream.makeStream(of: Void.self)
        let attempt = AttemptID()
        let begun = AppModel.ManualConnect(
            permit: w.model.reconnect.manualAttemptRequested(w.id, attempt),
            ending: EndingTry(attemptID: ending, task: Task { for await _ in gate {} })
        )
        let connecting = Task { await w.model.connect(w.id, attemptID: attempt, begun: begun) }
        await settle()
        return (connecting, { open.finish() })
    }

    @Test("a Disconnect wins over a Connect that still waits for a withdrawn try to end")
    func disconnectDuringTheWait() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let (connecting, finish) = await Self.waitingConnect(w)
        await w.model.disconnect(w.id)
        finish()
        #expect(await connecting.value == .withdrawn)
        #expect(w.attempts == 0)
    }

    @Test("a Connect withdrawn during that wait shows no error when the settings changed too")
    func disconnectAndSettingsDuringTheWait() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let (connecting, finish) = await Self.waitingConnect(w)
        w.model.profileReadiness[w.id] = nil
        #expect(w.model.connectControl(for: w.profile) == .unavailable(.checkingSettings))
        await w.model.disconnect(w.id)
        finish()
        #expect(await connecting.value == .withdrawn)
        #expect(w.model.profileMessages[w.id] == nil)
        #expect(w.attempts == 0)
    }

    @Test("after that wait every check runs again")
    func checksAfterTheWait() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let (connecting, finish) = await Self.waitingConnect(w)
        w.model.helperStatus = .unavailable
        finish()
        #expect(await connecting.value == nil)
        #expect(w.attempts == 0)
    }

    @Test("after that wait only the ended try's own late state is ignored", arguments: [true, false])
    func staleStateAfterTheWait(own: Bool) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let ending = AttemptID()
        let (connecting, finish) = await Self.waitingConnect(w, ending: ending)
        w.model.runtimeStates[w.id] = .connecting(own ? ending : AttemptID())
        finish()
        let start = await connecting.value
        #expect((start != nil) == own)
        #expect(w.attempts == (own ? 1 : 0))
    }

    @Test("a drop reported while the option is being turned off starts nothing")
    func dropWhileTurningOff() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.id)
        let session = try await Self.bringUp(w)
        let (gate, open) = AsyncStream.makeStream(of: Void.self)
        defer { open.finish() }
        var held = false
        w.model.beforePreferencesReadback = {
            held = true
            for await _ in gate {}
        }
        let off = Task { await w.model.setReconnectAutomatically(false, for: w.id) }
        #expect(await eventually { held })
        // The model still has the old value.
        #expect(w.model.localPreferences?.reconnectAutomatically(w.id) == true)
        w.model.reconnect.attemptEnded(w.id, AttemptEndReport(
            attemptID: session.attemptID, cause: .gatewayUnreachable, connectedFor: .seconds(1), cleanup: .confirmed
        ))
        #expect(w.status == nil)
        open.finish()
        #expect(await off.value == nil)
        #expect(w.model.reconnectOffRequests.isEmpty)
        await Self.settle()
        #expect(w.delays.requested.isEmpty)
        await w.model.disconnect(w.id)
    }

    @Test("the option is off by default, survives a restart and is refused by a newer settings file")
    func option() async throws {
        let w = try await Self.world(enabled: false)
        defer { w.cleanUp() }
        #expect(w.model.localPreferences?.reconnectAutomatically(w.id) == false)
        #expect(await w.model.setReconnectAutomatically(true, for: w.id) == nil)
        #expect(w.model.localPreferences?.reconnectAutomatically(w.id) == true)

        let next = w.h.rig.relaunched()
        await next.model.start()
        #expect(next.model.localPreferences?.reconnectAutomatically(w.id) == true)

        let file = AccFixtures.storeDirectory(w.h.rig.paths).appendingPathComponent("local-preferences.json")
        try Data(#"{"schemaVersion":2}"#.utf8).write(to: file)
        #expect(await next.model.setReconnectAutomatically(false, for: w.id) == .localPreferences(.newerVersion))
        #expect(next.model.localPreferences?.reconnectAutomatically(w.id) == false)
        #expect(UIMessage.localPreferences(.newerVersion).text.contains("Update the app"))
    }
}

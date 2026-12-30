import AppControl
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A clock that moves only when a test says so.
private final class LoginClock: @unchecked Sendable {
    private let lock = NSLock()
    private var time = ContinuousClock.now
    private var sleepers: [(until: ContinuousClock.Instant, continuation: CheckedContinuation<Void, Never>)] = []

    var now: ContinuousClock.Instant { lock.withLock { time } }
    var isWaiting: Bool { lock.withLock { !sleepers.isEmpty } }

    func sleep(_ duration: Duration) async {
        await withCheckedContinuation { continuation in
            lock.withLock { sleepers.append((time.advanced(by: duration), continuation)) }
        }
    }

    func advance(_ seconds: Double) {
        let due = lock.withLock {
            time = time.advanced(by: .seconds(seconds))
            let due = sleepers.filter { $0.until <= time }
            sleepers.removeAll { $0.until <= time }
            return due
        }
        due.forEach { $0.continuation.resume() }
    }
}

private final class FakeNetworkPath: NetworkPathSource, @unchecked Sendable {
    private let lock = NSLock()
    private var usable: Bool
    init(_ usable: Bool) { self.usable = usable }
    func set(_ value: Bool) { lock.withLock { usable = value } }
    func isUsable() async -> Bool { lock.withLock { usable } }
}

/// PRD #54: connecting at login through the real model, runtime and store,
/// with a fake engine, helper, login item, network and clock.
@Suite("Connect at login", .timeLimit(.minutes(1)))
@MainActor
struct LoginConnectTests {
    @MainActor
    private struct World {
        let h: M8UIHarness
        let item: FakeLoginItem
        let network: FakeNetworkPath
        let clock: LoginClock
        let profiles: [VPNProfile]

        var model: AppModel { h.model }
        var a: ProfileID { profiles[0].id }
        var b: ProfileID { profiles[1].id }
        /// Attempts that reached the helper.
        func attempts(_ id: ProfileID) -> Int { h.rig.helper.count(.create(id)) }

        /// As right after a start of the app: what the test did before it does
        /// not count as the user taking over.
        func login() {
            model.reconnect.loginWithdrawn = []
            model.reconnect.allLoginWithdrawn = false
            model.planLoginConnects(launchedAt: clock.now)
        }

        /// Lets the plan look again after this time, and waits until it has.
        func pass(_ seconds: Double) async {
            #expect(await eventually { clock.isWaiting || model.reconnect.loginPlan == nil })
            clock.advance(seconds)
            #expect(await eventually { clock.isWaiting || model.reconnect.loginPlan == nil })
        }

        func cleanUp() {
            model.reconnect.disarmAll()
            clock.advance(100_000)
            try? FileManager.default.removeItem(at: h.rig.paths.baseDirectory)
        }
    }

    private static func world(network: Bool = true, openedAtLogin: Bool? = true, measured: Bool = true) async throws -> World {
        let profiles = [try UIFixtures.profile("Profile A"), try UIFixtures.profile("Profile B")]
        let item = FakeLoginItem(.on), path = FakeNetworkPath(network), clock = LoginClock()
        let h = try await M8UIHarness.make(profiles: profiles, beforeStart: { model in
            model.openedAtLogin = openedAtLogin
            model.loginMarkIsMeasured = measured
            model.loginNow = { clock.now }
            model.loginSleep = { await clock.sleep($0) }
        }, adjust: {
            $0.loginItem = item
            $0.networkPath = path
        })
        for profile in profiles { #expect(await h.model.setConnectAtLogin(true, for: profile.id) == nil) }
        return World(h: h, item: item, network: path, clock: clock, profiles: h.model.profiles)
    }

    private static func session(_ w: World, _ id: ProfileID) async throws -> M8EngineSession {
        #expect(await eventually { w.model.runtimeStates[id]?.attemptID.flatMap { w.h.engine.session($0) } != nil })
        return try #require(w.model.runtimeStates[id]?.attemptID.flatMap { w.h.engine.session($0) })
    }

    private static func settle() async { try? await Task.sleep(for: .milliseconds(50)) }

    @Test("nothing starts unless macOS marked the launch, on a measured version, with the login item on",
          arguments: [(false, true, LoginItemStatus.on), (nil, true, .on), (true, false, .on), (true, true, .off), (true, true, .approvalNeeded)])
    func noPlan(openedAtLogin: Bool?, measured: Bool, item: LoginItemStatus) async throws {
        let w = try await Self.world(openedAtLogin: openedAtLogin, measured: measured)
        defer { w.cleanUp() }
        w.item.set(item)
        await w.model.refreshLoginItem()
        w.login()
        #expect(w.model.reconnect.loginPlan == nil)
        await Self.settle()
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
        #expect(w.model.profileMessages.isEmpty)
    }

    @Test("the VPNs start one after the other: the second once the first is connected")
    func oneAfterTheOther() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        w.login()
        let first = try await Self.session(w, w.a)
        await w.pass(2)
        await w.pass(2)
        #expect(w.attempts(w.b) == 0)
        first.emit(.authenticated)
        first.emit(.connected)
        #expect(await w.h.wait(w.a, for: .connected(first.attemptID)))
        await w.pass(2)
        _ = try await Self.session(w, w.b)
        #expect(w.attempts(w.a) == 1 && w.attempts(w.b) == 1)
    }

    @Test("without a network nothing starts; it starts once there is one")
    func networkLater() async throws {
        let w = try await Self.world(network: false)
        defer { w.cleanUp() }
        w.login()
        await w.pass(2)
        await w.pass(8)
        #expect(w.attempts(w.a) == 0)
        w.network.set(true)
        await w.pass(2)
        _ = try await Self.session(w, w.a)
        #expect(w.attempts(w.a) == 1)
    }

    @Test("after two minutes nothing starts any more, and each profile says why")
    func tooLate() async throws {
        let w = try await Self.world(network: false)
        defer { w.cleanUp() }
        w.login()
        await w.pass(2)
        // The Mac slept, say: the next look comes after the deadline.
        await w.pass(200)
        #expect(w.model.reconnect.loginPlan == nil)
        #expect(w.model.profileMessages[w.a] == .notConnectedAtLogin(.noNetwork))
        #expect(w.model.profileMessages[w.b] == .notConnectedAtLogin(.noNetwork))
        w.network.set(true)
        await Self.settle()
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
    }

    @Test("owed cleanup holds the start back, and one start follows once it is confirmed")
    func owedCleanup() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.setConnectAtLogin(false, for: w.b)
        await w.model.connect(w.a)
        let old = try await Self.session(w, w.a)
        w.h.rig.helper.setReleaseReply(.failed(.unavailable))
        old.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) != nil })
        w.login()
        await w.pass(2)
        await w.pass(2)
        #expect(w.attempts(w.a) == 1)
        w.h.rig.helper.setReleaseReply(.alreadyAbsent)
        await w.model.retryCleanup(w.a)
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) == nil })
        await w.pass(2)
        #expect(await eventually { w.attempts(w.a) == 2 })
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.a) == 2)
    }

    enum Stop: CaseIterable {
        case disconnect, toolDisconnect, optionOff, editor, save, toolRename, delete
        case loginItemOff, loginItemOffInSystemSettings, helperRemoval, quit, terminate

        var stopsAll: Bool {
            switch self {
            case .loginItemOff, .loginItemOffInSystemSettings, .helperRemoval, .quit, .terminate: true
            default: false
            }
        }
    }

    @Test("whatever takes a profile over drops its waiting start", arguments: Stop.allCases)
    func stops(_ stop: Stop) async throws {
        let w = try await Self.world(network: false)
        defer { w.cleanUp() }
        w.login()
        await w.pass(2)
        #expect(w.model.reconnect.loginPlan?.waiting == [w.a, w.b])
        let profile = w.profiles[0]
        switch stop {
        case .disconnect: await w.model.disconnect(w.a)
        case .toolDisconnect: _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: profile.displayName))
        case .optionOff: #expect(await w.model.setConnectAtLogin(false, for: w.a) == nil)
        case .editor: _ = w.model.editor(for: w.a)
        case .save: _ = await w.model.save(ProfileDraft(profile), mode: .edit(w.a))
        case .toolRename: _ = await w.model.controlRenameProfile(w.a.rawValue, to: "Profile C")
        case .delete: await w.model.deleteProfile(w.a)
        case .loginItemOff: await w.model.setOpensAtLogin(false)
        case .loginItemOffInSystemSettings: w.item.set(.approvalNeeded)
        case .helperRemoval: _ = await w.model.removeHelper(ledgerPolicy: .requireEmpty)
        case .quit: w.model.acceptQuit()
        case .terminate: AppControlEndpoint.shutDown(model: w.model, endpoint: nil)
        }
        if stop.stopsAll {
            await w.pass(2)
            #expect(w.model.reconnect.loginPlan == nil)
        } else {
            #expect(w.model.reconnect.loginPlan?.waiting == [w.b])
        }
        await w.pass(200)
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
        #expect(w.model.profileMessages[w.a] == nil, "the user took over, so there is nothing to say")
        #expect((w.model.profileMessages[w.b] == nil) == stop.stopsAll)
    }

    @Test("Connect by hand replaces the waiting start: one attempt, not two")
    func manualConnect() async throws {
        let w = try await Self.world(network: false)
        defer { w.cleanUp() }
        w.login()
        await w.pass(2)
        #expect(await w.model.connect(w.a) != nil)
        w.network.set(true)
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.a) == 1)
    }

    @Test("the runtime admits no start from the deadline on, and one right before it")
    func deadlineInTheRuntime() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let late = AttemptID()
        let permit = try #require(w.model.reconnect.requestLoginStart(w.a, late))
        #expect(await w.model.startAttempt(
            w.a, promptingFor: [], attemptID: late, permit: permit, automatic: true, before: w.clock.now
        ) == .withdrawn)
        #expect(w.model.profileMessages[w.a] == nil)
        #expect(w.model.reconnect.loginStartSettled(w.a, late))
        #expect(!w.model.reconnect.loginStartSettled(w.a, late))

        let inTime = AttemptID()
        let next = try #require(w.model.reconnect.requestLoginStart(w.a, inTime))
        #expect(await w.model.startAttempt(
            w.a, promptingFor: [], attemptID: inTime, permit: next, automatic: true, before: w.clock.now.advanced(by: .nanoseconds(1))
        ) == .started(inTime))
        #expect(await eventually { !w.model.reconnect.hasLoginStart(w.a) })
    }

    /// Holds the start of A between the app's checks and the runtime.
    private static func handedOver(_ w: World) async throws -> HeldDelays {
        let hold = HeldDelays()
        w.model.loginStartHandedOver = { await hold.sleep(.zero) }
        #expect(await w.model.setConnectAtLogin(false, for: w.b) == nil)
        w.login()
        #expect(await eventually { hold.requested.count == 1 })
        #expect(w.model.reconnect.hasLoginStart(w.a))
        return hold
    }

    enum Withdrawal: CaseIterable {
        case disconnect, toolDisconnect, connect, editor, optionOff, delete, helperRemoval, quit
        case loginItemOff, loginItemOffInSystemSettings, deadline
    }

    @Test("a start on its way to the runtime ends for everything the user can do, and at the deadline",
          arguments: Withdrawal.allCases)
    func withdrawnOnItsWay(_ withdrawal: Withdrawal) async throws {
        let w = try await Self.world()
        let hold = try await Self.handedOver(w)
        defer { hold.release(); w.cleanUp() }
        var held: Task<Void, Never>?
        switch withdrawal {
        case .disconnect: await w.model.disconnect(w.a)
        case .toolDisconnect:
            _ = w.model.controlAnswer(ControlRequest(operation: .disconnect, profile: w.profiles[0].displayName))
        case .connect: #expect(await w.model.connect(w.a) != nil)
        case .editor: _ = w.model.editor(for: w.a)
        case .optionOff: #expect(await w.model.setConnectAtLogin(false, for: w.a) == nil)
        case .delete: await w.model.deleteProfile(w.a)
        case .helperRemoval: _ = await w.model.removeHelper(ledgerPolicy: .requireEmpty)
        case .quit: w.model.acceptQuit()
        case .loginItemOff:
            // It counts while macOS has not even answered the first read.
            w.item.holdNextRead()
            held = Task { await w.model.setOpensAtLogin(false) }
            #expect(await eventually { w.item.heldReads == 1 })
        case .loginItemOffInSystemSettings:
            w.item.set(.off)
            await w.model.refreshLoginItem()
        case .deadline: w.clock.advance(120)
        }
        #expect(w.model.reconnect.hasLoginStart(w.a) == (withdrawal == .deadline))
        hold.release()
        #expect(await eventually { w.model.connectionStarts[w.a] == nil })
        #expect(w.attempts(w.a) == (withdrawal == .connect ? 1 : 0))
        if withdrawal == .deadline {
            #expect(await eventually { w.model.profileMessages[w.a] == .notConnectedAtLogin(.tooLate) })
        } else {
            await Self.settle()
            #expect(w.model.profileMessages[w.a] == nil)
        }
        w.item.releaseReads()
        await held?.value
    }

    /// Waits without giving up the main actor, so the model sees no new state.
    private static func holdMainActor(until condition: () -> Bool) -> Bool {
        for _ in 0..<2_000 {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.005)
        }
        return condition()
    }

    enum DuringStart: CaseIterable { case nothing, loginItemOff, disconnect }

    @Test("what the user does while the app still starts counts, although there is no plan yet", arguments: DuringStart.allCases)
    func duringTheStart(_ action: DuringStart) async throws {
        let w = try await Self.world(network: false)
        defer { w.cleanUp() }
        let next = AppModel(dependencies: w.model.dependencies).ignoringUnresponsiveHelper()
        defer { next.reconnect.disarmAll() }
        next.openedAtLogin = true
        next.loginMarkIsMeasured = true
        next.loginNow = w.model.loginNow
        next.loginSleep = w.model.loginSleep
        // The first read of the login item is the last thing before the plan.
        w.item.holdNextRead()
        let start = Task { await next.start() }
        #expect(await eventually { w.item.heldReads == 1 })
        #expect(next.reconnect.loginPlan == nil)
        switch action {
        case .nothing: break
        case .loginItemOff:
            // macOS still reports it as on, as while the change is under way.
            w.item.refuseChanges()
            await next.setOpensAtLogin(false)
            #expect(next.loginItemStatus == .on)
        case .disconnect: await next.disconnect(w.a)
        }
        w.item.releaseReads()
        await start.value
        #expect(next.reconnect.loginPlan?.waiting == [.nothing: [w.a, w.b], .disconnect: [w.b]][action])
    }

    @Test("Connect ends a start at login that the runtime admitted before the app shows it")
    func connectAfterAdmission() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let (id, coordinator, attempt) = (w.a, w.model.coordinator, AttemptID())
        let permit = try #require(w.model.reconnect.requestLoginStart(id, attempt))
        let admitted = Task.detached {
            try await coordinator.connect(
                profileID: id, attemptID: attempt, refusingOwedCleanup: true, stillWanted: { permit.isValid }
            )
        }
        #expect(Self.holdMainActor { w.attempts(id) == 1 })
        #expect(w.model.runtimeStates[id]?.attemptID == nil)
        let manual = AttemptID()
        #expect(await w.model.connect(id, attemptID: manual) == .started(manual))
        _ = try? await admitted.value
        #expect(await eventually { w.model.runtimeStates[id]?.attemptID == manual })
        #expect(w.attempts(id) == 2)
        #expect(!w.model.reconnect.loginStartSettled(id, attempt))
    }

    @Test("cleanup that the runtime owes and the app does not show yet puts the start back, without a message or new time")
    func owedCleanupUnseen() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.a)
        let old = try await Self.session(w, w.a)
        w.h.rig.helper.setReleaseReply(.failed(.unavailable))
        old.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) != nil && w.model.profilesWithLeaseRecords.contains(w.a) })
        await Self.settle()
        let owed = w.model.runtimeStates[w.a]
        // As when it became owed right after the app looked.
        w.model.runtimeStates[w.a] = .failed(.gatewayUnreachable)
        w.model.profilesWithLeaseRecords = []

        let hold = try await Self.handedOver(w)
        defer { hold.release() }
        let deadline = try #require(w.model.reconnect.loginPlan?.deadline)
        w.model.runtimeStates[w.a] = owed
        hold.release()
        #expect(await eventually { w.model.reconnect.loginPlan?.waiting == [w.a] })
        #expect(w.model.reconnect.loginPlan?.deadline == deadline)
        #expect(!w.model.reconnect.hasLoginStart(w.a))
        #expect(w.model.profileMessages[w.a] == nil)
        #expect(w.attempts(w.a) == 1)

        w.model.loginStartHandedOver = nil
        w.h.rig.helper.setReleaseReply(.alreadyAbsent)
        await w.model.retryCleanup(w.a)
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) == nil })
        await w.pass(2)
        #expect(await eventually { w.attempts(w.a) == 2 })
    }

    @Test("turning the login item off leaves a start of the user's alone")
    func onlyLoginStarts() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let manual = w.model.reconnect.manualAttemptRequested(w.a, AttemptID())
        let login = try #require(w.model.reconnect.requestLoginStart(w.b, AttemptID()))
        await w.model.setOpensAtLogin(false)
        #expect(manual.isValid && !login.isValid)
    }

    @Test("the editor shows the option on measured versions only, and saves it")
    func editorOption() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let editor = try #require(w.model.editor(for: w.a))
        #expect(editor.offersConnectAtLogin && editor.canChangeConnectAtLogin && editor.connectAtLogin)
        #expect(!editor.hasUnsavedChanges)
        editor.connectAtLogin = false
        #expect(editor.hasUnsavedChanges)
        #expect(await editor.save())
        #expect(w.model.localPreferences?.connectAtLogin(w.a) == false)
        #expect(w.model.localPreferences?.connectAtLogin(w.b) == true)
        w.item.set(.off)
        await w.model.refreshLoginItem()
        #expect(!editor.canChangeConnectAtLogin)
        w.model.loginMarkIsMeasured = false
        #expect(!editor.offersConnectAtLogin)
    }
}

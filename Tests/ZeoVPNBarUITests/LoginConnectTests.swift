import AppControl
import Foundation
import PrivilegedIPC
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

private final class FakeNetworkPath: @unchecked Sendable {
    private let lock = NSLock()
    private var usable: Bool
    init(_ usable: Bool) { self.usable = usable }
    private var asked: (@Sendable () -> Void)?
    func set(_ value: Bool) { lock.withLock { usable = value } }
    /// Runs at the next question, before its answer.
    func onNextQuestion(_ body: @escaping @Sendable () -> Void) { lock.withLock { asked = body } }
    var isUsable: Bool {
        let body = lock.withLock { defer { asked = nil }; return asked }
        body?()
        return lock.withLock { usable }
    }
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
            $0.isOnline = { path.isUsable }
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
          arguments: [(false as Bool?, true, LoginItemStatus.on), (nil, true, .on), (true, false, .on), (true, true, .off), (true, true, .approvalNeeded)])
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

    @Test("a network that goes away while the login item is read starts nothing")
    func networkGoesDuringTheReads() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        w.item.holdNextRead()
        w.login()
        #expect(await eventually { w.item.heldReads == 1 })
        w.network.set(false)
        w.item.releaseReads()
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
    }

    @Test("the login item turned off in System Settings after the plan's look starts nothing")
    func itemOffBeforeTheStart() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let item = w.item
        // The plan asks about the network after it has read the login item.
        w.network.onNextQuestion { item.set(.off) }
        w.login()
        #expect(await eventually { w.model.loginItemStatus == .off })
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
        // Nothing was started, so a prompt answered by hand still reports.
        #expect(w.model.attemptsStarted[w.a] == nil)
    }

    @Test("a network that goes away during the last read of the login item starts nothing, and the start waits")
    func networkGoesBeforeTheStart() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let item = w.item
        // The plan asks about the network after its read: the next read is the start's.
        w.network.onNextQuestion { item.holdNextRead() }
        w.login()
        #expect(await eventually { w.item.heldReads == 1 })
        w.network.set(false)
        w.item.releaseReads()
        // The start has given up and waits in the plan again: only then is the network back.
        #expect(await eventually {
            !w.model.reconnect.hasLoginStart(w.a) && w.model.reconnect.loginPlan?.waiting.first == w.a
        })
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
        w.network.set(true)
        await w.pass(2)
        _ = try await Self.session(w, w.a)
        #expect(w.attempts(w.a) == 1)
    }

    @Test("a last read that outlasts the whole plan, with the network gone, still says so")
    func readOutlastsThePlan() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        let item = w.item
        w.network.onNextQuestion { item.holdNextRead() }
        w.login()
        #expect(await eventually { w.item.heldReads == 1 })
        w.network.set(false)
        await w.pass(700)
        #expect(w.model.reconnect.loginPlan == nil)
        w.item.releaseReads()
        #expect(await eventually { w.model.profileMessages[w.a] == .notConnectedAtLogin(.noNetwork) })
        #expect(w.attempts(w.a) == 0 && w.attempts(w.b) == 0)
    }

    @Test("the editor says that a start at login changes routes and DNS with nobody there")
    func loginNoteNamesRoutesAndDNS() {
        #expect(ProfileEditorView.loginNote.hasSuffix("and it changes routes and DNS without anyone at the Mac."))
    }

    @Test("stop() returns only after a recover that was asked for a login")
    func stopWaitsForTheRecover() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        try await Self.owing(w)
        let before = Self.recovers(w), hold = HeldDelays()
        defer { hold.release() }
        w.h.rig.helper.holdNextRecover { await hold.sleep(.zero) }
        w.login()
        #expect(await eventually { hold.requested.count == 1 && Self.recovers(w) == before + 1 })
        var stopped = false
        let stop = Task {
            await w.model.stop()
            stopped = true
        }
        #expect(await eventually { w.model.isStopped })
        await Self.settle()
        #expect(!stopped)
        hold.release()
        await stop.value
        #expect(!w.model.loginCleanup.isAsking)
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

    /// A connection of A by hand that ended and still owes cleanup.
    /// The default is what the helper answers while its teardown still runs.
    private static func owing(_ w: World, _ failure: HelperFailure = .protocolError(.internalFailure)) async throws {
        await w.model.connect(w.a)
        let old = try await session(w, w.a)
        w.h.rig.helper.setReleaseReply(.failed(failure))
        old.emit(.failed(.gatewayUnreachable))
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) != nil && w.model.profilesWithLeaseRecords.contains(w.a) })
        await settle()
    }

    private static func recovers(_ w: World) -> Int { w.h.rig.helper.count(.recover(w.a)) }

    @Test("owed cleanup is asked for again after 10 seconds, and one start without a message follows once it is confirmed")
    func owedCleanup() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.setConnectAtLogin(false, for: w.b)
        try await Self.owing(w)
        let before = Self.recovers(w)
        w.login()
        // The first answer is a failure, as from a helper that only began.
        #expect(await eventually { Self.recovers(w) == before + 1 && !w.model.loginCleanup.isAsking })
        w.h.rig.helper.setReleaseReply(.removed)
        await w.pass(2)
        await w.pass(2)
        #expect(Self.recovers(w) == before + 1, "not before its 10 seconds")
        #expect(w.attempts(w.a) == 1)
        await w.pass(6)
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) == nil && !w.model.loginCleanup.isAsking })
        await w.pass(2)
        #expect(await eventually { w.attempts(w.a) == 2 })
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.a) == 2)
        #expect(w.model.profileMessages[w.a] == nil)
    }

    @Test("a profile waits for the owed cleanup of another one, then starts once")
    func otherCleanup() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.setConnectAtLogin(false, for: w.a)
        try await Self.owing(w)
        w.login()
        await w.pass(2)
        await w.pass(2)
        #expect(w.attempts(w.b) == 0)
        w.h.rig.helper.setReleaseReply(.removed)
        await w.pass(10)
        #expect(await eventually { w.model.leaseReleaseCleanup(w.a) == nil && !w.model.loginCleanup.isAsking })
        await w.pass(2)
        _ = try await Self.session(w, w.b)
        await w.pass(2)
        await Self.settle()
        #expect(w.attempts(w.b) == 1)
        #expect(w.attempts(w.a) == 1, "only the one by hand")
    }

    @Test("a connected VPN has a record too and holds back nothing")
    func connectedOther() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.connect(w.a)
        let session = try await Self.session(w, w.a)
        session.emit(.authenticated)
        session.emit(.connected)
        #expect(await w.h.wait(w.a, for: .connected(session.attemptID)))
        #expect(await eventually { w.model.profilesWithLeaseRecords.contains(w.a) })
        w.login()
        _ = try await Self.session(w, w.b)
        #expect(w.attempts(w.a) == 1 && w.attempts(w.b) == 1)
        #expect(Self.recovers(w) == 0)
    }

    @Test("cleanup that never succeeds is not asked for after the deadline, and both profiles say why")
    func cleanupNeverDone() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        try await Self.owing(w)
        w.login()
        for _ in 0..<11 { await w.pass(10) }
        #expect(await eventually { !w.model.loginCleanup.isAsking })
        let asked = Self.recovers(w)
        await w.pass(10)
        #expect(w.model.reconnect.loginPlan == nil)
        #expect(w.model.profileMessages[w.a] == .notConnectedAtLogin(.cleanupOwed))
        #expect(w.model.profileMessages[w.b] == .notConnectedAtLogin(.otherCleanupOwed))
        await w.pass(100)
        await Self.settle()
        #expect(Self.recovers(w) == asked)
        #expect(w.attempts(w.a) == 1 && w.attempts(w.b) == 0)
    }

    enum ByHand: CaseIterable { case connect, retryCleanup }

    @Test("Connect and Retry Cleanup by hand work while the app itself asks for the same cleanup", arguments: ByHand.allCases)
    func byHandDuringTheAsking(_ action: ByHand) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        await w.model.setConnectAtLogin(false, for: w.b)
        try await Self.owing(w)
        // Not retryable: a late one must not end the asking either.
        w.h.rig.helper.setReleaseReply(.failed(.protocolError(.conflict)))
        let before = Self.recovers(w), hold = HeldDelays()
        defer { hold.release() }
        // The held one answers late, with that failure.
        w.h.rig.helper.holdNextRecover { await hold.sleep(.zero) }
        w.login()
        #expect(await eventually { hold.requested.count == 1 && Self.recovers(w) == before + 1 })
        w.h.rig.helper.setReleaseReply(.removed)
        switch action {
        case .connect:
            let attempt = AttemptID()
            #expect(await w.model.connect(w.a, attemptID: attempt) == .started(attempt))
            let session = try await Self.session(w, w.a)
            session.emit(.authenticated)
            session.emit(.connected)
            #expect(await w.h.wait(w.a, for: .connected(attempt)))
            hold.release()
            #expect(await eventually { !w.model.loginCleanup.isAsking })
            await Self.settle()
            #expect(w.model.runtimeStates[w.a] == .connected(attempt), "the late answer changes nothing")
            #expect(w.attempts(w.a) == 2)
        case .retryCleanup:
            #expect(await w.model.retryCleanup(w.a) == nil)
            #expect(await eventually { w.model.leaseReleaseCleanup(w.a) == nil })
            hold.release()
            #expect(await eventually { !w.model.loginCleanup.isAsking })
            await Self.settle()
            #expect(w.model.leaseReleaseCleanup(w.a) == nil, "the late failure shows nothing")
            #expect(w.model.loginCleanup.hopeless.isEmpty)
            await w.pass(2)
            #expect(await eventually { w.attempts(w.a) == 2 })
        }
    }

    @Test("no cleanup is asked for once nothing waits, or the login item is off", arguments: [true, false])
    func noAskingWithoutNeed(itemOff: Bool) async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        try await Self.owing(w)
        let before = Self.recovers(w)
        if itemOff { w.item.set(.off) }
        w.login()
        if itemOff {
            #expect(await eventually { w.model.reconnect.loginPlan == nil })
        } else {
            #expect(await eventually { Self.recovers(w) == before + 1 && !w.model.loginCleanup.isAsking })
            await w.model.disconnect(w.a)
            await w.model.disconnect(w.b)
            await w.pass(10)
        }
        await Self.settle()
        #expect(Self.recovers(w) == before + (itemOff ? 0 : 1))
    }

    @Test("asking for a profile that is being deleted meanwhile leaves the deletion alone")
    func deletionIsNotDriven() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        try await Self.owing(w)
        await w.model.deleteProfile(w.a)
        #expect(w.model.pendingDeletions.map(\.id) == [w.a])
        let before = Self.recovers(w)
        try await w.model.coordinator.recoverOwedLeases(profileID: w.a)
        #expect(Self.recovers(w) == before)
        try await w.model.coordinator.retryCleanup(profileID: w.a)
        #expect(Self.recovers(w) == before + 1, "the user's retry still drives it")
    }

    @Test("a cleanup failure that a retry cannot fix is asked for once")
    func hopelessCleanup() async throws {
        let w = try await Self.world()
        defer { w.cleanUp() }
        try await Self.owing(w, .protocolError(.conflict))
        let before = Self.recovers(w)
        w.login()
        #expect(await eventually { w.model.loginCleanup.hopeless == [w.a] && !w.model.loginCleanup.isAsking })
        await w.pass(10)
        await w.pass(10)
        await Self.settle()
        #expect(Self.recovers(w) == before + 1)
    }

    enum Stop: CaseIterable {
        case disconnect, toolDisconnect, optionOff, editor, save, toolRename, delete
        case approvalTakenBack, importedServers, userName, serverKey
        case loginItemOff, loginItemOffInSystemSettings, helperRemoval, quit, terminate, cleanupRecovery

        var stopsAll: Bool {
            switch self {
            case .loginItemOff, .loginItemOffInSystemSettings, .helperRemoval, .quit, .terminate, .cleanupRecovery: true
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
        case .approvalTakenBack: await w.model.takeBackNamesApproval(w.a)
        // No OpenVPN in this app: the start is dropped before that is looked at.
        case .importedServers: await w.model.useImportedServers(w.a)
        case .userName: await w.model.setOpenVPNUsername("someone", for: w.a)
        case .serverKey:
            let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
            _ = await w.model.replaceServerPin(of: profile, with: pin)
        case .loginItemOff: await w.model.setOpensAtLogin(false)
        case .loginItemOffInSystemSettings: w.item.set(.approvalNeeded)
        case .helperRemoval: _ = await w.model.removeHelper(ledgerPolicy: .requireEmpty)
        case .quit: w.model.acceptQuit()
        case .terminate: AppControlEndpoint.shutDown(model: w.model, endpoint: nil)
        // As a reload that finds the cleanup records unreadable sets it.
        case .cleanupRecovery: w.model.manifestInRecovery = true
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
        try await Self.owing(w)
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

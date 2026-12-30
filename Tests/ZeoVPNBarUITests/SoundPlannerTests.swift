import Foundation
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// #127. The stand-in counts sounds; no test plays one.
@Suite("Sounds", .timeLimit(.minutes(1)))
@MainActor
struct SoundPlannerTests {
    /// One profile's events, and what the planner makes of them.
    private struct World {
        var planner = SoundPlanner()
        let (a, b) = (ProfileID(), ProfileID())

        init(_ settings: SoundPlanner.Settings? = .init()) {
            planner.settings = settings
            planner.profilesChanged([a, b])
        }

        /// Returns the connected attempt and whether a sound is due for it.
        mutating func connect(_ id: ProfileID, automatic: Bool = false) -> (AttemptID, isDue: Bool) {
            let attempt = AttemptID()
            if automatic { planner.automaticTryWillStart(id, attempt) }
            #expect(planner.stateChanged(id, .connecting(attempt)) == nil)
            return (attempt, planner.stateChanged(id, .connected(attempt)) != nil)
        }

        mutating func end(_ id: ProfileID, _ attempt: AttemptID, _ cause: RuntimeFailureCause? = .gatewayUnreachable, connected: Bool = true) -> SoundPlanner.Wait? {
            planner.attemptEnded(id, .init(attemptID: attempt, cause: cause, connectedFor: connected ? .seconds(9) : nil, cleanup: .confirmed))
        }

        /// What is played, as if macOS took it.
        mutating func play() -> VPNSound? {
            let cue = planner.gathered()
            if let cue { planner.wasPlayed(cue) }
            return cue?.sound
        }

        /// A connection whose loss is about to be told.
        mutating func lost(_ id: ProfileID) -> AttemptID {
            let attempt = connect(id).0
            #expect(play() == .connected)
            #expect(end(id, attempt) == .drop(id, attempt))
            #expect(planner.dropHeld(id, attempt) == .gathering)
            return attempt
        }
    }

    @Test("a connection sounds once, whatever its state says later")
    func connection() {
        var w = World()
        let (attempt, isDue) = w.connect(w.a)
        #expect(isDue && w.play() == .connected)
        #expect(w.planner.stateChanged(w.a, .connected(attempt)) == nil && w.play() == nil)
    }

    @Test("a loss sounds once it has lasted, and the connection after it too")
    func loss() {
        var w = World()
        let first = w.lost(w.a)
        #expect(w.play() == .dropped)
        #expect(w.planner.dropHeld(w.a, first) == nil)
        #expect(w.connect(w.a, automatic: true).isDue && w.play() == .connected)
    }

    @Test("a loss that automatic reconnect repairs in time is silent, and so is the connection")
    func shortLoss() {
        var w = World()
        let first = w.connect(w.a).0
        _ = w.play()
        #expect(w.end(w.a, first) != nil)
        #expect(!w.connect(w.a, automatic: true).isDue)
        #expect(w.planner.dropHeld(w.a, first) == nil && w.play() == nil)
    }

    @Test("a loss whose sound was about to play when the connection came back is silent too")
    func repairedWhileGathering() {
        var w = World()
        _ = w.lost(w.a)
        #expect(!w.connect(w.a, automatic: true).isDue && w.play() == nil)
    }

    @Test("a loss counts as told only when macOS took its sound", arguments: [true, false])
    func notTaken(turnedOff: Bool) {
        var w = World()
        _ = w.lost(w.a)
        if turnedOff { w.planner.settings = .init(dropped: false) }
        #expect((w.planner.gathered() == nil) == turnedOff)
        #expect(!w.connect(w.a, automatic: true).isDue)
    }

    @Test("giving up sounds, and the end of the last try adds nothing")
    func gaveUp() {
        var w = World()
        _ = w.lost(w.a)
        #expect(w.play() == .dropped)
        let retry = w.connect(w.a, automatic: true).0
        #expect(w.play() == .connected)
        #expect(w.planner.reconnectGaveUp(w.a) == .gathering)
        #expect(w.end(w.a, retry) == nil && w.play() == .dropped)
    }

    @Test("no sound for an attempt that never connected, a disconnect or an older attempt")
    func silentEnds() {
        for cause in [nil, RuntimeFailureCause.userCancelled, .timedOut(.disconnecting)] {
            var w = World()
            let attempt = w.connect(w.a).0
            _ = w.play()
            #expect(w.end(w.a, attempt, cause) == nil)
        }
        var w = World()
        let attempt = AttemptID()
        #expect(w.planner.stateChanged(w.a, .connecting(attempt)) == nil)
        #expect(w.end(w.a, attempt, connected: false) == nil && w.end(w.a, AttemptID()) == nil)
        #expect(w.play() == nil)
    }

    @Test("a disconnect takes back what waits")
    func userDisconnected() {
        var w = World()
        let attempt = w.connect(w.a).0
        #expect(w.planner.stateChanged(w.a, .disconnecting(attempt)) == nil && w.play() == nil)
        let second = w.connect(w.a).0
        _ = w.play()
        #expect(w.end(w.a, second) != nil)
        w.planner.userDisconnected(w.a)
        #expect(w.planner.dropHeld(w.a, second) == nil)
        _ = w.lost(w.a)
        w.planner.userDisconnected(w.a)
        #expect(w.play() == nil)
    }

    @Test("what an attempt reports after the user ended it is no loss, and another attempt is left alone")
    func lateReport() {
        var w = World()
        let first = w.connect(w.a).0
        _ = w.play()
        w.planner.userDisconnected(w.a, only: first)
        #expect(w.end(w.a, first) == nil)
        let second = w.connect(w.a).0
        w.planner.userDisconnected(w.a, only: first)
        #expect(w.play() == .connected && w.end(w.a, second) == .drop(w.a, second))
        w.planner.userDisconnected(w.a, only: first)
        #expect(w.planner.dropHeld(w.a, second) == .gathering && w.play() == .dropped)
    }

    @Test("several VPNs at almost the same moment make one sound, and a loss wins")
    func together() {
        var w = World()
        #expect(w.connect(w.a).isDue && !w.connect(w.b).isDue)
        #expect(w.play() == .connected && w.play() == nil)
        let third = w.connect(w.b).0
        _ = w.play()
        #expect(w.connect(w.a).isDue && w.end(w.b, third) != nil)
        #expect(w.planner.dropHeld(w.b, third) == nil)
        #expect(w.play() == .dropped)
    }

    @Test("each switch keeps its sound off, and nothing sounds before the settings are read")
    func settings() {
        var none = World(nil)
        #expect(!none.connect(none.a).isDue)
        var drops = World(.init(connected: false))
        let attempt = drops.connect(drops.a).0
        #expect(drops.play() == nil && drops.end(drops.a, attempt) != nil)
        #expect(drops.planner.dropHeld(drops.a, attempt) != nil && drops.play() == .dropped)
        // Nobody was told of the loss.
        var connections = World(.init(dropped: false))
        let first = connections.connect(connections.a).0
        #expect(connections.play() == .connected && connections.end(connections.a, first) != nil)
        #expect(connections.planner.dropHeld(connections.a, first) == nil)
        #expect(!connections.connect(connections.a, automatic: true).isDue)
        // Turned off at the last moment.
        var late = World()
        #expect(late.connect(late.a).isDue)
        late.planner.settings = .init(dropped: false, connected: false)
        #expect(late.play() == nil)
    }

    @Test("nothing sounds while silent, nor later about that time")
    func silent() {
        var w = World()
        let first = w.connect(w.a).0
        w.planner.setSilent(true)
        #expect(w.play() == nil && w.end(w.a, first) == nil && !w.connect(w.b).isDue)
        w.planner.setSilent(false)
        #expect(w.planner.dropHeld(w.a, first) == nil && !w.connect(w.a, automatic: true).isDue)
        #expect(w.connect(w.a).isDue && w.play() == .connected)
    }

    @Test("a deleted profile makes no sound")
    func deleted() {
        var w = World()
        let first = w.connect(w.a).0
        w.planner.profilesChanged([w.b])
        #expect(w.play() == nil && w.end(w.a, first) == nil && !w.connect(w.a).isDue)
    }

    // MARK: Dispatcher

    private static func dispatcher(_ delivery: FakeDelivery) -> (NotificationDispatcher, ProfileID) {
        let (dispatcher, id) = (NotificationDispatcher(delivery: delivery, settle: {}), ProfileID())
        dispatcher.sounds.untilGathered = {}
        dispatcher.sounds.note {
            $0.settings = .init()
            $0.profilesChanged([id])
        }
        return (dispatcher, id)
    }

    private static func connect(_ dispatcher: NotificationDispatcher, _ id: ProfileID) {
        dispatcher.sounds.handle { $0.stateChanged(id, .connected(AttemptID())) }
    }

    private static func drop(_ dispatcher: NotificationDispatcher, _ id: ProfileID) {
        dispatcher.sounds.untilDropHeld = {}
        let attempt = AttemptID()
        dispatcher.sounds.handle { $0.stateChanged(id, .connecting(attempt)) }
        dispatcher.sounds.handle {
            $0.attemptEnded(id, .init(attemptID: attempt, cause: .gatewayUnreachable, connectedFor: .seconds(9), cleanup: .confirmed))
        }
    }

    @Test("a connection never asks for the permission; a drop does, and is not played")
    func permission() async {
        let delivery = FakeDelivery()
        let (dispatcher, id) = Self.dispatcher(delivery)
        Self.connect(dispatcher, id)
        await dispatcher.sounds.lastWait?.value
        #expect(delivery.questions == 0)
        Self.drop(dispatcher, id)
        #expect(await eventually { dispatcher.permission == .allowed })
        for _ in 0..<50 { await Task.yield() }
        #expect(delivery.played.isEmpty && delivery.questions == 1)
        Self.connect(dispatcher, id)
        #expect(await eventually { delivery.played == [.connected] })
        #expect(delivery.questions == 1 && delivery.shown.isEmpty)
    }

    @Test("only a drop that is still due when macOS has answered asks for the permission", arguments: [true, false])
    func changedWhileReading(recovers: Bool) async throws {
        let delivery = FakeDelivery()
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        var planner = SoundPlanner()
        let (a, b, lost, retry) = (ProfileID(), ProfileID(), AttemptID(), AttemptID())
        planner.settings = .init()
        planner.profilesChanged([a, b])
        #expect(planner.stateChanged(a, .connecting(lost)) == nil)
        let report = AttemptEndReport(attemptID: lost, cause: .gatewayUnreachable, connectedFor: .seconds(9), cleanup: .confirmed)
        #expect(planner.attemptEnded(a, report) != nil)
        // A drop that is repaired while the permission is read, or a drop that
        // joins a connection meanwhile.
        #expect((recovers ? planner.dropHeld(a, lost) : planner.stateChanged(b, .connected(AttemptID()))) == .gathering)
        dispatcher.sounds.untilGathered = {}
        dispatcher.sounds.handle {
            $0 = planner
            return .gathering
        }
        var read = false
        delivery.whileReading = {
            guard !read else { return }
            read = true
            if recovers {
                dispatcher.automaticTryWillStart(a, retry)
                dispatcher.sounds.handle { $0.stateChanged(a, .connected(retry)) }
            } else {
                dispatcher.sounds.handle { $0.dropHeld(a, lost) }
            }
        }
        await dispatcher.sounds.lastWait?.value
        #expect(read && delivery.questions == (recovers ? 0 : 1) && delivery.taken.isEmpty)
    }

    @Test("a sound on its way to macOS is not played once demo mode or a quit has begun", arguments: [true, false], [true, false])
    func overtaken(byQuit: Bool, whileTaking: Bool) async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        let (dispatcher, id) = Self.dispatcher(delivery)
        dispatcher.activate { _ in }
        var (ran, hold) = (false, Task<Bool, Never>?.none)
        let overtake: @MainActor () async -> Void = {
            if byQuit { dispatcher.shutDown() } else { hold = Task { await dispatcher.hold() } }
            #expect(await eventually { byQuit || dispatcher.isHolding })
            ran = true
        }
        if whileTaking { delivery.whilePlaying = overtake } else { delivery.beforePlaying = overtake }
        Self.connect(dispatcher, id)
        await dispatcher.sounds.lastWait?.value
        #expect(ran && delivery.played.isEmpty)
        if let hold { #expect(await hold.value) }
        #expect(delivery.taken.count == (whileTaking ? 1 : 0) && delivery.taken.allSatisfy(delivery.removals.contains))
    }

    @Test("macOS can ask late about each of several sounds, but gets no yes after a hold")
    func lateQuestions() async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        delivery.asksWhileAdding = false
        let (dispatcher, id) = Self.dispatcher(delivery)
        dispatcher.activate { _ in }
        for _ in 0..<2 {
            Self.connect(dispatcher, id)
            await dispatcher.sounds.lastWait?.value
        }
        #expect(delivery.taken.map { delivery.presentation?($0) } == [.soundOnly, .soundOnly])
        #expect(await dispatcher.hold())
        #expect(delivery.taken.map { delivery.presentation?($0) } == [.nothing, .nothing])
        dispatcher.release()
        #expect(delivery.taken.map { delivery.presentation?($0) } == [.nothing, .nothing])
        #expect(Set(delivery.taken).isSubset(of: delivery.removals))
    }

    @Test("what happens while macOS is asked takes the sound back", arguments: 0..<3)
    func changedWhileAsking(_ change: Int) async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        let (dispatcher, id) = Self.dispatcher(delivery)
        var ran = false
        delivery.beforePlaying = {
            ran = true
            switch change {
            case 0:
                let retry = AttemptID()
                dispatcher.automaticTryWillStart(id, retry)
                dispatcher.sounds.handle { $0.stateChanged(id, .connected(retry)) }
            case 1: dispatcher.sounds.note { $0.userDisconnected(id) }
            default: dispatcher.sounds.note { $0.settings = .init(dropped: false) }
            }
        }
        Self.drop(dispatcher, id)
        #expect(await eventually { ran })
        await dispatcher.sounds.lastWait?.value
        #expect(delivery.taken.isEmpty)
    }

    @Test("no sound when macOS plays none for the app")
    func cannotPlay() async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        delivery.canPlaySounds = false
        let (dispatcher, id) = Self.dispatcher(delivery)
        var asked = false
        delivery.beforePlaying = { asked = true }
        Self.connect(dispatcher, id)
        await dispatcher.sounds.lastWait?.value
        #expect(asked && delivery.taken.isEmpty)
    }

    @Test("no sound and no question when notifications are refused, in demo mode or after a quit", arguments: 0..<3)
    func noSound(_ reason: Int) async {
        let delivery = FakeDelivery()
        delivery.current = reason == 0 ? .denied : .allowed
        let (dispatcher, id) = Self.dispatcher(delivery)
        if reason == 1 { #expect(await dispatcher.hold()) }
        if reason == 2 { dispatcher.shutDown() }
        Self.connect(dispatcher, id)
        await dispatcher.sounds.lastWait?.value
        #expect(delivery.taken.isEmpty && delivery.questions == 0)
        guard reason == 1 else { return }
        dispatcher.release()
        Self.connect(dispatcher, id)
        #expect(await eventually { delivery.played == [.connected] })
    }

    @Test("the settings page hears that macOS has the sounds off")
    func soundOff() async {
        let delivery = FakeDelivery()
        delivery.soundOff = true
        let (dispatcher, _) = Self.dispatcher(delivery)
        #expect(!dispatcher.isSoundOff)
        await dispatcher.refreshPermission()
        #expect(dispatcher.isSoundOff)
    }
}

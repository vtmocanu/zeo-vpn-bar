import Foundation
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// Records what would reach the system. It never does.
@MainActor
final class FakeDelivery: NotificationDelivery {
    var answer: NotificationPermission
    var current: NotificationPermission = .notAsked
    var questions = 0
    var shown: [UUID: NotificationText] = [:]
    var removals: [UUID] = []
    var clearings = 0
    var presented = 0
    /// Whether the system takes what it is given.
    var accepts = true
    /// Whether the system asks before `add` returns. It can also ask later:
    /// then the test does it, with ``presentation``.
    var asksWhileAdding = true
    /// While true, it cannot be assumed yet that what the system took is shown.
    var isLate = false
    /// While true, the system has taken it and not shown it.
    var keepsWaiting = false
    func isWaiting(_ id: UUID) async -> Bool {
        try? await Task.sleep(for: .milliseconds(5))
        return keepsWaiting
    }
    var opened: (@MainActor (UUID?) -> Void)?
    var presentation: (@MainActor (UUID) -> NotificationPresentation)?
    /// Runs while the system "takes" a notification.
    var whileAdding: (@MainActor () async -> Void)?
    var whileAsking: (@MainActor () async -> Void)?

    init(answer: NotificationPermission = .allowed) { self.answer = answer }

    func activate(opened: @escaping @MainActor (UUID?) -> Void, presentation: @escaping @MainActor (UUID) -> NotificationPresentation) {
        (self.opened, self.presentation) = (opened, presentation)
    }
    /// Runs while the system "reads" the permission.
    var whileReading: (@MainActor () async -> Void)?
    func permission() async -> NotificationPermission {
        await whileReading?()
        return current
    }
    func requestPermission() async -> NotificationPermission {
        questions += 1
        await whileAsking?()
        current = answer
        return answer
    }
    func add(_ id: UUID, _ text: NotificationText) async -> Bool {
        await whileAdding?()
        guard accepts else { return false }
        // As the system does while the app is active.
        if asksWhileAdding, presentation?(id) == .nothing { return true }
        shown[id] = text
        presented += 1
        return true
    }
    func remove(_ id: UUID) {
        removals.append(id)
        shown[id] = nil
    }
    /// While false, what was removed is still on screen.
    var removesAtOnce = true
    func removeAll() {
        clearings += 1
        if removesAtOnce { shown = [:] }
    }
    func present() async -> Set<UUID> { Set(shown.keys) }
    var played: [VPNSound] = []
    var canPlaySounds = true
    /// The sounds the system was given, played or not.
    var taken: [UUID] = []
    /// Runs while the system "answers" about a sound or "takes" it.
    var beforePlaying: (@MainActor () async -> Void)?
    var whilePlaying: (@MainActor () async -> Void)?
    func canPlay() async -> Bool {
        await beforePlaying?()
        return canPlaySounds
    }
    func play(_ id: UUID, _ sound: VPNSound) async -> Bool {
        taken.append(id)
        await whilePlaying?()
        if asksWhileAdding, presentation?(id) == .nothing { return true }
        played.append(sound)
        return true
    }
    var soundOff = false
    func isSoundOff() async -> Bool { soundOff }
}

/// PRD #49: the planner's decisions reach the system, also when it is slow.
@Suite("Notification dispatcher", .timeLimit(.minutes(1)))
@MainActor
struct NotificationDispatcherTests {
    private static let slot = CredentialSlotID(rawValue: "password")!
    private static let password = AuthenticationPrompt.credentials([slot])

    private static func prompt(_ dispatcher: NotificationDispatcher, _ id: ProfileID, _ attempt: AttemptID = AttemptID()) {
        dispatcher.handle { $0.stateChanged(id, .waitingForAuthentication(attempt, password), visible: $1) }
    }

    private static func addProfiles(_ dispatcher: NotificationDispatcher, _ count: Int) -> [ProfileID] {
        let ids = (0..<count).map { _ in ProfileID() }
        dispatcher.handle { planner, _ in planner.profilesChanged(Dictionary(uniqueKeysWithValues: ids.map { ($0, "Work VPN") })) }
        return ids
    }

    @Test("permission is asked once, at the first notification, and a refusal shows nothing")
    func permission() async {
        for answer in [NotificationPermission.allowed, .denied] {
            let delivery = FakeDelivery(answer: answer)
            let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
            dispatcher.activate { _ in }
            await dispatcher.refreshPermission()
            #expect(delivery.questions == 0 && delivery.clearings == 1 && dispatcher.permission == .notAsked)
            let ids = Self.addProfiles(dispatcher, 2)
            for id in ids { Self.prompt(dispatcher, id) }
            #expect(await eventually { dispatcher.permission == answer })
            #expect(await eventually { delivery.shown.count == (answer == .allowed ? 2 : 0) })
            #expect(delivery.questions == 1)
        }
    }

    @Test("a reason that ends while the user is asked posts nothing")
    func endedWhileAsking() async {
        let delivery = FakeDelivery()
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        var added = false
        delivery.whileAdding = { added = true }
        delivery.whileAsking = { dispatcher.handle { planner, _ in planner.profilesChanged([:]) } }
        Self.prompt(dispatcher, Self.addProfiles(dispatcher, 1)[0])
        #expect(await eventually { dispatcher.permission == .allowed })
        for _ in 0..<20 { await Task.yield() }
        #expect(!added && delivery.shown.isEmpty)
    }

    @Test("no question for a reason that ended first, and nothing after a quit")
    func endedBeforeAsking() async {
        let delivery = FakeDelivery()
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        let id = Self.addProfiles(dispatcher, 1)[0]
        Self.prompt(dispatcher, id)
        dispatcher.shutDown()
        Self.prompt(dispatcher, id)
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.questions == 0 && delivery.shown.isEmpty)
    }

    @Test("a prompt that a page in sight draws a moment later posts nothing and asks nothing")
    func drawnAfterTheEvent() async {
        let delivery = FakeDelivery()
        let (attempt, drawn) = (AttemptID(), Flag())
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: { drawn.isSet = true })
        let id = Self.addProfiles(dispatcher, 1)[0]
        dispatcher.visible = {
            drawn.isSet ? .init(prompt: .init(profileID: id, attemptID: attempt, prompt: .credentials([Self.slot]))) : .init()
        }
        Self.prompt(dispatcher, id, attempt)
        #expect(await eventually { drawn.isSet })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.questions == 0 && delivery.shown.isEmpty)
    }

    @MainActor
    private final class Flag { var isSet = false }

    @Test("a prompt the user opened while the question was up posts nothing")
    func seenWhileAsking() async {
        let delivery = FakeDelivery()
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        dispatcher.activate { _ in }
        let (id, attempt) = (Self.addProfiles(dispatcher, 1)[0], AttemptID())
        delivery.whileAsking = {
            dispatcher.visible = { .init(prompt: .init(profileID: id, attemptID: attempt, prompt: .credentials([Self.slot]))) }
        }
        Self.prompt(dispatcher, id, attempt)
        #expect(await eventually { dispatcher.permission == .allowed })
        for _ in 0..<20 { await Task.yield() }
        #expect(delivery.shown.isEmpty && delivery.presentation?(UUID()) == .nothing)
    }

    @Test("a prompt the user opened while the system took the notification gets no banner")
    func seenWhileAdding() async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        dispatcher.activate { _ in }
        let (id, attempt) = (Self.addProfiles(dispatcher, 1)[0], AttemptID())
        delivery.whileAdding = {
            dispatcher.visible = { .init(prompt: .init(profileID: id, attemptID: attempt, prompt: .credentials([Self.slot]))) }
        }
        Self.prompt(dispatcher, id, attempt)
        #expect(await eventually { delivery.removals.count == 1 })
        #expect(delivery.presented == 0 && delivery.shown.isEmpty)
    }

    @Test("a notification that arrives after its reason ended is removed, its replacement is not")
    func latePost() async {
        let delivery = FakeDelivery()
        delivery.current = .allowed
        let dispatcher = NotificationDispatcher(delivery: delivery, settle: {})
        let (id, attempt) = (Self.addProfiles(dispatcher, 1)[0], AttemptID())
        var replaced = false
        delivery.whileAdding = {
            guard !replaced else { return }
            replaced = true
            Self.prompt(dispatcher, id)
        }
        Self.prompt(dispatcher, id, attempt)
        #expect(await eventually { delivery.removals.count == 2 && delivery.shown.count == 1 })
        #expect(Set(delivery.removals).count == 1)
        #expect(delivery.shown.keys.allSatisfy { !delivery.removals.contains($0) })
    }

    @Test("a click opens the profile, an old one only the window, and neither does anything else")
    func click() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        let model = h.model
        let id = try #require(model.profiles.first?.id)
        let delivery = FakeDelivery()
        delivery.current = .allowed
        model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        model.notifications.activate { model.openFromNotification($0) }
        model.applyNotificationProfiles()
        Self.prompt(model.notifications, id)
        #expect(await eventually { delivery.shown.count == 1 })
        let states = model.runtimeStates

        delivery.opened?(delivery.shown.keys.first)
        #expect(model.windowRequest == .profile(id) && model.opensMainWindow)
        (model.windowRequest, model.opensMainWindow) = (nil, false)
        delivery.opened?(UUID())
        delivery.opened?(nil)
        #expect(model.windowRequest == nil && model.opensMainWindow)
        #expect(model.runtimeStates == states)
    }

    @Test("turning a kind off in the preferences withdraws its notification")
    func preference() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        let model = h.model
        let id = try #require(model.profiles.first?.id)
        let delivery = FakeDelivery()
        delivery.current = .allowed
        model.notifications = NotificationDispatcher(delivery: delivery, settle: {})
        model.applyNotificationProfiles()
        Self.prompt(model.notifications, id)
        #expect(await eventually { delivery.shown.count == 1 })
        #expect(await model.setAppPreference(.notifyWhenNeeded, to: false) == nil)
        #expect(delivery.shown.isEmpty)
    }
}

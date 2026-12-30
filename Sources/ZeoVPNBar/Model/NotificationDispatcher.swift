import Foundation
import Observation
import VPNCore
import VPNRuntime

/// Whether macOS shows this app's notifications.
enum NotificationPermission: Equatable, Sendable {
    case notAsked
    case allowed
    case denied
}

/// How a notification shows that the system took while the app is active.
enum NotificationPresentation: Equatable, Sendable {
    case alert
    /// In Notification Center, without a banner.
    case listOnly
    /// For a sound: it has nothing to show.
    case soundOnly
    case nothing
}

/// The system's notification centre, as far as the app uses it.
@MainActor
protocol NotificationDelivery: AnyObject {
    /// Call before the app finishes launching, so a click that starts the app
    /// is handled. `opened` gets nil for a notification of an earlier run.
    /// `presentation` is asked before one is shown while the app is active.
    func activate(opened: @escaping @MainActor (UUID?) -> Void, presentation: @escaping @MainActor (UUID) -> NotificationPresentation)
    func permission() async -> NotificationPermission
    /// Asks the user, if they were never asked.
    func requestPermission() async -> NotificationPermission
    /// Returns once the system has taken the notification or refused it, and
    /// whether it took it.
    func add(_ id: UUID, _ text: NotificationText) async -> Bool
    /// Removes it whether it is waiting or already shown.
    func remove(_ id: UUID)
    func removeAll()
    /// Has the system play it with a notification that shows nothing, so that
    /// it follows the user's settings for notifications and Focus.
    /// Returns whether the system took it.
    func play(_ id: UUID, _ sound: VPNSound) async -> Bool
    /// Whether the system plays the app's sounds. Call only with the
    /// permission for notifications.
    func canPlay() async -> Bool
    /// Whether the user turned the app's sounds off in System Settings.
    func isSoundOff() async -> Bool
    /// Whether the system took it but has not shown it yet.
    func isWaiting(_ id: UUID) async -> Bool
    /// The app's own that wait or are shown. The system removes in its own time.
    func present() async -> Set<UUID>
}

/// For injected graphs: shows nothing and never asks.
@MainActor
final class NoNotificationDelivery: NotificationDelivery {
    nonisolated init() {}
    func activate(opened: @escaping @MainActor (UUID?) -> Void, presentation: @escaping @MainActor (UUID) -> NotificationPresentation) {}
    func permission() async -> NotificationPermission { .notAsked }
    func requestPermission() async -> NotificationPermission { .notAsked }
    func add(_ id: UUID, _ text: NotificationText) async -> Bool { false }
    func remove(_ id: UUID) {}
    func removeAll() {}
    func play(_ id: UUID, _ sound: VPNSound) async -> Bool { false }
    func canPlay() async -> Bool { false }
    func isSoundOff() async -> Bool { false }
    func isWaiting(_ id: UUID) async -> Bool { false }
    func present() async -> Set<UUID> { [] }
}

/// Carries out what ``NotificationPlanner`` decides.
@MainActor
@Observable
final class NotificationDispatcher {
    private(set) var permission: NotificationPermission = .notAsked
    /// The user turned the app's sounds off in System Settings.
    private(set) var isSoundOff = false
    @ObservationIgnored private(set) lazy var sounds = SoundDispatcher(
        isReady: { [weak self] in await self?.canPlay($0) ?? false }, play: { [weak self] in await self?.play($0) ?? false }
    )
    /// The sounds the system may play: those it got since the last hold.
    @ObservationIgnored private var playable: Set<UUID> = []
    @ObservationIgnored private var planner = NotificationPlanner()
    @ObservationIgnored private let delivery: any NotificationDelivery
    /// Gives a window the time to draw what just happened, so that `visible`
    /// can tell whether the user has it on screen.
    @ObservationIgnored private let settle: @MainActor () async -> Void
    /// Long enough for the system to have shown what it took; then it is asked.
    /// It only asks how to show one while the app is active, so its question
    /// cannot be awaited.
    @ObservationIgnored private let untilShown: @MainActor () async -> Void
    /// Those that a hold asked the system to remove: that they do not wait any
    /// more says nothing.
    @ObservationIgnored private var removing: Set<UUID> = []
    /// What the frontmost window really shows. Nothing until a window says so.
    @ObservationIgnored var visible: @MainActor () -> NotificationPlanner.Visible = { .init() }
    /// Reads the date again and reports what changed. The user can answer the
    /// question for the permission a day later.
    @ObservationIgnored var refreshCertificates: @MainActor () -> Void = {}
    /// Stores that the user got a notice about a certificate.
    @ObservationIgnored var certificateWasTold: @MainActor (NotificationPlanner.ToldCertificate) -> Void = { _ in }
    /// While true, nothing new is posted: the app shows examples instead of
    /// the user's VPNs, or is about to, and a notification can carry a real name.
    private(set) var isHolding = false
    @ObservationIgnored private var isShutDown = false
    /// The system has none left since the hold began.
    @ObservationIgnored private var isCleared = false
    /// The user's VPNs in trouble during a hold.
    private(set) var trouble = NotificationPlanner.Trouble()
    /// Notifications handed to the system that it has not answered yet.
    @ObservationIgnored private var adding: Set<UUID> = []
    /// The one question to the user in flight; every post waits for it.
    @ObservationIgnored private var asking: Task<NotificationPermission, Never>?

    init(
        delivery: any NotificationDelivery,
        settle: @escaping @MainActor () async -> Void,
        untilShown: @escaping @MainActor () async -> Void = {}
    ) {
        self.delivery = delivery
        self.settle = settle
        self.untilShown = untilShown
    }

    /// `open` gets what to show, or nil for the window alone. It only
    /// navigates.
    func activate(open: @escaping @MainActor (WindowRequest?) -> Void) {
        delivery.activate(
            opened: { [weak self] id in open(id.flatMap { self?.destination(of: $0) }) },
            presentation: { [weak self] id in self?.presentation(of: id) ?? .nothing }
        )
        // What an earlier run left behind is about prompts that are gone.
        delivery.removeAll()
    }

    private func destination(of id: UUID) -> WindowRequest? { isHolding ? nil : planner.destination(of: id) }

    /// Reads the permission again; the user can change it at any time.
    func refreshPermission() async {
        permission = await delivery.permission()
        isSoundOff = await delivery.isSoundOff()
    }

    /// A connection never asks for the permission: that would interrupt what
    /// the user connects for. A drop that asks is not played, because the
    /// answer can come much later.
    private func canPlay(_ next: @MainActor () -> VPNSound?) async -> Bool {
        guard next() != nil else { return false }
        let current = await delivery.permission()
        // What is due now, not what was before the wait. A hold and a quit
        // leave nothing.
        if current == .notAsked, next() == .dropped { _ = await isAllowed() }
        guard current == .allowed, next() != nil else { return false }
        return await delivery.canPlay()
    }

    /// Returns whether the system took it.
    private func play(_ sound: VPNSound) async -> Bool {
        guard !isHolding, !isShutDown else { return false }
        let id = UUID()
        playable.insert(id)
        // A hold waits until the system has answered, and then clears it.
        adding.insert(id)
        let accepted = await delivery.play(id, sound)
        adding.remove(id)
        // A hold or a quit began while the system took it.
        guard playable.contains(id) else {
            delivery.remove(id)
            return false
        }
        if !accepted { playable.remove(id) }
        return accepted
    }

    private func silence() {
        for id in playable { delivery.remove(id) }
        playable = []
        sounds.note { $0.setSilent(true) }
    }

    /// Applies one event to the planner, with what is on screen, and carries
    /// out the changes.
    func handle(_ event: (inout NotificationPlanner, NotificationPlanner.Visible) -> [NotificationPlanner.Change]) {
        carryOut(event(&planner, visible()))
        updateTrouble()
    }

    private func carryOut(_ changes: [NotificationPlanner.Change]) {
        for change in changes {
            switch change {
            case .withdraw(let id): delivery.remove(id)
            case .post(let notification): Task { await post(notification) }
            }
        }
    }

    private func updateTrouble() {
        if planner.trouble != trouble { trouble = planner.trouble }
    }

    // MARK: Holding back

    /// Posts nothing from now on, and returns once the system has none left:
    /// first those on their way arrive, then all are removed. False if that did
    /// not happen within `limit`, or another hold is on; then there is no hold,
    /// and what is still true is posted again once its removal is certain.
    func hold(limit: @escaping @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(5)) }) async -> Bool {
        guard !isHolding else { return false }
        isHolding = true
        silence()
        planner.holdBegan()
        updateTrouble()
        // The system may never answer, so nothing here waits for it alone.
        let answer = FirstAnswer()
        Task { await clear(answer) }
        let timer = Task { if (try? await limit()) != nil { answer.give(false) } }
        let cleared = await answer.value()
        timer.cancel()
        if !cleared { release() }
        return cleared
    }

    /// Ends a hold and posts what is still true.
    func release() {
        guard isHolding else { return }
        (isHolding, isCleared) = (false, false)
        if !isShutDown { sounds.note { $0.setSilent(false) } }
        let changes = planner.holdEnded(onTheirWay: adding)
        updateTrouble()
        carryOut(changes)
    }

    /// Goes on after the limit has passed if the removal was already asked for:
    /// what is still true is told again only when the old one is gone.
    private func clear(_ answer: FirstAnswer) async {
        while !adding.isEmpty {
            guard answer.first == nil else { return }
            try? await Task.sleep(for: .milliseconds(20))
        }
        guard answer.first == nil else { return }
        let shown = planner.shown
        removing.formUnion(shown)
        delivery.removeAll()
        while true {
            let present = await delivery.present()
            if answer.first == nil ? present.isEmpty : present.isDisjoint(with: shown) { break }
            try? await Task.sleep(for: answer.first == nil ? .milliseconds(20) : .seconds(1))
        }
        let changes = planner.wereRemoved(shown)
        if answer.first == nil {
            isCleared = true
            answer.give(true)
        }
        carryOut(changes)
    }

    /// The first of several answers; the others are dropped.
    @MainActor
    private final class FirstAnswer {
        private(set) var first: Bool?
        private var waiting: CheckedContinuation<Bool, Never>?

        func give(_ answer: Bool) {
            guard first == nil else { return }
            first = answer
            waiting?.resume(returning: answer)
            waiting = nil
        }

        func value() async -> Bool {
            if let first { return first }
            return await withCheckedContinuation { waiting = $0 }
        }
    }

    func automaticTryWillStart(_ profileID: ProfileID, _ attemptID: AttemptID) {
        planner.automaticTryWillStart(profileID, attemptID)
        sounds.note { $0.automaticTryWillStart(profileID, attemptID) }
    }

    /// See ``NotificationPlanner/restoredConnection(of:)``.
    func restoredConnection(of profileID: ProfileID) -> AttemptID? { planner.restoredConnection(of: profileID) }

    /// For an accepted quit.
    func shutDown() {
        isShutDown = true
        silence()
        handle { planner, _ in planner.shutDown() }
    }

    private func post(_ notification: NotificationPlanner.Notification) async {
        await settle()
        // Before asking too: no question for a reason that has ended.
        guard !isHolding, isStillNeeded(notification.id) else { return }
        guard await isAllowed() else {
            if !isHolding { carryOut(planner.wasDelivered(notification.id, false)) }
            return
        }
        if notification.kind == .certificate { refreshCertificates() }
        // The end of a hold posts it again, with an identifier of its own.
        guard !isHolding, isStillNeeded(notification.id) else { return }
        adding.insert(notification.id)
        let accepted = await delivery.add(notification.id, notification.text)
        adding.remove(notification.id)
        // Withdrawn while the system took it: that removal came too early.
        guard planner.isWanted(notification.id) else { return delivery.remove(notification.id) }
        carryOut(planner.wasDelivered(notification.id, accepted))
        guard accepted, notification.kind == .certificate else { return }
        Task {
            var isWaiting = true
            while isWaiting || isHolding || removing.contains(notification.id) {
                await untilShown()
                guard planner.isWanted(notification.id) else { return }
                isWaiting = await delivery.isWaiting(notification.id)
            }
            wasShown(notification.id)
        }
    }

    /// One that is being removed can still be shown for a moment. It is told
    /// again after the hold.
    private func wasShown(_ id: UUID) {
        guard !removing.contains(id) else { return }
        planner.wasShown(id)
        storeToldCertificates()
    }

    private func presentation(of id: UUID) -> NotificationPresentation {
        if playable.contains(id) { return .soundOnly }
        if isCleared {
            planner.wasSuppressed(id)
            return .nothing
        }
        guard isStillNeeded(id) else { return .nothing }
        wasShown(id)
        return planner.isOnlyListed(id, visible: visible()) ? .listOnly : .alert
    }

    private func isStillNeeded(_ id: UUID) -> Bool {
        defer { storeToldCertificates() }
        return planner.isStillNeeded(id, visible: visible())
    }

    private func storeToldCertificates() {
        for told in planner.takeUnstoredCertificates() { certificateWasTold(told) }
    }

    private func isAllowed() async -> Bool {
        if let asking { return await asking.value == .allowed }
        let task = Task { [delivery] in
            let current = await delivery.permission()
            return current == .notAsked ? await delivery.requestPermission() : current
        }
        asking = task
        permission = await task.value
        asking = nil
        return permission == .allowed
    }
}

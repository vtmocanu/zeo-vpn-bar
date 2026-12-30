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
}

/// Carries out what ``NotificationPlanner`` decides.
@MainActor
@Observable
final class NotificationDispatcher {
    private(set) var permission: NotificationPermission = .notAsked
    @ObservationIgnored private var planner = NotificationPlanner()
    @ObservationIgnored private let delivery: any NotificationDelivery
    /// Gives a window the time to draw what just happened, so that `visible`
    /// can tell whether the user has it on screen.
    @ObservationIgnored private let settle: @MainActor () async -> Void
    /// What the frontmost window really shows. Nothing until a window says so.
    @ObservationIgnored var visible: @MainActor () -> NotificationPlanner.Visible = { .init() }
    /// Reads the date again and reports what changed. The user can answer the
    /// question for the permission a day later.
    @ObservationIgnored var refreshCertificates: @MainActor () -> Void = {}
    /// Stores that the user got a notice about a certificate.
    @ObservationIgnored var certificateWasTold: @MainActor (NotificationPlanner.ToldCertificate) -> Void = { _ in }
    /// The one question to the user in flight; every post waits for it.
    @ObservationIgnored private var asking: Task<NotificationPermission, Never>?

    init(
        delivery: any NotificationDelivery,
        settle: @escaping @MainActor () async -> Void
    ) {
        self.delivery = delivery
        self.settle = settle
    }

    /// `open` gets what to show, or nil for the window alone. It only
    /// navigates.
    func activate(open: @escaping @MainActor (WindowRequest?) -> Void) {
        delivery.activate(
            opened: { [weak self] id in open(id.flatMap { self?.planner.destination(of: $0) }) },
            presentation: { [weak self] id in self?.presentation(of: id) ?? .nothing }
        )
        // What an earlier run left behind is about prompts that are gone.
        delivery.removeAll()
    }

    /// Reads the permission again; the user can change it at any time.
    func refreshPermission() async { permission = await delivery.permission() }

    /// Applies one event to the planner, with what is on screen, and carries
    /// out the changes.
    func handle(_ event: (inout NotificationPlanner, NotificationPlanner.Visible) -> [NotificationPlanner.Change]) {
        carryOut(event(&planner, visible()))
    }

    private func carryOut(_ changes: [NotificationPlanner.Change]) {
        for change in changes {
            switch change {
            case .withdraw(let id): delivery.remove(id)
            case .post(let notification): Task { await post(notification) }
            }
        }
    }

    func automaticTryWillStart(_ profileID: ProfileID, _ attemptID: AttemptID) {
        planner.automaticTryWillStart(profileID, attemptID)
    }

    /// See ``NotificationPlanner/restoredConnection(of:)``.
    func restoredConnection(of profileID: ProfileID) -> AttemptID? { planner.restoredConnection(of: profileID) }

    /// For an accepted quit.
    func shutDown() { handle { planner, _ in planner.shutDown() } }

    private func post(_ notification: NotificationPlanner.Notification) async {
        await settle()
        // Before asking too: no question for a reason that has ended.
        guard isStillNeeded(notification.id) else { return }
        guard await isAllowed() else { return carryOut(planner.wasDelivered(notification.id, false)) }
        if notification.kind == .certificate { refreshCertificates() }
        guard isStillNeeded(notification.id) else { return }
        let accepted = await delivery.add(notification.id, notification.text)
        // Withdrawn while the system took it: that removal came too early.
        guard planner.isWanted(notification.id) else { return delivery.remove(notification.id) }
        carryOut(planner.wasDelivered(notification.id, accepted))
        storeToldCertificates()
    }

    private func presentation(of id: UUID) -> NotificationPresentation {
        guard isStillNeeded(id) else { return .nothing }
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

import Foundation
import UserNotifications

/// The only place that uses the system's notification centre. The centre
/// needs an app bundle, so only the production graph creates this.
@MainActor
final class SystemNotificationDelivery: NSObject, NotificationDelivery, UNUserNotificationCenterDelegate {
    private var opened: (@MainActor (UUID?) -> Void)?
    private var presentation: (@MainActor (UUID) -> NotificationPresentation)?

    override nonisolated init() { super.init() }

    private var center: UNUserNotificationCenter { .current() }

    func activate(opened: @escaping @MainActor (UUID?) -> Void, presentation: @escaping @MainActor (UUID) -> NotificationPresentation) {
        self.opened = opened
        self.presentation = presentation
        center.delegate = self
    }

    func permission() async -> NotificationPermission {
        switch await center.notificationSettings().authorizationStatus {
        case .notDetermined: return .notAsked
        case .authorized, .provisional: return .allowed
        case .denied: return .denied
        // Unknown to this build: nothing is posted.
        @unknown default: return .denied
        }
    }

    func requestPermission() async -> NotificationPermission {
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
        return await permission()
    }

    func add(_ id: UUID, _ text: NotificationText) async -> Bool {
        let content = UNMutableNotificationContent()
        content.title = text.title
        content.body = text.body
        do {
            try await center.add(UNNotificationRequest(identifier: id.uuidString, content: content, trigger: nil))
            return true
        } catch {
            return false
        }
    }

    /// Without title and text, macOS shows no banner and keeps no entry in
    /// Notification Center.
    func play(_ id: UUID, _ sound: VPNSound) async -> Bool {
        let content = UNMutableNotificationContent()
        content.sound = switch sound {
        case .dropped: .default
        case .connected: UNNotificationSound(named: .init("Glass.aiff"))
        }
        do {
            try await center.add(UNNotificationRequest(identifier: id.uuidString, content: content, trigger: nil))
            return true
        } catch {
            return false
        }
    }

    /// Someone who allowed notifications before the app had sounds has none
    /// yet. Asking again adds them, and macOS shows no question.
    func canPlay() async -> Bool {
        if await center.notificationSettings().soundSetting == .notSupported, !hasAskedForSound {
            hasAskedForSound = true
            _ = await requestPermission()
        }
        return await center.notificationSettings().soundSetting == .enabled
    }

    private var hasAskedForSound = false

    func isSoundOff() async -> Bool { await center.notificationSettings().soundSetting == .disabled }

    func remove(_ id: UUID) {
        center.removePendingNotificationRequests(withIdentifiers: [id.uuidString])
        center.removeDeliveredNotifications(withIdentifiers: [id.uuidString])
    }

    func removeAll() {
        center.removeAllPendingNotificationRequests()
        center.removeAllDeliveredNotifications()
    }

    func isWaiting(_ id: UUID) async -> Bool {
        await center.pendingNotificationRequests().contains { $0.identifier == id.uuidString }
    }

    func present() async -> Set<UUID> {
        let waiting = await center.pendingNotificationRequests().map(\.identifier)
        let shown = await center.deliveredNotifications().map(\.request.identifier)
        return Set((waiting + shown).compactMap(UUID.init))
    }

    /// Shown while the app is active too, unless its reason ended or came on
    /// screen while the system took it.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        guard let id = UUID(uuidString: notification.request.identifier) else { return [] }
        return switch await presentation?(id) ?? .nothing {
        case .alert: [.banner, .list]
        case .listOnly: [.list]
        case .soundOnly: [.sound]
        case .nothing: []
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse
    ) async {
        guard response.actionIdentifier == UNNotificationDefaultActionIdentifier else { return }
        let id = UUID(uuidString: response.notification.request.identifier)
        await opened?(id)
    }
}

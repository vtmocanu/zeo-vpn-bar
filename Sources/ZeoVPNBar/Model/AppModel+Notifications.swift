import ProfileStore
import VPNCore
import VPNRuntime

/// Tells ``NotificationPlanner`` what happened.
extension AppModel {
    func makeNotifications() -> NotificationDispatcher {
        let dispatcher = NotificationDispatcher(delivery: dependencies.notifications())
        dispatcher.visible = { [weak self] in
            guard let self, let shown = profilePage?.shown else { return .init() }
            return visible(onPageOf: shown.profileID, drawn: shown.state)
        }
        return dispatcher
    }

    /// What a page in sight says to the user. It counts only when it has
    /// drawn the current state: a page that is a step behind shows neither the
    /// new prompt nor the failure.
    func visible(onPageOf profileID: ProfileID, drawn: ProfileRuntimeState) -> NotificationPlanner.Visible {
        guard drawn == runtimeStates[profileID] ?? .disconnected else { return .init() }
        switch drawn {
        case .failed, .cleanupPending: return .init(endedProfile: profileID)
        // "Disconnected" alone does not say that something went wrong.
        default: break
        }
        guard let attemptID = drawn.attemptID, let prompt = NotificationPlanner.Prompt(drawn) else { return .init() }
        return .init(prompt: .init(profileID: profileID, attemptID: attemptID, prompt: prompt))
    }

    /// Call whenever the preferences were read.
    func applyNotificationSettings() {
        guard let localPreferences else { return }
        notifications.handle { planner, _ in
            planner.settingsChanged(.init(
                needsUser: localPreferences.isOn(.notifyWhenNeeded),
                ended: localPreferences.isOn(.notifyWhenEnded),
                showsNames: localPreferences.isOn(.showProfileNamesInNotifications)
            ))
        }
    }

    /// Call whenever the list of profiles was read.
    func applyNotificationProfiles() {
        let names = Dictionary(profiles.map { ($0.id, $0.displayName) }) { first, _ in first }
        notifications.handle { planner, _ in planner.profilesChanged(names) }
    }

    /// Stores one setting of the app. Returns why it was refused, if it was.
    func setAppPreference(_ preference: AppPreference, to value: Bool) async -> UIMessage? {
        await changeLocalPreferences { try await $0.setAppPreference(preference, to: value) }
    }

    /// A click on a notification only navigates: to the profile's current
    /// state, or to the window alone when the notification is an old one.
    func openFromNotification(_ profileID: ProfileID?) {
        if let profileID { requestWindow(.profile(profileID)) }
        opensMainWindow = true
    }
}

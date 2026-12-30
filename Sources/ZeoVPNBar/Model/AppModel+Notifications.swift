import ProfileStore
import VPNCore
import VPNRuntime

/// Tells ``NotificationPlanner`` what happened.
extension AppModel {
    func makeNotifications() -> NotificationDispatcher {
        let dispatcher = NotificationDispatcher(
            delivery: dependencies.notifications(), settle: { [weak self] in await self?.notificationSettle() }
        )
        dispatcher.visible = { [weak self] in
            guard let self else { return .init() }
            var visible = profilePage?.shown.map { self.visible(onPageOf: $0.profileID, drawn: $0.state) } ?? .init()
            visible.certificateProfile = certificateLine?.shown.flatMap { self.certificateProfile(onPageOf: $0) }
            visible.checkFailures = checks?.failuresInSight ?? []
            return visible
        }
        dispatcher.refreshCertificates = { [weak self] in self?.refreshCertificateExpiry() }
        dispatcher.certificateWasTold = { [weak self] told in
            guard let self else { return }
            // Not stored: the notice can come once more after a restart.
            Task { [profileStore] in try? await profileStore.recordCertificateNotice(told.notice, for: told.profileID) }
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
        case .connected, .connectedWithPersistenceWarning: return .init(connectedProfile: profileID)
        // "Disconnected" alone does not say that something went wrong.
        default: break
        }
        guard let attemptID = drawn.attemptID, let prompt = NotificationPlanner.Prompt(drawn) else { return .init() }
        return .init(prompt: .init(profileID: profileID, attemptID: attemptID, prompt: prompt))
    }

    /// Call for every runtime state. A connection that automatic reconnect
    /// restored is looked at again when it has held for a while.
    func notifyOfState(_ profileID: ProfileID, _ state: ProfileRuntimeState) {
        let earlier = notifications.restoredConnection(of: profileID)
        notifications.handle { $0.stateChanged(profileID, state, visible: $1) }
        guard let attemptID = notifications.restoredConnection(of: profileID), attemptID != earlier else { return }
        Task { [weak self, reconnectionHold] in
            guard (try? await reconnectionHold()) != nil else { return }
            self?.notifications.handle { $0.connectionHeld(profileID, attemptID, visible: $1) }
        }
    }

    /// The profile, if its page has drawn the current warning about the
    /// certificate it has now.
    func certificateProfile(onPageOf drawn: CertificateWarningProbe.Content) -> ProfileID? {
        guard let profile = profiles.first(where: { $0.id == drawn.profileID }), !isReplacingOrDeleting(profile.id),
              drawn.certificate == Self.clientIdentity(profile.backendExtension), certificateWarning(for: profile) == drawn.warning
        else { return nil }
        return profile.id
    }

    /// The list of profiles is behind the store until this has ended.
    private func isReplacingOrDeleting(_ profileID: ProfileID) -> Bool {
        identitySaves.contains(profileID) || controlDeletions[profileID] != nil
    }

    /// Call whenever the date or the certificates' details were read, and when
    /// a certificate is being replaced or its profile deleted: until that
    /// ended, none is due.
    func applyNotificationCertificates() {
        // Without the preferences it is not known what was told already.
        guard let localPreferences else { return }
        let calendar = certificateCalendar()
        var due: [ProfileID: NotificationPlanner.DueCertificate] = [:]
        var told: Set<NotificationPlanner.ToldCertificate> = []
        for profile in profiles {
            if let notice = localPreferences.certificateNotice(of: profile.id) { told.insert(.init(profileID: profile.id, notice: notice)) }
            guard let identity = Self.clientIdentity(profile.backendExtension), !isReplacingOrDeleting(profile.id) else { continue }
            let expiry = ClientIdentityExpiry(certificateDetails[identity], now: certificateNow, calendar: calendar)
            guard let stage = expiry.notice else { continue }
            due[profile.id] = .init(notice: .init(certificate: identity, stage: stage), isLastDay: expiry == .expiresToday)
        }
        notifications.handle { planner, _ in planner.certificatesChanged(due, told: told) }
    }

    /// Call whenever the scheduled runs of the checks were counted.
    func applyNotificationChecks() {
        guard let checks, knowsNotificationSettings else { return }
        notifications.handle { planner, _ in planner.checksChanged(checks.failuresToNotify) }
    }

    /// Call whenever the preferences were read.
    func applyNotificationSettings(_ localPreferences: LocalPreferences) {
        notifications.handle { planner, _ in
            planner.settingsChanged(.init(
                needsUser: localPreferences.isOn(.notifyWhenNeeded),
                ended: localPreferences.isOn(.notifyWhenEnded),
                reconnected: localPreferences.isOn(.notifyWhenReconnected),
                certificate: localPreferences.isOn(.notifyBeforeCertificateExpires),
                checks: localPreferences.isOn(.notifyWhenCheckFails),
                showsNames: localPreferences.isOn(.showProfileNamesInNotifications)
            ))
        }
        knowsNotificationSettings = true
        applyNotificationChecks()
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
    /// state or the checks, or to the window alone when the notification is an
    /// old one.
    func openFromNotification(_ request: WindowRequest?) {
        if let request { requestWindow(request) }
        opensMainWindow = true
    }
}

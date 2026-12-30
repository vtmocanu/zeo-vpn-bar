import Dispatch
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
            var visible = profilePage?.shown.map { self.visible(onPage: $0) } ?? .init()
            visible.certificateProfile = certificateLine?.shown.flatMap { self.certificateProfile(onPageOf: $0) }
            visible.checkFailures = checks?.failuresInSight ?? []
            return visible
        }
        dispatcher.refreshCertificates = { [weak self] in self?.refreshCertificateExpiry() }
        dispatcher.certificateWasTold = { [weak self] told in
            // Not stored: the notice can come once more after a restart.
            self?.markCertificate { try? await $0.recordCertificateNotice(told.notice, for: told.profileID) }
        }
        dispatcher.certificateWasNotTold = { [weak self] untold in
            guard let self else { return }
            markCertificate { try? await $0.forgetCertificateNotice(untold.notice, for: untold.profileID) }
            takesBackCertificateMark = true
        }
        return dispatcher
    }

    /// One after the other, so that a mark is never taken back before it is made.
    private func markCertificate(_ change: @escaping @Sendable (ProfileStore) async -> Void) {
        // Not on the main actor, which a quit holds until this has ended.
        certificateMark = Task.detached { [profileStore, previous = certificateMark] in
            await previous?.value
            await change(profileStore)
        }
    }

    /// For a quit: waits until a mark that was wrong is taken back, or the next
    /// start would never tell that notice. There is no time limit: the store
    /// only works on small local files and never waits for the main actor. A
    /// mark that is lost by quitting only repeats a notice, so it is not waited
    /// for.
    func finishTakingBackCertificateMarks() {
        guard takesBackCertificateMark, let certificateMark else { return }
        let done = DispatchSemaphore(value: 0)
        Task.detached {
            await certificateMark.value
            done.signal()
        }
        done.wait()
    }

    /// What a page in sight says to the user. It counts only when it has
    /// drawn the current state: a page that is a step behind shows neither the
    /// new prompt nor the failure, nor why automatic reconnect stopped.
    func visible(onPage drawn: ProfilePageProbe.Content) -> NotificationPlanner.Visible {
        let (profileID, state) = (drawn.profileID, drawn.state)
        guard state == runtimeStates[profileID] ?? .disconnected else { return .init() }
        var visible = NotificationPlanner.Visible()
        if let stop = drawn.stop, stop == shownReconnect(profileID)?.stop { visible.stoppedProfile = profileID }
        switch state {
        case .failed, .cleanupPending: visible.endedProfile = profileID
        case .connected, .connectedWithPersistenceWarning:
            let details = ProfileStatusDisplay.current(connectionDetails[profileID], for: state)
            if !drawn.isRepairing, details?.isReconnecting != true { visible.connectedProfile = profileID }
        // "Disconnected" alone does not say that something went wrong.
        default:
            if let attemptID = state.attemptID, let prompt = NotificationPlanner.Prompt(state) {
                visible.prompt = .init(profileID: profileID, attemptID: attemptID, prompt: prompt)
            }
        }
        return visible
    }

    /// Call for every runtime state. A connection that automatic reconnect
    /// restored is looked at again when it has held for a while.
    func notifyOfState(_ profileID: ProfileID, _ state: ProfileRuntimeState) {
        let earlier = notifications.restoredConnection(of: profileID)
        notifications.handle { $0.stateChanged(profileID, state, visible: $1) }
        guard let attemptID = notifications.restoredConnection(of: profileID), attemptID != earlier else { return }
        Task { [weak self, reconnectionHold] in
            guard (try? await reconnectionHold()) != nil else { return }
            await self?.connectionHeld(profileID, attemptID)
        }
    }

    /// Asks the runtime too: a drop can be on its way here. Nothing is said
    /// while the engine repairs the tunnel, nor once it has.
    func connectionHeld(_ profileID: ProfileID, _ attemptID: AttemptID) async {
        let details = await coordinator.connectionDetails(profileID: profileID)
        let state = await coordinator.state(of: profileID)
        guard state.isConnected, state.attemptID == attemptID,
              ProfileStatusDisplay.current(details, for: state)?.isReconnecting != true
        else { return }
        notifications.handle { $0.connectionHeld(profileID, attemptID, visible: $1) }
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

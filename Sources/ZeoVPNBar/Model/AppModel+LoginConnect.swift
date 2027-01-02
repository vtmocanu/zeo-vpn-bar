import ProfileStore
import VPNCore
import VPNRuntime

/// What was asked for owed cleanup while profiles wait to be connected.
struct LoginCleanup {
    var isAsking = false
    var askedAt: ContinuousClock.Instant?
    /// Asking again cannot help here; only the user can go on.
    var hopeless: Set<ProfileID> = []
}

/// Connects the chosen profiles after a login. ``LoginConnectPlan`` decides
/// what starts and when; ``ReconnectSupervisor`` holds the plan, because
/// everything that ends an attempt also ends a start that waits here.
extension AppModel {
    /// Off for every profile unless this build of macOS was measured.
    var connectAtLoginIsOffered: Bool { loginMarkIsMeasured }

    /// Turns the option on or off for one profile. Returns why it was refused,
    /// if it was.
    @discardableResult
    func setConnectAtLogin(_ value: Bool, for profileID: ProfileID) async -> UIMessage? {
        // Off counts from here, also if the write then fails.
        if !value { reconnect.withdrawLoginStart(profileID) }
        return await changeLocalPreferences { try await $0.setConnectAtLogin(value, for: profileID) }
    }

    /// Called once, after everything was read for the first time.
    func planLoginConnects(launchedAt: ContinuousClock.Instant) {
        guard connectAtLoginIsOffered, storeStatus == .ready, loginItemStatus == .on, !reconnect.allLoginWithdrawn
        else { return }
        reconnect.loginPlan = LoginConnectPlan(
            launch: openedAtLogin == true ? .confirmedLogin : .notConfirmed, launchedAt: launchedAt,
            profiles: profiles.map(\.id).filter {
                localPreferences?.connectAtLogin($0) == true && !reconnect.loginWithdrawn.contains($0)
            }
        )
        guard reconnect.loginPlan != nil else { return }
        Task { await runLoginPlan() }
    }

    /// Looks every few seconds, because neither the helper, the network nor
    /// owed cleanup tells the app when it is ready. Ends with the plan.
    private func runLoginPlan() async {
        while reconnect.loginPlan != nil {
            await refreshHelperStatus()
            if !profilesWithLeaseRecords.isEmpty || !pendingDeletions.isEmpty { await reloadCleanupLists() }
            // The last read: it ends the plan unless the login item is on.
            await refreshLoginItem()
            askForOwedCleanup()
            // Read here: the network can have gone during the reads above.
            let hasNetwork = dependencies.isOnline()
            let now = loginNow()
            // Nothing suspends between this look and the request of the start.
            let step = reconnect.loginPlan?.step(
                at: now, readiness: { loginReadiness($0, hasNetwork: hasNetwork) }, progress: loginProgress
            )
            var pause = loginInterval
            switch step {
            case nil: return
            case .finished(let missed)?:
                reconnect.loginPlan = nil
                for item in missed { profileMessages[item.profileID] = .notConnectedAtLogin(item.reason) }
                return
            case .wait(let until)?: pause = min(pause, now.duration(to: until))
            case .start(let profileID, let deadline)?: startAtLogin(profileID, before: deadline)
            }
            await loginSleep(pause)
        }
    }

    /// Profiles that owe cleanup of an ended connection. One with an attempt
    /// has a record as well, but owes nothing yet.
    private var profilesOwingCleanup: [ProfileID] {
        profiles.map(\.id).filter { id in
            runtimeStates[id]?.attemptID == nil && (leaseReleaseCleanup(id) != nil || profilesWithLeaseRecords.contains(id))
        }
    }

    /// Asks the helper again for cleanup that is owed, one request at a time and
    /// only while a profile waits, until the plan's deadline. The first answer can be a failure from a
    /// healthy helper, because it only begins the work then. Deleted profiles
    /// are waited for, not asked for.
    private func askForOwedCleanup() {
        let now = loginNow()
        guard loginPlanWaits(at: now), helperStatus.allowsPrivilegedActions,
              !loginCleanup.isAsking, loginCleanup.askedAt.map({ now >= $0.advanced(by: loginCleanupInterval) }) != false
        else { return }
        let owing = profilesOwingCleanup.filter { !loginCleanup.hopeless.contains($0) }
        guard !owing.isEmpty else { return }
        loginCleanup.isAsking = true
        loginCleanup.askedAt = now
        Task {
            // Counted as an action, so stop() returns after it.
            _ = await unlessStopped { await recoverForLogin(owing) }
            loginCleanup.isAsking = false
        }
    }

    private func recoverForLogin(_ owing: [ProfileID]) async {
        for id in owing {
            // Looked at again for each: the one before can have taken long.
            guard loginPlanWaits(at: loginNow()) else { return }
            guard profilesOwingCleanup.contains(id) else { continue }
            // Not through retryCleanup(_:), which writes the profile's message.
            // A refusal by the store changes nothing, so it is asked again.
            try? await coordinator.recoverOwedLeases(profileID: id)
            if case .cleanupPending(let summary) = await coordinator.state(of: id), !summary.retryable {
                loginCleanup.hopeless.insert(id)
            }
        }
    }

    private func loginPlanWaits(at now: ContinuousClock.Instant) -> Bool {
        reconnect.loginPlan.map { !$0.waiting.isEmpty && now < $0.deadline } ?? false
    }

    private func loginReadiness(_ profileID: ProfileID, hasNetwork: Bool) -> LoginConnectPlan.Readiness {
        guard let profile = profiles.first(where: { $0.id == profileID }),
              localPreferences?.connectAtLogin(profileID) == true else { return .out }
        let control = connectControl(for: profile)
        switch control {
        case .cancel, .disconnect, .unavailable(.busy), .unavailable(.deletionPending): return .out
        case .notInstalled, .unavailable: return .notYet(.control(control))
        case .connect: break
        }
        // Connect is offered then too, but only the user may go ahead.
        let owing = profilesOwingCleanup
        if owing.contains(profileID) { return .notYet(.cleanupOwed) }
        let deletionOwes = pendingDeletions.contains { $0.steps.contains { $0.kind == .helperLease && $0.outcome != .done } }
        if !owing.isEmpty || deletionOwes { return .notYet(.otherCleanupOwed) }
        return hasNetwork ? .ready : .notYet(.noNetwork)
    }

    private func loginProgress(_ profileID: ProfileID) -> LoginConnectPlan.Progress {
        if reconnect.hasLoginStart(profileID) { return .starting }
        switch runtimeStates[profileID] ?? .disconnected {
        case .connecting, .finalizingCredentials, .disconnecting: return .connecting
        case .waitingForAuthentication, .waitingForCredentialAccess, .connected, .connectedWithPersistenceWarning,
             .disconnected, .cleanupPending, .failed: return .settled
        }
    }

    /// In a task of its own: the call lasts as long as a password question.
    private func startAtLogin(_ profileID: ProfileID, before deadline: ContinuousClock.Instant) {
        let attemptID = AttemptID()
        guard let permit = reconnect.requestLoginStart(profileID, attemptID) else { return }
        Task {
            // System Settings can have changed since the loop's read. Off
            // withdraws this start, and its permit with it.
            await refreshLoginItem()
            // The network can have gone during that read.
            if !dependencies.isOnline() {
                if reconnect.loginStartSettled(profileID, attemptID) { waitAgainAtLogin(profileID, .noNetwork) }
                return
            }
            let start = await startAttempt(
                profileID, promptingFor: [], attemptID: attemptID, permit: permit, automatic: true, before: deadline
            )
            if case .started = start { return }
            // False once the user took over: then this start says nothing.
            guard reconnect.loginStartSettled(profileID, attemptID) else { return }
            switch start {
            case .refused(.runtime(.cleanupOwed)): waitAgainAtLogin(profileID, .cleanupOwed)
            case .withdrawn: profileMessages[profileID] = .notConnectedAtLogin(.tooLate)
            case .started, .refused: break
            }
        }
    }

    /// Back into the plan. Says why not, when the plan gave up while the
    /// start was still on its way.
    private func waitAgainAtLogin(_ profileID: ProfileID, _ reason: LoginConnectPlan.Reason) {
        if reconnect.loginPlan?.putBack(profileID) != true { profileMessages[profileID] = .notConnectedAtLogin(reason) }
    }
}

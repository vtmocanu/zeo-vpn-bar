import AppControl
import VPNCore
import VPNRuntime

/// One `logs --follow` connection's place in the model: which profiles it
/// follows and what each was last shown.
@MainActor
final class ControlFollowRegistration {
    let profile: ProfileID?
    let queue: ControlFollowQueue
    var followers: [ProfileID: ControlDiagnosticsFollower]

    init(profile: ProfileID?, queue: ControlFollowQueue, followers: [ProfileID: ControlDiagnosticsFollower]) {
        self.profile = profile
        self.queue = queue
        self.followers = followers
    }
}

/// Answers the command-line tool from the model's own mirrors, the same
/// values and wording the menu and details view show. Creating a profile is
/// in AppModel+ControlCreate.
extension AppModel {
    /// `stillWanted` is checked here, on the main actor, before any model
    /// work: a request its connection abandoned while it waited for this
    /// actor gets a refusal and registers nothing.
    func controlAnswer(_ request: ControlRequest, stillWanted: () -> Bool = { true }) -> ControlAnswer {
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        // The menu's Quit works while the store loads; so does this.
        if request.operation == .quit { return controlQuit() }
        if storeStatus == .loading { return .refusal(ControlError(.notReady)) }
        switch request.operation {
        case .status:
            return statusAnswer()
        case .connect, .disconnect, .connectTracked, .disconnectAttempt:
            guard let selector = request.profile else { return .refusal(ControlError(.malformedRequest)) }
            switch resolveControlProfile(selector) {
            case .found(let profile): return controlAction(request, profile: profile)
            case .refused(let error): return .refusal(error)
            }
        case .logs:
            let selected: [VPNProfile]
            if let selector = request.profile {
                switch resolveControlProfile(selector) {
                case .found(let profile): selected = [profile]
                case .refused(let error): return .refusal(error)
                }
            } else {
                selected = profiles
            }
            return logsAnswer(selected, follow: request.follow, filter: request.profile == nil ? nil : selected.first?.id)
        case .createProfile:
            // Answered by ``controlCreateProfile(_:stillWanted:)``, which
            // awaits the store; the handler routes it there.
            return .refusal(ControlError(.malformedRequest))
        case .renameProfile:
            // Answered by ``controlRenameProfile(_:to:stillWanted:)``, as above.
            return .refusal(ControlError(.malformedRequest))
        case .helperRemove:
            return controlHelperRemove()
        case .helperInstall:
            return controlHelperInstall()
        case .helperResume:
            return controlHelperResume()
        case .quit:
            return controlQuit()
        case .quitGuarded:
            // Answered by ``controlGuardedQuit(_:stillWanted:)``, which awaits
            // the runtimes; the handler routes it there.
            return .refusal(ControlError(.malformedRequest))
        case .showProfile:
            guard let selector = request.profile else { return .refusal(ControlError(.malformedRequest)) }
            return controlShowProfile(selector)
        }
    }

    enum ControlProfileResolution {
        case found(VPNProfile)
        case refused(ControlError)
    }

    /// An exact profile ID, else an exact display name that only one
    /// profile has.
    func resolveControlProfile(_ selector: String) -> ControlProfileResolution { Self.resolve(selector, in: profiles) }

    nonisolated static func resolve(_ selector: String, in profiles: [VPNProfile]) -> ControlProfileResolution {
        if let id = ProfileID(rawValue: selector), let profile = profiles.first(where: { $0.id == id }) {
            return .found(profile)
        }
        let named = profiles.filter { $0.displayName == selector }
        switch named.count {
        case 0: return .refused(ControlError(.unknownProfile))
        case 1: return .found(named[0])
        default: return .refused(ControlError(.ambiguousProfile, candidates: named.map(\.id.rawValue)))
        }
    }

    // MARK: Status

    /// `status --refresh`: joins the serialized helper read (a read already
    /// running joins it; one started before a phase change is not trusted),
    /// waits until a read of the current phase is published, then answers.
    /// It only reads: nothing is registered, installed or removed. A read
    /// that fails publishes the state it found, and that is the answer; a
    /// read the server stops waiting for is answered `timedOut` by the
    /// server, never with the earlier reading.
    func controlFreshStatus(stillWanted: () -> Bool = { true }) async -> ControlAnswer {
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        if storeStatus == .loading { return .refusal(ControlError(.notReady)) }
        await readFreshHelperStatus()
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        return statusAnswer(fresh: true)
    }

    private func statusAnswer(fresh: Bool = false) -> ControlAnswer {
        // The lease count only from this request's own read, and only when
        // the helper gave it; otherwise unknown, never zero.
        var leases: Int?
        if fresh {
            switch helperStatus {
            case .ready(let count), .outdated(let count): leases = Int(count)
            default: break
            }
        }
        let app = ControlAppStatus(
            store: Self.controlToken(storeStatus), helperText: helperStatus.summary, helper: Self.controlToken(helperStatus),
            helperFresh: fresh ? true : nil, helperLeases: leases, openedAtLogin: openedAtLogin
        )
        var frames: [ControlResponse] = [.statusBegin(app, profileCount: profiles.count)]
        for profile in profiles {
            frames.append(.profileStatus(controlStatus(of: profile)))
        }
        frames.append(.end(profileCount: profiles.count))
        return ControlAnswer(frames: frames)
    }

    /// The command line cannot show or trust a key, so it points to the app.
    static func controlStateText(_ state: ProfileRuntimeState) -> String {
        RuntimeText.state(state) + (state == .failed(.pinMismatch) ? "; review the server's trust in the app" : "")
    }

    func controlStatus(of profile: VPNProfile) -> ControlProfileStatus {
        let state = runtimeStates[profile.id] ?? .disconnected
        let (retry, retryStopped) = controlReconnect(profile.id)
        var cause: String?
        var cleanup: ControlCleanup?
        switch state {
        case .failed(let failure): cause = Self.controlToken(failure)
        case .cleanupPending(let summary):
            cleanup = Self.controlCleanup(summary)
        default: break
        }
        return ControlProfileStatus(
            id: profile.id.rawValue,
            name: DisplayText.sanitize(profile.displayName),
            backend: profile.backend.rawValue,
            state: Self.controlToken(state),
            stateText: Self.controlStateText(state),
            failureCause: cause,
            cleanup: cleanup,
            connection: connectionDetails[profile.id].flatMap { Self.controlConnection($0, dnsWarning: healthWarning(for: profile.id)) },
            reconnect: retry,
            reconnectStopped: retryStopped
        )
    }

    /// The retry that waits or runs, or else why the last sequence stopped.
    private func controlReconnect(_ profileID: ProfileID) -> (ControlReconnect?, stopped: String?) {
        guard let status = reconnect.statuses[profileID] else { return (nil, nil) }
        let now = reconnectNow().continuous
        let text = ReconnectText.status(status, at: now)
        let limit = ReconnectPolicy.maximumTries
        switch status {
        case .waiting(let number, let next):
            let seconds = ReconnectText.seconds(until: next, from: now)
            return (ControlReconnect(number: number, limit: limit, secondsToNext: seconds, text: text), nil)
        case .trying(let number):
            return (ControlReconnect(number: number, limit: limit, secondsToNext: nil, text: text), nil)
        case .stopped:
            return (nil, text)
        }
    }

    static func controlCleanup(_ summary: CleanupSummary) -> ControlCleanup {
        ControlCleanup(
            scope: summary.scope == .leaseRelease ? "leaseRelease" : "profileDeletion",
            retryable: summary.retryable,
            failures: summary.failures.map(UIText.cleanupFailure)
        )
    }

    /// The details view's rows; nil when the current attempt has reported
    /// no interface or settings. `dnsWarning` is what the window says about
    /// the DNS servers now.
    static func controlConnection(_ details: RuntimeConnectionDetails, dnsWarning: String? = nil) -> ControlConnection? {
        let dns = controlDNS(details, warning: dnsWarning)
        guard details.interfaceName != nil || details.metadata != nil || details.isReconnecting || dns != nil else { return nil }
        let display = ConnectionDetailsDisplay(details)
        func rows(_ group: String, _ rows: [ConnectionDisplayRow]) -> [ControlSettingRow] {
            rows.map { ControlSettingRow(group: group, id: $0.id, title: $0.title, values: $0.values.map(\.value)) }
        }
        return ControlConnection(
            interface: display.interface?.value,
            reconnecting: display.isReconnecting,
            settings: rows("host", display.hostRows) + rows("received", display.receivedRows),
            settingsOverflow: display.overflow,
            dns: dns
        )
    }

    /// The details view's DNS lines plus the helper's own tokens. Nil without
    /// a reported state.
    private static func controlDNS(_ details: RuntimeConnectionDetails, warning: String?) -> ControlDNS? {
        guard let report = details.network, let state = report.dns else { return nil }
        let display = RouteReportDisplay(report, ended: false)
        guard let text = display.dnsState else { return nil }
        return ControlDNS(state: state.rawValue, hold: report.dnsHold?.rawValue, text: text, skipped: display.dnsSkipped, warning: warning)
    }

    // MARK: Logs

    private func logsAnswer(_ selected: [VPNProfile], follow: Bool, filter: ProfileID?) -> ControlAnswer {
        var frames: [ControlResponse] = [.logsBegin(profileCount: selected.count)]
        var followers: [ProfileID: ControlDiagnosticsFollower] = [:]
        for profile in selected {
            let details = connectionDetails[profile.id] ?? .empty
            let display = ConnectionDetailsDisplay(details)
            frames.append(.profileLog(ControlProfileLog(
                id: profile.id.rawValue, name: DisplayText.sanitize(profile.displayName),
                lines: display.diagnostics.map(\.value)
            )))
            followers[profile.id] = ControlDiagnosticsFollower(shown: Self.controlSnapshot(details))
        }
        frames.append(.end(profileCount: selected.count))
        guard follow else { return ControlAnswer(frames: frames) }

        // Registered in the same main-actor turn that captured the initial
        // window, so no update falls between the two.
        let queue = ControlFollowQueue()
        let registration = ControlFollowRegistration(profile: filter, queue: queue, followers: followers)
        let key = ObjectIdentifier(registration)
        controlFollows[key] = registration
        return ControlAnswer(frames: frames, follow: queue, unsubscribe: { [weak self] in
            Task { @MainActor in self?.controlFollows[key] = nil }
        })
    }

    /// Called from the ordered runtime event path for every details update,
    /// so the last lines before an attempt's teardown reach followers before
    /// the reset does.
    func notifyControlFollowers(_ profileID: ProfileID, _ details: RuntimeConnectionDetails) {
        guard !controlFollows.isEmpty else { return }
        let catalog = Set(profiles.map(\.id))
        for registration in controlFollows.values where registration.profile == nil {
            // An all-profile follow keeps a cursor only for profiles still
            // in the catalog.
            registration.followers = registration.followers.filter { catalog.contains($0.key) }
        }
        guard let profile = profiles.first(where: { $0.id == profileID }) else { return }
        let snapshot = Self.controlSnapshot(details)
        let name = DisplayText.sanitize(profile.displayName)
        for registration in controlFollows.values {
            if let only = registration.profile, only != profileID { continue }
            var follower = registration.followers[profileID] ?? ControlDiagnosticsFollower(shown: .idle)
            let event = follower.advance(to: snapshot, id: profileID.rawValue, name: name)
            registration.followers[profileID] = follower
            if let event { registration.queue.push(event) }
        }
    }

    static func controlSnapshot(_ details: RuntimeConnectionDetails) -> ControlDiagnosticsSnapshot {
        let sources = details.diagnosticSources
        return ControlDiagnosticsSnapshot(
            attempt: details.attemptID?.rawValue,
            localAppended: sources.localAppended,
            localWindow: sources.localWindow.map(\.rawValue),
            helperAppended: sources.helperAppended,
            helperWindow: sources.helperWindow.map(\.rawValue)
        )
    }

    /// Ends every follow, for shutdown.
    func finishControlFollows() {
        for registration in controlFollows.values { registration.queue.finish() }
        controlFollows = [:]
        finishControlActions()
        finishControlHelpers()
    }

    // MARK: Tokens

    static func controlToken(_ status: StoreStatus) -> String {
        switch status {
        case .loading: return "loading"
        case .ready: return "ready"
        case .recovery: return "recovery"
        case .unreadable: return "unreadable"
        }
    }

    static func controlToken(_ state: ProfileRuntimeState) -> String {
        switch state {
        case .disconnected: return "disconnected"
        case .connecting: return "connecting"
        case .waitingForAuthentication(_, .credentials): return "waitingForCredentials"
        case .waitingForAuthentication(_, .engineChallenge): return "waitingForChallenge"
        case .waitingForCredentialAccess: return "waitingForKeychain"
        case .finalizingCredentials: return "finalizingCredentials"
        case .connected: return "connected"
        case .connectedWithPersistenceWarning: return "connectedWithPersistenceWarning"
        case .disconnecting: return "disconnecting"
        case .cleanupPending: return "cleanupPending"
        case .failed: return "failed"
        }
    }

    static func controlToken(_ cause: RuntimeFailureCause) -> String {
        switch cause {
        case .userCancelled: return "userCancelled"
        case .authenticationRejected: return "authenticationRejected"
        case .helperDenied: return "helperDenied"
        case .timedOut(.connecting): return "timedOutConnecting"
        case .timedOut(.disconnecting): return "timedOutDisconnecting"
        case .processExited: return "processExited"
        case .cleanupFailed: return "cleanupFailed"
        case .credentialStoreFailure: return "credentialStoreFailure"
        case .pinMismatch: return "pinMismatch"
        case .samlRequired: return "samlRequired"
        case .unsupportedForm: return "unsupportedForm"
        case .gatewayUnreachable: return "gatewayUnreachable"
        case .gatewayRouteUnusable: return "gatewayRouteUnusable"
        case .stoppedPassingData: return "stoppedPassingData"
        case .runnerUntrusted: return "runnerUntrusted"
        case .interfaceUnavailable: return "interfaceUnavailable"
        case .identityUnavailable: return "identityUnavailable"
        case .identityFileFailed: return "identityFileFailed"
        case .certificatePassphrase: return "certificatePassphrase"
        case .launchFailed: return "launchFailed"
        case .engineCrashed: return "engineCrashed"
        case .engineExited: return "engineExited"
        case .helperStopped: return "helperStopped"
        case .invalidMetadata: return "invalidMetadata"
        case .ipChangedOnReconnect: return "ipChangedOnReconnect"
        case .sessionRejected: return "sessionRejected"
        case .invalidAuthResult: return "invalidAuthResult"
        case .importUnusable: return "importUnusable"
        case .keychainLocked: return "keychainLocked"
        case .keyPassphrase: return "keyPassphrase"
        case .helperTooOld: return "helperTooOld"
        case .serverCertificate: return "serverCertificate"
        case .clientCertificate: return "clientCertificate"
        case .nameNotAnswered: return "nameNotAnswered"
        case .serverNotAnswering: return "serverNotAnswering"
        case .serverLost: return "serverLost"
        case .noCommonCipher: return "noCommonCipher"
        case .serverTooOld: return "serverTooOld"
        case .serverCompression: return "serverCompression"
        case .handshakeFailed: return "handshakeFailed"
        case .serverEnded: return "serverEnded"
        case .networkSettingsChanged: return "networkSettingsChanged"
        case .exclusionUnreadable: return "exclusionUnreadable"
        case .networkApplyFailed: return "networkApplyFailed"
        case .routeSliceBusy: return "routeSliceBusy"
        }
    }
}

/// The handler the app's control server calls. Every answer is computed on
/// the main actor from the model.
struct AppControlHandler: ControlRequestHandling {
    let model: AppModel

    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        if request.operation == .status, request.refresh {
            return await model.controlFreshStatus(stillWanted: stillWanted)
        }
        if request.operation == .createProfile {
            guard let spec = request.profileSpec else { return .refusal(ControlError(.malformedRequest)) }
            return await model.controlCreateProfile(spec, stillWanted: stillWanted)
        }
        if request.operation == .renameProfile {
            guard let selector = request.profile, let newName = request.newName else {
                return .refusal(ControlError(.malformedRequest))
            }
            return await model.controlRenameProfile(selector, to: newName, stillWanted: stillWanted)
        }
        if request.operation == .quitGuarded {
            guard let attempt = request.attempt else { return .refusal(ControlError(.malformedRequest)) }
            return await model.controlGuardedQuit(attempt, stillWanted: stillWanted)
        }
        return await model.controlAnswer(request, stillWanted: stillWanted)
    }
}

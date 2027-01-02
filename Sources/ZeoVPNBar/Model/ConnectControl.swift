import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Why Connect is shown but not available.
enum ConnectUnavailableReason: Equatable, Sendable {
    case storeUnavailable
    case helperNotReady
    /// The helper is paused, probably for this VPN's own open cleanup.
    case ownCleanupOpen
    /// The same, for the open cleanup of the VPNs with these names.
    case waitsForCleanup([String])
    case cleanupRecordsNeedRecovery
    case deletionPending
    case busy
    case profileIncomplete
    /// Of an OpenVPN profile, whose page says more.
    case importIncomplete
    case checkingSettings
    case settingsUnavailable
    case profileSaveBusy

    var text: String {
        switch self {
        case .storeUnavailable: return "Connecting waits until profile storage is recovered."
        case .helperNotReady: return "Connecting needs the privileged helper."
        case .ownCleanupOpen: return CleanupHold.own
        case .waitsForCleanup(let names): return CleanupHold.text(names)
        case .cleanupRecordsNeedRecovery: return "Connecting waits until the cleanup records are recovered."
        case .deletionPending: return "This profile is being deleted."
        case .busy: return "Disconnecting…"
        case .profileIncomplete: return "Connection settings are incomplete. Choose Edit to configure this profile."
        case .importIncomplete: return "This VPN cannot connect yet. Its page in the Zeo window says what is missing."
        case .checkingSettings: return "Checking connection settings…"
        case .settingsUnavailable: return "Connection settings could not be checked. Reload the profiles and try again."
        case .profileSaveBusy: return "Connecting waits until this profile's certificate changes finish saving."
        }
    }
}

enum ProfileReadinessDisplay: Equatable, Sendable {
    case ready
    case incomplete
    case notInstalled(VPNBackend)
    case unavailable
}

/// What one connect call did: the attempt it started, or why there is none.
enum AttemptStart: Equatable, Sendable {
    case started(AttemptID)
    case refused(UIMessage)
    /// The user stopped it before an attempt existed. Not an error: the app
    /// shows nothing for it.
    case withdrawn
}

/// The one connection control a profile shows. With no engine installed for
/// the backend it is a noninteractive "not installed" state.
enum ConnectControl: Equatable, Sendable {
    case notInstalled(VPNBackend)
    case connect
    case disconnect
    case cancel
    case unavailable(ConnectUnavailableReason)
}

extension AppModel {
    /// `ending` names an attempt that has ended although its state can still
    /// be on the way here.
    func connectControl(for profile: VPNProfile, ignoring ending: AttemptID? = nil) -> ConnectControl {
        if case .backendNotInstalled(let backend) = dependencies.adapters.availability(for: profile.backend) {
            return .notInstalled(backend)
        }
        var state = runtimeStates[profile.id] ?? .disconnected
        if let ending, state.attemptID == ending { state = .disconnected }
        switch state {
        case .connecting, .waitingForAuthentication, .waitingForCredentialAccess, .finalizingCredentials:
            return .cancel
        case .connected, .connectedWithPersistenceWarning:
            return .disconnect
        case .disconnecting:
            return .unavailable(.busy)
        case .cleanupPending(let summary) where summary.scope == .profileDeletion:
            return .unavailable(.deletionPending)
        case .disconnected, .failed, .cleanupPending:
            break
        }
        if storeStatus != .ready { return .unavailable(.storeUnavailable) }
        if manifestInRecovery { return .unavailable(.cleanupRecordsNeedRecovery) }
        if identitySaves.contains(profile.id) { return .unavailable(.profileSaveBusy) }
        switch profileReadiness[profile.id] {
        case .ready?: break
        case .incomplete?: return .unavailable(profile.backend == .openVPN ? .importIncomplete : .profileIncomplete)
        case .notInstalled(let backend)?: return .notInstalled(backend)
        case .unavailable?: return .unavailable(.settingsUnavailable)
        case nil: return .unavailable(.checkingSettings)
        }
        if !helperStatus.allowsPrivilegedActions {
            guard let hold = cleanupHold else { return .unavailable(.helperNotReady) }
            return .unavailable(hold.ids.contains(profile.id) ? .ownCleanupOpen : .waitsForCleanup(hold.names))
        }
        return .connect
    }

    /// Starts an attempt when the control offers Connect. Returns this
    /// call's own outcome (the attempt it started, or why the runtime
    /// refused), or nil when the control did not offer Connect.
    ///
    /// `begun` is given by a caller that already announced this Connect. With
    /// `expecting` the runtime starts only that version of the profile.
    @discardableResult
    func connect(
        _ profileID: ProfileID, attemptID: AttemptID = AttemptID(), begun: ManualConnect? = nil,
        expecting: VPNProfile? = nil
    ) async -> AttemptStart? {
        let begun = begun ?? beginManualConnect(profileID, attemptID)
        // The checks come after this wait: anything can change during it. A
        // Connect withdrawn by now skips them: startAttempt says how it ended.
        await begun.ending?.task.value
        let profile = profiles.first { $0.id == profileID }
        let control = profile.map { connectControl(for: $0, ignoring: begun.ending?.attemptID) }
        guard control == .connect || !begun.permit.isValid else {
            reconnect.manualAttemptRefused(profileID, attemptID)
            if control == .unavailable(.checkingSettings) {
                profileMessages[profileID] = .connectUnavailable(.checkingSettings)
            }
            return nil
        }
        return await startAttempt(
            profileID, promptingFor: [], attemptID: attemptID, permit: begun.permit, expecting: expecting
        )
    }

    /// Cancels an attempt in progress or disconnects a connected one.
    func disconnect(_ profileID: ProfileID) async {
        reconnect.disarm(profileID)
        notifications.sounds.note { $0.userDisconnected(profileID) }
        await coordinator.disconnect(profileID: profileID)
    }

    /// The runtime admits the attempt only while `permit` is valid. An
    /// automatic one was already recorded by the supervisor and writes the
    /// profile's message only while the supervisor says it owns it. With a
    /// `deadline`, for a start at login, the runtime admits none from then on;
    /// that is `withdrawn` too, with a permit that is still valid.
    @discardableResult
    func startAttempt(
        _ profileID: ProfileID, promptingFor slots: Set<CredentialSlotID>, attemptID: AttemptID,
        permit: ReconnectPermit, automatic: Bool = false, expecting: VPNProfile? = nil,
        before deadline: ContinuousClock.Instant? = nil
    ) async -> AttemptStart {
        func show(_ message: UIMessage?) {
            guard !automatic || reconnect.ownsMessage(profileID, attemptID) else { return }
            profileMessages[profileID] = message
        }
        // Defence in depth for future callers; the current public Connect
        // path rejects this marker before entering startAttempt.
        guard !identitySaves.contains(profileID) || !permit.isValid else {
            if !automatic { reconnect.manualAttemptRefused(profileID, attemptID) }
            show(.connectUnavailable(.profileSaveBusy))
            return .refused(.connectUnavailable(.profileSaveBusy))
        }
        connectionStarts[profileID, default: 0] += 1
        // A start withdrawn before it got here starts nothing, so the result
        // of a prompt answered by hand still gets its say.
        if permit.isValid { attemptsStarted[profileID, default: 0] &+= 1 }
        defer {
            let remaining = connectionStarts[profileID, default: 1] - 1
            connectionStarts[profileID] = remaining > 0 ? remaining : nil
        }
        let refusal: UIMessage
        let now = loginNow
        if deadline != nil { await loginStartHandedOver?() }
        do {
            let attempt = try await coordinator.connect(
                profileID: profileID, promptingFor: slots, attemptID: attemptID,
                refusingOwedCleanup: automatic, expecting: expecting,
                stillWanted: { permit.isValid && deadline.map { now() < $0 } != false }
            )
            show(nil)
            return .started(attempt)
        } catch let error as RuntimeError {
            refusal = .runtime(error)
        } catch {
            refusal = .unexpected
        }
        if !automatic {
            reconnect.manualAttemptRefused(profileID, attemptID)
            rememberPresets[attemptID] = nil
        }
        guard permit.isValid else {
            // A quit also withdraws every start; that reason says more.
            return refusal == .runtime(.appQuitting) ? .refused(refusal) : .withdrawn
        }
        if refusal == .runtime(.startWithdrawn) { return .withdrawn }
        // A start at login waits on for that, and says so itself if in vain.
        if deadline == nil || refusal != .runtime(.cleanupOwed) { show(refusal) }
        return .refused(refusal)
    }
}

enum RuntimeText {
    static func state(_ state: ProfileRuntimeState) -> String {
        switch state {
        case .disconnected: return "Disconnected"
        case .connecting: return "Connecting…"
        case .waitingForAuthentication(_, .credentials): return "Waiting for credentials"
        case .waitingForAuthentication(_, .engineChallenge): return "Waiting for sign-in approval"
        case .waitingForCredentialAccess: return "Waiting for Keychain"
        case .finalizingCredentials: return "Finishing sign-in…"
        case .connected: return "Connected"
        case .connectedWithPersistenceWarning: return "Connected, credential not saved"
        case .disconnecting: return "Disconnecting…"
        case .cleanupPending: return "Cleanup pending"
        case .failed(let cause): return "Failed: " + failure(cause)
        }
    }

    static func failure(_ cause: RuntimeFailureCause) -> String {
        switch cause {
        case .userCancelled: return "cancelled"
        case .authenticationRejected: return "sign-in rejected"
        case .helperDenied(.helper(let failure)):
            return "helper " + UIText.cleanupCode(CleanupFailureCode(failure))
        case .helperDenied(.leaseIntentNotRecorded): return "the helper lease could not be recorded"
        case .timedOut(.connecting): return "timed out while connecting"
        case .timedOut(.disconnecting): return "timed out while disconnecting"
        case .processExited(let status): return status.map { "engine exited (status \($0))" } ?? "engine exited"
        case .cleanupFailed: return "cleanup failed"
        case .credentialStoreFailure(let status): return UIText.keychain(status: status)
        case .pinMismatch: return "server key did not match the pinned key"
        case .samlRequired: return "the gateway requires browser sign-in, which is not supported"
        case .unsupportedForm: return "the gateway sent a sign-in form this app cannot show"
        case .gatewayUnreachable: return "the gateway could not be reached"
        case .gatewayRouteUnusable: return "no usable route to the gateway"
        case .stoppedPassingData: return "the VPN stopped passing data"
        case .runnerUntrusted: return "the engine runner failed verification"
        case .interfaceUnavailable: return "no tunnel interface was available"
        case .identityUnavailable: return "no engine identity was available"
        case .identityFileFailed: return "the client certificate could not be used"
        case .certificatePassphrase: return "the passphrase does not open the client certificate"
        case .launchFailed: return "the engine could not be started"
        case .engineCrashed: return "the engine stopped unexpectedly"
        case .engineExited: return "the engine exited"
        case .helperStopped: return "the helper stopped the engine"
        case .invalidMetadata: return "the gateway sent invalid network settings"
        case .ipChangedOnReconnect: return "the tunnel address changed on reconnect"
        case .sessionRejected: return "the gateway ended the session; sign in again"
        case .invalidAuthResult: return "the sign-in result could not be used"
        case .importUnusable: return "the imported settings or keys could not be used"
        case .keychainLocked: return "the Keychain is locked"
        case .keyPassphrase: return "the passphrase does not open the private key"
        case .helperTooOld: return "the installed helper cannot run this kind of VPN; update it"
        case .serverCertificate: return "the server's certificate was not accepted"
        case .clientCertificate: return "the client certificate was not accepted"
        case .nameNotAnswered: return "the lookup of the server's name got no answer"
        case .serverNotAnswering: return "the server did not answer"
        case .serverLost: return "the connection to the server was lost"
        case .noCommonCipher: return "the server and this profile have no common encryption"
        case .serverTooOld: return "the server is too old"
        case .serverCompression: return "the server demands compression that this profile does not allow"
        case .handshakeFailed: return "the server answered, but no connection came about"
        case .serverEnded: return "the server ended the connection, or it was unused for too long"
        case .networkSettingsChanged: return "the VPN's network settings changed on reconnect"
        case .exclusionUnreadable: return "the server keeps a range out of the VPN that the app cannot read"
        case .networkApplyFailed: return "the route plan failed"
        case .routeSliceBusy: return "Disconnect incompatible connections or let helper recovery finish, then try again."
        }
    }
}

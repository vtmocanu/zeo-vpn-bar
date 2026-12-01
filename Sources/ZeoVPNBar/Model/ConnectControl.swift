#if ZEOVPN_ROUTE_SLICE
import PrivilegedIPC
#endif
import VPNCore
import VPNRuntime

/// Why Connect is shown but not available.
enum ConnectUnavailableReason: Equatable, Sendable {
    case storeUnavailable
    case helperNotReady
    case cleanupRecordsNeedRecovery
    case deletionPending
    case busy
    case profileIncomplete
    case checkingSettings
    case settingsUnavailable
    case profileSaveBusy

    var text: String {
        switch self {
        case .storeUnavailable: return "Connecting waits until profile storage is recovered."
        case .helperNotReady: return "Connecting needs the privileged helper."
        case .cleanupRecordsNeedRecovery: return "Connecting waits until the cleanup records are recovered."
        case .deletionPending: return "This profile is being deleted."
        case .busy: return "Disconnecting…"
        case .profileIncomplete: return "Connection settings are incomplete. Choose Edit to configure this profile."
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

/// What one connect call did: the attempt it started, or why it was refused.
enum AttemptStart: Equatable, Sendable {
    case started(AttemptID)
    case refused(UIMessage)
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
    func connectControl(for profile: VPNProfile) -> ConnectControl {
        if case .backendNotInstalled(let backend) = dependencies.adapters.availability(for: profile.backend) {
            return .notInstalled(backend)
        }
        switch runtimeStates[profile.id] ?? .disconnected {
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
        case .incomplete?: return .unavailable(.profileIncomplete)
        case .notInstalled(let backend)?: return .notInstalled(backend)
        case .unavailable?: return .unavailable(.settingsUnavailable)
        case nil: return .unavailable(.checkingSettings)
        }
        if !helperStatus.allowsPrivilegedActions { return .unavailable(.helperNotReady) }
        return .connect
    }

    /// Starts an attempt when the control offers Connect. Returns this
    /// call's own outcome (the attempt it started, or why the runtime
    /// refused), or nil when the control did not offer Connect.
    @discardableResult
    func connect(_ profileID: ProfileID, attemptID: AttemptID = AttemptID()) async -> AttemptStart? {
        guard let profile = profiles.first(where: { $0.id == profileID }) else { return nil }
        let control = connectControl(for: profile)
        guard control == .connect else {
            if case .unavailable(.checkingSettings) = control {
                profileMessages[profileID] = .connectUnavailable(.checkingSettings)
            }
            return nil
        }
        return await startAttempt(profileID, promptingFor: [], attemptID: attemptID)
    }

    /// Cancels an attempt in progress or disconnects a connected one.
    func disconnect(_ profileID: ProfileID) async {
        await coordinator.disconnect(profileID: profileID)
    }

    @discardableResult
    func startAttempt(
        _ profileID: ProfileID, promptingFor slots: Set<CredentialSlotID>, attemptID: AttemptID = AttemptID()
    ) async -> AttemptStart {
        // Defence in depth for future callers; the current public Connect
        // path rejects this marker before entering startAttempt.
        guard !identitySaves.contains(profileID) else {
            profileMessages[profileID] = .connectUnavailable(.profileSaveBusy)
            return .refused(.connectUnavailable(.profileSaveBusy))
        }
        connectionStarts[profileID, default: 0] += 1
        defer {
            let remaining = connectionStarts[profileID, default: 1] - 1
            connectionStarts[profileID] = remaining > 0 ? remaining : nil
        }
        do {
            let attempt = try await coordinator.connect(profileID: profileID, promptingFor: slots, attemptID: attemptID)
            profileMessages[profileID] = nil
            return .started(attempt)
        } catch let error as RuntimeError {
            rememberPresets[profileID] = nil
            profileMessages[profileID] = .runtime(error)
            return .refused(.runtime(error))
        } catch {
            rememberPresets[profileID] = nil
            profileMessages[profileID] = .unexpected
            return .refused(.unexpected)
        }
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
        case .runnerUntrusted: return "the engine runner failed verification"
        case .interfaceUnavailable: return "no tunnel interface was available"
        case .identityUnavailable: return "no engine identity was available"
        case .identityFileFailed: return "the client certificate could not be used"
        case .launchFailed: return "the engine could not be started"
        case .engineCrashed: return "the engine stopped unexpectedly"
        case .engineExited: return "the engine exited"
        case .helperStopped: return "the helper stopped the engine"
        case .invalidMetadata: return "the gateway sent invalid network settings"
        case .ipChangedOnReconnect: return "the tunnel address changed on reconnect"
        case .sessionRejected: return "the gateway ended the session; sign in again"
        case .invalidAuthResult: return "the sign-in result could not be used"
        #if ZEOVPN_ROUTE_SLICE
        case .networkApplyFailed: return "the route plan failed"
        case .routeSliceBusy: return "Disconnect incompatible connections or let helper recovery finish, then try again."
        #endif
        }
    }
}

import CredentialStore
import HelperClient
import OpenConnectEngine
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// A user-visible message. Every text comes from an exhaustive switch over a
/// closed error type; no error is ever rendered through its description.
enum UIMessage: Equatable, Sendable {
    case runtime(RuntimeError)
    case profileStore(ProfileStoreError)
    case credentialStore(CredentialStoreError)
    case clientIdentity(ClientIdentityError)
    case localPreferences(LocalPreferencesError)
    /// The profiles were not restored.
    case checksNotCleared(CheckClearingError)
    /// The profiles were not restored, but their checks are gone.
    indirect case checksWereCleared(UIMessage)
    /// The profile itself was saved.
    indirect case reconnectOptionNotSaved(UIMessage)
    /// The profile itself was saved; the option can be on disk or not.
    indirect case reconnectOptionUnconfirmed(UIMessage)
    /// The profile itself was saved.
    indirect case connectAtLoginNotSaved(UIMessage)
    /// The profile itself was saved; the option can be on disk or not.
    indirect case connectAtLoginUnconfirmed(UIMessage)
    case notConnectedAtLogin(LoginConnectPlan.Reason)
    /// The profile itself was saved.
    indirect case menuBarLabelNotSaved(UIMessage)
    /// The profile itself was saved; the letter can be on disk or not.
    indirect case menuBarLabelUnconfirmed(UIMessage)
    indirect case several([UIMessage])
    case certificateNeedsIdle
    /// The look at the server's key; nothing was saved.
    case serverKeyLook(ServerKeyLookFailure)
    case profileSaveBusy
    case helperRegistrationFailed
    /// Removal is refused while these profiles (sanitized names) have an
    /// attempt under way.
    case helperRemovalBlocked(profiles: [String])
    case helperRemovalBusy
    case helperRemovalCleanupFailed(failedLeases: Int, attemptsRemaining: Int)
    case helperRemovalRefused(PrivilegedIPCErrorCode, attemptsRemaining: Int)
    case helperRemovalNotConfirmed
    case helperRemovalServiceFailed
    case helperResumeRefused(PrivilegedIPCErrorCode)
    case helperInUseElsewhere
    case helperRemovalOwnedElsewhere
    case helperUnreachable(HelperRemovalTransportFailure)
    /// A secret was submitted for a prompt that is no longer showing.
    case promptNoLongerActive
    case secretTooLong
    /// A submission was withdrawn on its way; the prompt may still be open.
    case signInInterrupted(partlySent: Bool)
    case connectUnavailable(ConnectUnavailableReason)
    case profileEditingBlocked(ProfileEditingBlock)
    /// Another copy changed the profiles during a deletion that stays recorded.
    case deletionFinishesLater(name: String?)
    case unexpected

    var text: String {
        switch self {
        case .runtime(let error): return UIText.runtime(error)
        case .profileStore(let error): return UIText.profileStore(error)
        case .credentialStore(let error): return UIText.credentialStore(error)
        case .clientIdentity(let error): return UIText.clientIdentity(error)
        case .localPreferences(let error): return UIText.localPreferences(error)
        case .checksNotCleared(let error): return UIText.checksNotCleared(error)
        case .checksWereCleared(let reason):
            return UIText.restoreFailure(reason) + " The checks of your VPNs were removed and do not come back."
        case .reconnectOptionNotSaved(let reason):
            return "The profile was saved, but the automatic reconnect option was not. " + reason.text
        case .reconnectOptionUnconfirmed(let reason):
            return "The profile was saved, but saving the automatic reconnect option could not be confirmed. Save again. " + reason.text
        case .connectAtLoginNotSaved(let reason):
            return "The profile was saved, but the option to connect at login was not. " + reason.text
        case .connectAtLoginUnconfirmed(let reason):
            return "The profile was saved, but saving the option to connect at login could not be confirmed. Save again. " + reason.text
        case .notConnectedAtLogin(let reason): return reason.text
        case .menuBarLabelNotSaved(let reason):
            return "The profile was saved, but its menu bar letter was not. " + reason.text
        case .menuBarLabelUnconfirmed(let reason):
            return "The profile was saved, but saving its menu bar letter could not be confirmed. Save again. " + reason.text
        case .several(let messages): return messages.map(\.text).joined(separator: "\n")
        case .certificateNeedsIdle: return "The client certificate can change only while this profile is disconnected."
        case .serverKeyLook(let failure): return UIText.serverKeyLook(failure)
        case .profileSaveBusy: return "A client certificate change is already being saved for this profile."
        case .helperRegistrationFailed: return "The helper could not be registered. Check its status in System Settings."
        case .helperRemovalBlocked(let profiles):
            return "Disconnect these profiles before removing the helper: " + profiles.joined(separator: ", ") + "."
        case .helperRemovalBusy:
            return "A helper removal or resume is already in progress."
        case .helperRemovalCleanupFailed(let failed, let remaining):
            let leases = failed == 1 ? "1 helper lease" : "\(failed) helper leases"
            return "Cleanup of \(leases) failed, so the helper was not removed. It stays paused. "
                + UIText.removalAttempts(remaining)
        case .helperRemovalRefused(let code, let remaining):
            return "The helper refused to start removal (" + UIText.helperError(code) + "). It was not removed. "
                + UIText.removalAttempts(remaining)
        case .helperRemovalNotConfirmed:
            return "The helper did not confirm that its cleanup finished, so it was not removed. Choose Remove Helper to try again."
        case .helperRemovalServiceFailed:
            return "macOS did not remove the helper. It stays paused. Check its status in System Settings."
        case .helperResumeRefused(let code):
            return "The helper could not resume (" + UIText.helperError(code) + ")."
        case .helperInUseElsewhere:
            return "Another copy of Zeo VPN Bar is using a VPN or removing the helper, possibly in another user's session. "
                + "Nothing was changed. Disconnect there or quit that copy, then try again."
        case .helperRemovalOwnedElsewhere:
            return "Another copy of Zeo VPN Bar is removing the helper, possibly in another user's session. "
                + "Finish the removal there, resume the helper there, or quit that copy."
        case .helperUnreachable(let failure):
            return UIText.helperUnreachable(failure)
        case .promptNoLongerActive: return "That sign-in prompt has already ended. Nothing was sent."
        case .signInInterrupted(let partlySent):
            return "That sign-in was interrupted. " + (partlySent ? "Only part of it was sent." : "Nothing was sent.")
        case .secretTooLong: return "That entry is too long. Nothing was sent."
        case .connectUnavailable(let reason): return reason.text
        case .profileEditingBlocked(let block): return block.text
        case .deletionFinishesLater(let name): return UIText.deletionFinishesLater(name)
        case .unexpected: return "The action failed unexpectedly."
        }
    }
}

/// Why profile changes are refused right now.
enum ProfileEditingBlock: Equatable, Sendable {
    /// The profile store is not loaded or needs recovery.
    case storeUnavailable
    /// Cleanup records need recovery; until then no profile may be changed,
    /// because a pending deletion of the same profile may be unknown.
    case cleanupRecordsNeedRecovery

    var text: String {
        switch self {
        case .storeUnavailable:
            return "Profile storage is unavailable."
        case .cleanupRecordsNeedRecovery:
            return "Profiles cannot be changed until the cleanup records are restored or discarded."
        }
    }
}

enum UIText {
    static func serverKeyLook(_ failure: ServerKeyLookFailure) -> String {
        let cause = switch failure {
        case .unreachable: "The server could not be reached."
        case .noUsableRoute: "There is no usable network route to the server."
        case .timedOut: "The server did not answer in time."
        case .cancelled: "The look at the server was cancelled."
        case .unusableCertificate: "The server showed no certificate that Zeo can use."
        case .runnerUntrusted: "Zeo's sign-in program failed its signature check. Reinstall the app."
        case .runnerFailed: "Zeo could not look at the server."
        case .busy: "Zeo is already looking at a server. Try again in a moment."
        }
        return cause + " Nothing was saved. You can also enter the server's pin yourself."
    }

    static func clientIdentity(_ error: ClientIdentityError) -> String {
        switch error {
        case .identityInUse: return "That client certificate is already referenced by a profile."
        case .fileNotFound: return "The client certificate file could not be found."
        case .notRegularFile: return "Choose a regular file, rather than a symbolic link or directory."
        case .fileTooLarge: return "The client certificate file exceeds the 30,720-byte limit."
        case .fileEmpty: return "The client certificate file is empty."
        case .readFailed(let code): return "The client certificate file could not be read (error \(code))."
        case .passphraseTooLong: return "The certificate passphrase exceeds the 1,024-byte limit."
        case .passphraseNotUTF8: return "The certificate passphrase is not valid UTF-8."
        case .wrongPassphrase: return "The passphrase is wrong or the client certificate file is damaged."
        case .notPKCS12: return "macOS cannot decode this PKCS#12 file. Its export format may be unsupported."
        case .noIdentity: return "The file does not contain a certificate with its private key."
        case .severalIdentities: return "The file contains several certificates with private keys, and Zeo cannot tell which one to use."
        case .iterationCountTooHigh: return "The file's protection requires more work than the import limit allows."
        case .unsupportedProtection: return "The file uses protection that cannot be safely validated."
        case .checkDidNotFinish:
            return "The client certificate file could not be checked. It may be damaged or stored in a form macOS cannot read."
        case .validationFailed(let status): return "Client certificate validation failed (status \(status))."
        }
    }

    static func checksNotCleared(_ error: CheckClearingError) -> String {
        let refused = "The profiles were not restored, because the saved checks "
        switch error {
        case .unreadable: return refused + "cannot be read. Choose Start Over on the Checks page, then restore again."
        case .blocked: return refused + "cannot be opened. Make sure that the checks file is a normal file this app may read, then restore again."
        case .newerVersion: return refused + "were written by a newer version of the app. Restore with that version."
        case .notConfirmed:
            return "The profiles were not restored, because Zeo could not confirm that the checks of your VPNs were removed. Restore again."
        case .alreadyRestoring: return "The profiles are being restored already."
        }
    }

    /// Why a restore failed after it had removed the VPNs' checks: the usual
    /// text of a settings file error says that nothing was changed.
    static func restoreFailure(_ reason: UIMessage) -> String {
        let refused = "The profiles were not restored, because "
        switch reason {
        case .localPreferences(.newerVersion):
            return refused + "a newer version of Zeo VPN Bar wrote this Mac's settings file. Update the app and restore again."
        case .localPreferences(.tooLarge): return refused + "this Mac's settings file would become too large."
        default: return reason.text
        }
    }

    static func localPreferences(_ error: LocalPreferencesError) -> String {
        switch error {
        case .newerVersion:
            return "A newer version of Zeo VPN Bar wrote this Mac's settings file. Update the app and try again. Nothing was changed."
        case .tooLarge:
            return "This Mac's settings file would become too large. Nothing was changed."
        case .labelInUse: return "Another VPN already has it."
        case .invalidLabel: return "It has no letter or digit."
        }
    }

    static func backend(_ backend: VPNBackend) -> String {
        switch backend {
        case .openConnect: return "OpenConnect"
        case .openVPN: return "OpenVPN"
        }
    }

    /// What the question before a deletion says goes and stays.
    static func deletion(_ backend: VPNBackend) -> String {
        let what = switch backend {
        case .openConnect: "its saved credentials, client certificate copy and helper lease are cleaned up."
        case .openVPN: "its saved credentials, its keys in the Keychain and its helper lease are cleaned up. "
            + "Its servers, certificates and username can stay in a file on this Mac until the backup of the profiles no longer has this VPN. "
            + "The file you imported is not deleted."
        }
        return "Any connection is stopped, then " + what
            + " If a cleanup step fails, the profile stays under Pending deletion until it finishes."
            + " The profile's checks are deleted too. This cannot be undone."
    }

    static func keychain(status: Int32) -> String {
        switch status {
        case -34018:
            return "Keychain access is not entitled in this build (status -34018)."
        case -25308:
            return "The Keychain is locked (status -25308)."
        default:
            return "Keychain error (status \(status))."
        }
    }

    static func runtime(_ error: RuntimeError) -> String {
        switch error {
        case .backendNotInstalled(let backend):
            return "The \(Self.backend(backend)) engine is not installed in this build."
        case .profileNotFound:
            return "The profile no longer exists."
        case .profileDeletionInProgress:
            return "The profile is being deleted."
        case .attemptInProgress:
            return "The profile is already connecting or disconnecting."
        case .helperRemovalInProgress:
            return "Connecting waits until the helper removal finishes."
        case .appQuitting:
            return "Zeo VPN Bar is quitting; it starts no new connection."
        case .startWithdrawn:
            return "The connection was cancelled before it started."
        case .cleanupOwed:
            return "Cleanup of the last connection has not finished."
        case .staleAttempt:
            return "That connection attempt has already ended."
        case .invalidPhase:
            return "That action does not apply right now."
        case .profileIncomplete:
            return "The profile is missing settings required by its engine."
        case .settingsChanged:
            return "The profile was changed before the connection started. Check it, then connect again."
        case .stalePrompt:
            return "That sign-in prompt has already been answered or replaced."
        case .promptBeingAnswered:
            return "That sign-in prompt is already being answered. Nothing was sent."
        case .unexpectedSlot:
            return "That credential was not requested."
        case .persistenceForbidden:
            return "This credential cannot be remembered."
        case .cleanupUnavailable(let reason):
            switch reason {
            case .manifestRecovery: return "Cleanup records need recovery before cleanup can run."
            case .profileStoreUnavailable: return "Profile storage is unavailable, so cleanup cannot run."
            }
        case .profileStore(let error):
            return profileStore(error)
        case .credentialStore(let status):
            return keychain(status: status)
        }
    }

    static func deletionFinishesLater(_ name: String?) -> String {
        let vpn = name.map { "“\(DisplayText.sanitize($0))”" } ?? "this VPN"
        return "Another copy of Zeo changed your profiles during the deletion. Zeo finishes deleting \(vpn) at the next start. "
            + "A change that the other copy made to it meanwhile is deleted too."
    }

    static func profileStore(_ error: ProfileStoreError) -> String {
        switch error {
        case .notLoaded: return "Profile storage has not loaded."
        case .recoveryRequired: return "Profile storage needs recovery."
        case .notInRecovery: return "Profile storage is not in recovery."
        case .manifestRecoveryRequired: return "Cleanup records need recovery."
        case .backupUnavailable: return "No valid backup is available."
        case .corruptOriginalUnretainable: return "The damaged file cannot be kept safely, so it was not replaced."
        case .profileLimitExceeded: return "The maximum number of profiles is reached."
        case .profilesTooLarge:
            return "Nothing was saved, because the file with your VPNs would become too large for Zeo to open again. "
                + "Remove routes, names or servers from a VPN, or delete a VPN you no longer need, then try again."
        case .cleanupRecordsFull:
            return "Nothing was changed, because the cleanup of too many deleted VPNs has not finished. "
                + "Quit Zeo and open it again, so that it can finish them, then try again."
        case .duplicateProfileID: return "A profile with this identity already exists."
        case .profileNotFound: return "The profile no longer exists."
        case .madeWithNewerVersion: return "This VPN was made with a newer version of Zeo. This version cannot use it, and keeps it as it is."
        case .profileChanged: return "The profile was changed meanwhile, so nothing was saved."
        case .profilesFileChanged: return "Another copy of Zeo changed your profiles, so nothing was saved. Quit Zeo and open it again."
        case .deletionNotTakenBack: return deletionFinishesLater(nil)
        case .ioFailure(let code): return "A file operation failed (error \(code))."
        case .writeVerificationFailed: return "The saved file could not be verified."
        case .writeOutcomeUnknown: return "A file operation failed, and Zeo cannot tell whether the change was stored. Try again."
        case .savedNotSynced: return "The change is in place, but macOS did not confirm that it is stored. It could be lost if the Mac loses power. Try again."
        case .manifestCorrupt: return "Cleanup records are damaged."
        case .profileDeletionPending: return "This profile is pending deletion."
        case .leaseIntentLimitExceeded: return "Too many helper lease records are outstanding."
        case .leaseIntentConflict: return "A helper lease record conflicts with another profile."
        }
    }

    static func credentialStore(_ error: CredentialStoreError) -> String {
        switch error {
        case .persistenceForbidden: return "This credential cannot be remembered."
        case .duplicateItem: return "The Keychain already holds this item."
        case .itemNotFound: return "The Keychain item was not found."
        case .interactionNotAllowed: return "The Keychain is locked."
        case .keychainFailure(let status): return keychain(status: status)
        }
    }

    static func recoveryReason(_ reason: RecoveryReport.Reason) -> String {
        switch reason {
        case .unreadable: return "The file could not be read."
        case .malformedJSON: return "The file is not valid."
        case .schemaMismatch(let found): return "The file uses an unsupported format (version \(found))."
        case .validationFailed: return "The file contains a value that is not allowed."
        case .unknownKeys: return "The file contains unexpected fields."
        case .duplicateKeys: return "The file repeats a field."
        case .duplicateID: return "The file lists the same profile twice."
        case .tooManyProfiles: return "The file lists too many profiles."
        case .oversizeInput: return "The file is too large."
        }
    }

    static func notice(_ notice: UINotice) -> String {
        switch notice {
        case .profileDeleted(let name):
            return name.map { "Deleted " + DisplayText.sanitize($0) + "." } ?? "Profile deleted."
        case .cleanupCompleted(let name):
            return name.map { "Cleanup finished for " + DisplayText.sanitize($0) + "." } ?? "Cleanup finished."
        case .retainedCopyRemoved:
            return "The damaged copy was removed."
        }
    }

    static func cleanupFailure(_ failure: CleanupFailure) -> String {
        switch failure {
        case .credential(let status): return "Credentials: " + keychain(status: status)
        case .helper(let code): return "Helper lease: " + cleanupCode(code)
        case .recordFailed: return "The cleanup result could not be recorded."
        case .clientIdentity(let error): return "Client certificate copy: removal failed (error \(error))."
        }
    }

    /// The Remove Anyway confirmation, naming the profiles whose lease
    /// records stay (already sanitized).
    static func removeAnywayWarning(_ profiles: [String]?) -> String {
        guard let profiles else {
            return "The app's helper lease records could not be read. The helper has already cleaned up its own leases; any remaining records finish cleaning up when the helper is reinstalled."
        }
        let named = profiles.isEmpty ? "some profiles" : profiles.joined(separator: ", ")
        return "Helper lease records remain for " + named
            + ". The helper has already cleaned up its own leases; these records finish cleaning up when the helper is reinstalled."
    }

    static func removalAttempts(_ remaining: Int) -> String {
        remaining == 1 ? "1 more attempt before removal needs attention." : "\(remaining) more attempts before removal needs attention."
    }

    static func helperUnreachable(_ failure: HelperRemovalTransportFailure) -> String {
        switch failure {
        case .unavailable: return "The helper is unreachable or not trusted."
        case .malformedResponse: return "The helper sent a malformed reply."
        case .requestIDMismatch: return "The helper sent a mismatched reply."
        }
    }

    static func helperError(_ code: PrivilegedIPCErrorCode) -> String {
        switch code {
        case .invalidRequest: return "invalid request"
        case .noCommonProtocolVersion: return "no common protocol version"
        case .protocolVersionMismatch: return "protocol version mismatch"
        case .notNegotiated: return "not negotiated"
        case .unknownOperation: return "unknown operation"
        case .invalidArgument: return "invalid argument"
        case .conflict: return "conflict"
        case .notFound: return "not found"
        case .quiescing: return "helper paused"
        case .internalFailure: return "helper internal failure"
        case .routeSliceBusy: return "an incompatible connection or helper recovery is active"
        }
    }

    static func cleanupCode(_ code: CleanupFailureCode) -> String {
        switch code {
        case .unavailable: return "helper unavailable"
        case .malformedResponse: return "malformed reply"
        case .requestIDMismatch: return "mismatched reply"
        case .internalFailure: return "helper internal failure"
        case .quiescing: return "helper paused"
        case .conflict: return "conflict (needs attention)"
        case .notFound: return "not found"
        case .notNegotiated: return "not negotiated"
        case .invalidRequest: return "invalid request"
        case .invalidArgument: return "invalid argument"
        case .protocolVersionMismatch: return "protocol version mismatch"
        case .noCommonProtocolVersion: return "no common protocol version"
        case .unknownOperation: return "unknown operation"
        }
    }
}

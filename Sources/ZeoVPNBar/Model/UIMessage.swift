import CredentialStore
import ProfileStore
import VPNCore
import VPNRuntime

/// A user-visible message. Every text comes from an exhaustive switch over a
/// closed error type; no error is ever rendered through its description.
enum UIMessage: Equatable, Sendable {
    case runtime(RuntimeError)
    case profileStore(ProfileStoreError)
    case credentialStore(CredentialStoreError)
    case helperRegistrationFailed
    /// A secret was submitted for a prompt that is no longer showing.
    case promptNoLongerActive
    case secretTooLong
    case connectUnavailable(ConnectUnavailableReason)
    case profileEditingBlocked(ProfileEditingBlock)
    case unexpected

    var text: String {
        switch self {
        case .runtime(let error): return UIText.runtime(error)
        case .profileStore(let error): return UIText.profileStore(error)
        case .credentialStore(let error): return UIText.credentialStore(error)
        case .helperRegistrationFailed: return "The helper could not be registered. Check its status in System Settings."
        case .promptNoLongerActive: return "That credential request has ended. Nothing was sent."
        case .secretTooLong: return "That entry is too long. Nothing was sent."
        case .connectUnavailable(let reason): return reason.text
        case .profileEditingBlocked(let block): return block.text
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
    static func backend(_ backend: VPNBackend) -> String {
        switch backend {
        case .openConnect: return "OpenConnect"
        case .openVPN: return "OpenVPN"
        }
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
        case .staleAttempt:
            return "That connection attempt has already ended."
        case .invalidPhase:
            return "That action does not apply right now."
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

    static func profileStore(_ error: ProfileStoreError) -> String {
        switch error {
        case .notLoaded: return "Profile storage has not loaded."
        case .recoveryRequired: return "Profile storage needs recovery."
        case .notInRecovery: return "Profile storage is not in recovery."
        case .manifestRecoveryRequired: return "Cleanup records need recovery."
        case .backupUnavailable: return "No valid backup is available."
        case .corruptOriginalUnretainable: return "The damaged file cannot be kept safely, so it was not replaced."
        case .profileLimitExceeded: return "The maximum number of profiles is reached."
        case .duplicateProfileID: return "A profile with this identity already exists."
        case .profileNotFound: return "The profile no longer exists."
        case .ioFailure(let code): return "A file operation failed (error \(code))."
        case .writeVerificationFailed: return "The saved file could not be verified."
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

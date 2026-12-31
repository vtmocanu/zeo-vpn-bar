import CredentialStore
import Darwin
import PrivilegedIPC
import ProfileStore
import VPNCore

/// Drives one deleted profile's cleanup manifest entry from CredentialStore and
/// helper outcomes. Every runnable step is attempted independently (no stop at
/// the first failure); the entry is removed only when every step completed.
struct ProfileCleanupDriver: Sendable {
    let profileStore: ProfileStore
    let credentialStore: CredentialStore
    let helper: any HelperLeaseService
    /// Takes the deleted profile's approval of names back; true once none is
    /// left. A restored backup can bring the profile's ID back, so the entry
    /// stays until this succeeded. It is asked again on every drive and needs
    /// no step in the record: asking twice does no harm.
    var takeBackApproval: @Sendable (ProfileID) async -> Bool = { _ in true }

    /// Runs pending and retryable-failed steps. Returns nil when the entry was
    /// finished and removed, otherwise a summary of what is still owed. A step
    /// that failed non-retryably is left as-is unless
    /// `includingPermanentFailures` is set by an explicit user retry.
    func drive(_ entry: CleanupEntry, includingPermanentFailures: Bool) async -> CleanupSummary? {
        let profileID = entry.profileID
        var failures: [CleanupFailure] = []
        var allCompleted = true
        var allRetryable = true

        for (index, step) in entry.steps.enumerated() {
            switch step.status {
            case .completed:
                continue
            case .failed(retryable: false, let code) where !includingPermanentFailures:
                allCompleted = false
                allRetryable = false
                failures.append(Self.failure(for: step, code: code))
                continue
            case .pending, .failed:
                break
            }

            let status: CleanupStepStatus
            switch step {
            case .credentialSweep(let slot, _):
                let outcome: CredentialDeletionOutcome
                if let slot {
                    outcome = await credentialStore.forget(profileID: profileID, slotID: slot)
                } else {
                    outcome = await credentialStore.purge(profileID: profileID)
                }
                switch outcome {
                case .removed, .alreadyAbsent:
                    status = .completed
                case .failed(let osStatus, let retryable):
                    status = .failed(retryable: retryable, code: Int(osStatus))
                    failures.append(.credential(status: osStatus))
                }
            case .helperLeaseRecover(let operation, _):
                // A validated OperationReference is always a canonical UUID, so
                // this conversion cannot fail.
                let outcome: LeaseReleaseOutcome
                if let operationID = operation.operationID {
                    outcome = await helper.leaseRecover(profileID: profileID, operationID: operationID)
                } else {
                    outcome = .failed(.protocolError(.invalidArgument))
                }
                switch outcome {
                case .removed, .alreadyAbsent:
                    status = .completed
                    // The step itself stays the durable record until marked
                    // below; a failed clear leaves an intent whose later recover
                    // is idempotent.
                    try? await profileStore.clearLeaseIntent(profileID: profileID, operation: operation)
                case .failed(let helperFailure):
                    let code = CleanupFailureCode(helperFailure)
                    status = .failed(retryable: code.isRetryable, code: code.rawValue)
                    failures.append(.helper(code))
                }
            case .removeClientIdentity(let identity, _):
                // Reference check and unlink are synchronous within the store
                // actor. A live owner means ownership moved: complete without
                // deleting; that owner's cleanup and the orphan sweep own it.
                do {
                    try await profileStore.removeClientIdentity(identity)
                    status = .completed
                } catch ClientIdentityError.identityInUse {
                    status = .completed
                } catch ProfileStoreError.ioFailure(let code) {
                    status = .failed(retryable: true, code: Int(code))
                    failures.append(.clientIdentity(errno: code))
                } catch {
                    status = .failed(retryable: true, code: Int(EIO))
                    failures.append(.clientIdentity(errno: EIO))
                }
            }

            do {
                try await profileStore.markCleanupStep(profileID: profileID, index: index, status: status)
            } catch {
                failures.append(.recordFailed)
                allCompleted = false
                continue
            }
            switch status {
            case .completed:
                break
            case .pending:
                allCompleted = false
            case .failed(let retryable, _):
                allCompleted = false
                if !retryable { allRetryable = false }
            }
        }

        // Last, when the tunnel that used the names is gone.
        if await !takeBackApproval(profileID) {
            allCompleted = false
            failures.append(.helper(.unavailable))
        }

        if allCompleted {
            do {
                try await profileStore.removeCleanupEntry(profileID: profileID)
                return nil
            } catch {
                failures.append(.recordFailed)
            }
        }
        return CleanupSummary(scope: .profileDeletion, retryable: allRetryable, failures: failures)
    }

    private static func failure(for step: CleanupStep, code: Int) -> CleanupFailure {
        switch step {
        case .credentialSweep:
            return .credential(status: Int32(clamping: code))
        case .helperLeaseRecover:
            return .helper(CleanupFailureCode(rawValue: code) ?? .internalFailure)
        case .removeClientIdentity:
            return .clientIdentity(errno: Int32(clamping: code))
        }
    }
}

import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// A helper lease double for the UI suite: counts every call and answers from
/// a per-operation override, else a success default.
final class ScriptedHelperLeaseService: HelperLeaseService, @unchecked Sendable {
    enum Call: Equatable, Sendable {
        case create(ProfileID)
        case remove(ProfileID)
        case recover(ProfileID, OperationID)
    }

    private let lock = NSLock()
    private var log: [Call] = []
    private var createFailure: HelperFailure?
    private var removeReply: LeaseReleaseOutcome = .removed
    private var recoverReply: LeaseReleaseOutcome = .alreadyAbsent

    var calls: [Call] {
        lock.withLock { log }
    }

    func failCreates(_ failure: HelperFailure?) {
        lock.withLock { createFailure = failure }
    }

    func replyToRemove(_ outcome: LeaseReleaseOutcome) {
        lock.withLock { removeReply = outcome }
    }

    func replyToRecover(_ outcome: LeaseReleaseOutcome) {
        lock.withLock { recoverReply = outcome }
    }

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        let failure = lock.withLock {
            log.append(.create(profileID))
            return createFailure
        }
        if let failure { return .failed(failure) }
        // A fixed 32-byte test capability; the length is always valid.
        let capability = try! LeaseCapability(copying: [UInt8](repeating: 0x5A, count: LeaseCapability.byteCount))
        return .created(leaseID: LeaseID(), capability: capability)
    }

    func leaseRemove(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async -> LeaseReleaseOutcome {
        lock.withLock {
            log.append(.remove(profileID))
            return removeReply
        }
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        lock.withLock {
            log.append(.recover(profileID, operationID))
            return recoverReply
        }
    }
}

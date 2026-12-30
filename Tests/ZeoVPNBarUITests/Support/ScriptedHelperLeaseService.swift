import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// A helper lease double for the UI suite: logs every call, answers remove
/// and recover from a settable reply, and always succeeds on create.
final class ScriptedHelperLeaseService: HelperLeaseService, @unchecked Sendable {
    enum Call: Equatable, Sendable {
        case create(ProfileID)
        case remove(ProfileID)
        case recover(ProfileID, OperationID)
    }

    private let lock = NSLock()
    private var log: [Call] = []
    private var removeReply: LeaseReleaseOutcome = .removed
    private var recoverReply: LeaseReleaseOutcome = .alreadyAbsent

    /// Runs after a recover was logged and before it is answered.
    private var recovering: (@Sendable () async -> Void)?

    func whileRecovering(_ wait: @escaping @Sendable () async -> Void) {
        lock.withLock { recovering = wait }
    }

    var calls: [Call] {
        lock.withLock { log }
    }

    func replyToRemove(_ outcome: LeaseReleaseOutcome) {
        lock.withLock { removeReply = outcome }
    }

    func replyToRecover(_ outcome: LeaseReleaseOutcome) {
        lock.withLock { recoverReply = outcome }
    }

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        lock.withLock { log.append(.create(profileID)) }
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
        let wait = lock.withLock {
            log.append(.recover(profileID, operationID))
            return recovering
        }
        await wait?()
        return lock.withLock { recoverReply }
    }
}

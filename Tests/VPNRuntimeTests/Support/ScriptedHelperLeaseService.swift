import Foundation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// A scripted helper stub: per-operation reply queues plus an ordered call log.
/// It does not simulate helper semantics; an empty queue uses the default reply
/// (create → created, remove → removed, recover → alreadyAbsent).
final class ScriptedHelperLeaseService: HelperLeaseService, @unchecked Sendable {
    enum Call: Equatable, Sendable {
        case create(ProfileID, OperationID)
        case remove(ProfileID, LeaseID)
        case recover(ProfileID, OperationID)
    }

    enum CreateReply: Sendable {
        case created
        case alreadyCreated
        case failed(HelperFailure)
        /// The helper applies the create (a lease exists) but the reply is lost.
        case appliedReplyLost
        /// Suspends until the gate opens, then replies `created`.
        case gated(AsyncGate)
        /// Applies the create immediately, then suspends until the gate opens
        /// and loses the reply (models an app crash mid-create).
        case appliedThenHang(AsyncGate)
    }

    enum ReleaseReply: Sendable {
        case removed
        case alreadyAbsent
        case failed(HelperFailure)
        case gated(AsyncGate, then: LeaseReleaseOutcome)
    }

    /// Every capability the stub hands out uses this recognizable pattern so a
    /// hygiene scan can look for it.
    static let capabilityBytes: [UInt8] = (0..<32).map { UInt8(truncatingIfNeeded: 0xC0 + $0 * 5) }

    private let lock = NSLock()
    private var log: [Call] = []
    private var createReplies: [CreateReply] = []
    private var removeReplies: [ReleaseReply] = []
    private var recoverReplies: [ReleaseReply] = []
    /// Operation IDs whose create was applied, for tests that model a lease
    /// that exists in the helper.
    private var appliedOperations: [OperationID: LeaseID] = [:]
    /// Profiles whose creates and recovers always fail, ahead of any queue.
    private var failingProfiles: [ProfileID: HelperFailure] = [:]

    var calls: [Call] {
        lock.withLock { log }
    }

    var applied: [OperationID: LeaseID] {
        lock.withLock { appliedOperations }
    }

    /// Every create and recover for `profileID` fails with `failure` until
    /// cleared with nil.
    func failAlways(_ profileID: ProfileID, with failure: HelperFailure?) {
        lock.withLock { failingProfiles[profileID] = failure }
    }

    func scriptCreate(_ replies: CreateReply...) {
        lock.withLock { createReplies.append(contentsOf: replies) }
    }

    func scriptRemove(_ replies: ReleaseReply...) {
        lock.withLock { removeReplies.append(contentsOf: replies) }
    }

    func scriptRecover(_ replies: ReleaseReply...) {
        lock.withLock { recoverReplies.append(contentsOf: replies) }
    }

    // MARK: HelperLeaseService

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        let reply: CreateReply = lock.withLock {
            log.append(.create(profileID, operationID))
            if let failure = failingProfiles[profileID] { return .failed(failure) }
            return createReplies.isEmpty ? .created : createReplies.removeFirst()
        }
        switch reply {
        case .created:
            return makeCreated(operationID)
        case .alreadyCreated:
            let leaseID = lock.withLock { appliedOperations[operationID] ?? LeaseID() }
            return .alreadyCreated(leaseID: leaseID)
        case .failed(let failure):
            return .failed(failure)
        case .appliedReplyLost:
            lock.withLock { appliedOperations[operationID] = LeaseID() }
            return .failed(.unavailable)
        case .gated(let gate):
            await gate.wait()
            return makeCreated(operationID)
        case .appliedThenHang(let gate):
            lock.withLock { appliedOperations[operationID] = LeaseID() }
            await gate.wait()
            return .failed(.unavailable)
        }
    }

    func leaseRemove(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: borrowing LeaseCapability
    ) async -> LeaseReleaseOutcome {
        let reply: ReleaseReply? = lock.withLock {
            log.append(.remove(profileID, leaseID))
            return removeReplies.isEmpty ? nil : removeReplies.removeFirst()
        }
        guard let reply else {
            lock.withLock { appliedOperations = appliedOperations.filter { $0.value != leaseID } }
            return .removed
        }
        return await resolve(reply)
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        let reply: ReleaseReply? = lock.withLock {
            log.append(.recover(profileID, operationID))
            if let failure = failingProfiles[profileID] { return .failed(failure) }
            return recoverReplies.isEmpty ? nil : recoverReplies.removeFirst()
        }
        guard let reply else {
            let existed = lock.withLock { appliedOperations.removeValue(forKey: operationID) != nil }
            return existed ? .removed : .alreadyAbsent
        }
        return await resolve(reply)
    }

    private func resolve(_ reply: ReleaseReply) async -> LeaseReleaseOutcome {
        switch reply {
        case .removed: return .removed
        case .alreadyAbsent: return .alreadyAbsent
        case .failed(let failure): return .failed(failure)
        case .gated(let gate, let outcome):
            await gate.wait()
            return outcome
        }
    }

    private func makeCreated(_ operationID: OperationID) -> LeaseCreateOutcome {
        let leaseID = LeaseID()
        lock.withLock { appliedOperations[operationID] = leaseID }
        // The fixed 32-byte pattern always satisfies the capability length.
        let capability = try! LeaseCapability(copying: Self.capabilityBytes)
        return .created(leaseID: leaseID, capability: capability)
    }
}

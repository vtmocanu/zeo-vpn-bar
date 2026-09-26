import PrivilegedIPC
import ProfileStore
import VPNCore

/// A created helper lease held in memory only. The capability is move-only and
/// never persisted; it lives in the attempt's ``EngineLeaseHandle``, and the
/// durable record is the ProfileStore lease intent keyed by ``operationID``.
final class HeldLease {
    let leaseID: LeaseID
    let operationID: OperationID
    let handle: EngineLeaseHandle

    init(
        profileID: ProfileID,
        leaseID: LeaseID,
        operationID: OperationID,
        attemptID: AttemptID,
        capability: consuming LeaseCapability,
        service: any HelperEngineService
    ) {
        self.leaseID = leaseID
        self.operationID = operationID
        handle = EngineLeaseHandle(
            profileID: profileID,
            leaseID: leaseID,
            attemptID: attemptID,
            capability: capability,
            service: service
        )
    }

    /// Moves the capability out for the single remove call, revoking the
    /// engine session's handle. Later cleanup uses `lease.recover` by
    /// operation ID.
    func takeCapability() -> LeaseCapability? {
        handle.revoke()
    }
}

extension OperationID {
    var reference: OperationReference? {
        OperationReference(rawValue: rawValue)
    }
}

extension OperationReference {
    var operationID: OperationID? {
        OperationID(rawValue: rawValue)
    }
}

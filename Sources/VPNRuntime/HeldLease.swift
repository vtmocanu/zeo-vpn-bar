import PrivilegedIPC
import ProfileStore

/// A created helper lease held in memory only. The capability is move-only and
/// never persisted; the durable record is the ProfileStore lease intent keyed by
/// ``operationID``.
final class HeldLease {
    let leaseID: LeaseID
    let operationID: OperationID
    private var capability: LeaseCapability?

    init(leaseID: LeaseID, operationID: OperationID, capability: consuming LeaseCapability) {
        self.leaseID = leaseID
        self.operationID = operationID
        self.capability = .some(capability)
    }

    /// Moves the capability out for the single remove call. Later cleanup uses
    /// `lease.recover` by operation ID.
    func takeCapability() -> LeaseCapability? {
        capability.take()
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

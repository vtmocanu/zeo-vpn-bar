import Foundation
import VPNCore

public enum PrivilegedIPCContractValidationError: Error, Equatable, Sendable {
    case invalidProtocolVersions
    case invalidBuildVersion
    case invalidActiveLeaseCount
    case tooManyLeaseResults
    case inconsistentUnregisterOutcome
}

public struct SupportedProtocolVersions: Equatable, Sendable {
    public let values: [UInt16]

    public init(_ values: [UInt16]) throws {
        guard (1...PrivilegedIPCWireContract.maximumNegotiatedVersions).contains(values.count),
              values.allSatisfy({ $0 != 0 }),
              values == values.sorted(),
              Set(values).count == values.count
        else {
            throw PrivilegedIPCContractValidationError.invalidProtocolVersions
        }
        self.values = values
    }
}

public struct HelperBuildVersion: RawRepresentable, Equatable, Hashable, Sendable {
    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        guard (1...64).contains(bytes.count),
              let first = bytes.first,
              Self.isAlphanumeric(first),
              bytes.allSatisfy({
                  Self.isAlphanumeric($0)
                      || $0 == 46
                      || $0 == 95
                      || $0 == 43
                      || $0 == 45
              })
        else {
            return nil
        }
        self.rawValue = rawValue
    }

    private static func isAlphanumeric(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
    }
}

public struct NegotiateRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.negotiate
    public let supportedProtocolVersions: SupportedProtocolVersions

    public init(supportedProtocolVersions: SupportedProtocolVersions) {
        self.supportedProtocolVersions = supportedProtocolVersions
    }
}

public struct NegotiateResult: Equatable, Sendable {
    public let selectedProtocolVersion: UInt16
    public let supportedProtocolVersions: SupportedProtocolVersions

    public init(
        selectedProtocolVersion: UInt16,
        supportedProtocolVersions: SupportedProtocolVersions
    ) throws {
        guard selectedProtocolVersion != 0,
              supportedProtocolVersions.values.contains(selectedProtocolVersion)
        else {
            throw PrivilegedIPCContractValidationError.invalidProtocolVersions
        }
        self.selectedProtocolVersion = selectedProtocolVersion
        self.supportedProtocolVersions = supportedProtocolVersions
    }
}

public struct HealthRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.health

    public init() {}
}

public enum HelperMode: String, CaseIterable, Sendable {
    case active
    case quiescing
}

public struct HealthResult: Equatable, Sendable {
    public let mode: HelperMode
    public let buildVersion: HelperBuildVersion
    public let activeLeaseCount: UInt16

    public init(
        mode: HelperMode,
        buildVersion: HelperBuildVersion,
        activeLeaseCount: UInt16
    ) throws {
        guard activeLeaseCount <= PrivilegedIPCWireContract.maximumActiveLeases else {
            throw PrivilegedIPCContractValidationError.invalidActiveLeaseCount
        }
        self.mode = mode
        self.buildVersion = buildVersion
        self.activeLeaseCount = activeLeaseCount
    }
}

public struct LeaseCreateRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.leaseCreate
    public let profileID: ProfileID
    public let operationID: OperationID

    public init(profileID: ProfileID, operationID: OperationID) {
        self.profileID = profileID
        self.operationID = operationID
    }
}

public enum LeaseCreateResult: ~Copyable, @unchecked Sendable {
    case created(leaseID: LeaseID, capability: LeaseCapability)
    case alreadyCreated(leaseID: LeaseID)
}

public struct LeaseQueryRequest: ~Copyable, @unchecked Sendable {
    public static let operation = PrivilegedIPCOperation.leaseQuery
    public let profileID: ProfileID
    public let leaseID: LeaseID
    private var capability: LeaseCapability

    public init(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: consuming LeaseCapability
    ) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
    }

    public borrowing func withCapabilityBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try capability.withUnsafeBytes(body)
    }
}

public enum LeaseState: String, CaseIterable, Sendable {
    case active
    case cleanupPending
}

public struct LeaseQueryResult: Equatable, Sendable {
    public let state: LeaseState

    public init(state: LeaseState) {
        self.state = state
    }
}

public struct LeaseRemoveRequest: ~Copyable, @unchecked Sendable {
    public static let operation = PrivilegedIPCOperation.leaseRemove
    public let profileID: ProfileID
    public let leaseID: LeaseID
    private var capability: LeaseCapability

    public init(
        profileID: ProfileID,
        leaseID: LeaseID,
        capability: consuming LeaseCapability
    ) {
        self.profileID = profileID
        self.leaseID = leaseID
        self.capability = capability
    }

    public borrowing func withCapabilityBytes<Result>(
        _ body: (UnsafeRawBufferPointer) throws -> Result
    ) rethrows -> Result {
        try capability.withUnsafeBytes(body)
    }
}

public enum LeaseRemovalOutcome: String, CaseIterable, Sendable {
    case removed
    case alreadyAbsent
}

public struct LeaseRemoveResult: Equatable, Sendable {
    public let outcome: LeaseRemovalOutcome

    public init(outcome: LeaseRemovalOutcome) {
        self.outcome = outcome
    }
}

public struct LeaseRecoverRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.leaseRecover
    public let profileID: ProfileID
    public let operationID: OperationID

    public init(profileID: ProfileID, operationID: OperationID) {
        self.profileID = profileID
        self.operationID = operationID
    }
}

public struct LeaseRecoverResult: Equatable, Sendable {
    public let outcome: LeaseRemovalOutcome

    public init(outcome: LeaseRemovalOutcome) {
        self.outcome = outcome
    }
}

public struct BeginUnregisterRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.lifecycleBeginUnregister
    public let operationID: OperationID

    public init(operationID: OperationID) {
        self.operationID = operationID
    }
}

public enum LeaseCleanupErrorCode: String, CaseIterable, Sendable {
    case cleanupFailed
    case journalInvalid
    case ownershipMismatch
}

public enum LeaseCleanupOutcome: Equatable, Sendable {
    case removed
    case alreadyAbsent
    case failed(LeaseCleanupErrorCode)
}

public struct LeaseCleanupResult: Equatable, Sendable {
    public let leaseID: LeaseID
    public let outcome: LeaseCleanupOutcome

    public init(leaseID: LeaseID, outcome: LeaseCleanupOutcome) {
        self.leaseID = leaseID
        self.outcome = outcome
    }
}

public enum BeginUnregisterOutcome: String, CaseIterable, Sendable {
    case complete
    case partial
}

public struct BeginUnregisterResult: Equatable, Sendable {
    public let outcome: BeginUnregisterOutcome
    public let leases: [LeaseCleanupResult]

    public init(
        outcome: BeginUnregisterOutcome,
        leases: [LeaseCleanupResult]
    ) throws {
        guard leases.count <= PrivilegedIPCWireContract.maximumActiveLeases else {
            throw PrivilegedIPCContractValidationError.tooManyLeaseResults
        }

        let hasFailure = leases.contains { result in
            if case .failed = result.outcome {
                true
            } else {
                false
            }
        }
        guard (outcome == .partial) == hasFailure else {
            throw PrivilegedIPCContractValidationError.inconsistentUnregisterOutcome
        }

        self.outcome = outcome
        self.leases = leases
    }
}

public struct CancelUnregisterRequest: Equatable, Sendable {
    public static let operation = PrivilegedIPCOperation.lifecycleCancelUnregister
    public let operationID: OperationID

    public init(operationID: OperationID) {
        self.operationID = operationID
    }
}

public enum CancelUnregisterOutcome: String, CaseIterable, Sendable {
    case active
    case alreadyActive
}

public struct CancelUnregisterResult: Equatable, Sendable {
    public let outcome: CancelUnregisterOutcome

    public init(outcome: CancelUnregisterOutcome) {
        self.outcome = outcome
    }
}

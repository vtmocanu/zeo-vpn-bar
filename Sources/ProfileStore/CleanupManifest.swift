import Foundation
import StrictJSON
import VPNCore

/// A ProfileStore-local, validated canonical-UUID wrapper for helper operation
/// references (M6's `OperationID`/`LeaseID`), which are not part of VPNCore.
///
/// Keeping the wrapper local lets M6 extend cleanup step kinds via a manifest
/// schema bump without editing M2's frozen files.
public struct OperationReference: RawRepresentable, Hashable, Sendable, CustomStringConvertible {
    public let rawValue: String

    public init?(rawValue: String) {
        guard let canonical = ProfileStore.canonicalUUID(rawValue) else { return nil }
        self.rawValue = canonical
    }

    public init?(uuid: UUID) {
        self.init(rawValue: uuid.uuidString.lowercased())
    }

    public var description: String { rawValue }
}

/// The status of one cleanup step.
public enum CleanupStepStatus: Equatable, Sendable {
    case pending
    case completed
    case failed(retryable: Bool, code: Int)
}

/// A single unit of profile-deletion cleanup.
///
/// The v1 kinds are closed and secret-free by construction: they carry only a
/// validated `CredentialSlotID` (a descriptor, not a secret), a validated
/// operation reference, and status scalars. No display name, endpoint, backend,
/// extension payload, or secret material may appear here.
public enum CleanupStep: Equatable, Sendable {
    /// Delete Keychain items scoped to the profile; `slot` nil means all slots.
    case credentialSweep(slot: CredentialSlotID?, status: CleanupStepStatus)
    /// Recover a helper lease created by the originating operation.
    case helperLeaseRecover(operation: OperationReference, status: CleanupStepStatus)
    /// Remove the app-owned client certificate copy. Manifest v3 adds it; a
    /// v1 or v2 file carrying it is corrupt.
    case removeClientIdentity(identity: ClientIdentityID, status: CleanupStepStatus)

    public var status: CleanupStepStatus {
        switch self {
        case .credentialSweep(_, let status), .helperLeaseRecover(_, let status),
             .removeClientIdentity(_, let status):
            return status
        }
    }

    func withStatus(_ status: CleanupStepStatus) -> CleanupStep {
        switch self {
        case .credentialSweep(let slot, _): return .credentialSweep(slot: slot, status: status)
        case .helperLeaseRecover(let operation, _): return .helperLeaseRecover(operation: operation, status: status)
        case .removeClientIdentity(let identity, _): return .removeClientIdentity(identity: identity, status: status)
        }
    }

    var isPending: Bool {
        if case .pending = status { return true }
        return false
    }
}

/// A write-ahead record of a helper lease create the runtime is about to send.
///
/// Persisted BEFORE `lease.create` so a lost reply or an app crash leaves a
/// durable operation ID that `lease.recover` can clean up. Secret-free by
/// construction: only the owning profile UUID and the create operation ID, never
/// a capability, lease ID, display name, or endpoint.
public struct LeaseIntent: Hashable, Sendable {
    public let profileID: ProfileID
    public let operation: OperationReference

    public init(profileID: ProfileID, operation: OperationReference) {
        self.profileID = profileID
        self.operation = operation
    }
}

/// A tombstone plus the ordered cleanup steps for one deleted profile.
public struct CleanupEntry: Equatable, Sendable {
    public let profileID: ProfileID
    public var steps: [CleanupStep]

    public init(profileID: ProfileID, steps: [CleanupStep]) {
        self.profileID = profileID
        self.steps = steps
    }
}

/// The in-memory cleanup manifest: an ordered set of per-profile tombstones plus
/// the live-lease ledger of outstanding create intents.
struct CleanupManifest: Equatable {
    private(set) var entries: [CleanupEntry] = []
    private(set) var leaseIntents: [LeaseIntent] = []

    mutating func record(profileID: ProfileID, steps: [CleanupStep]) {
        if let index = entries.firstIndex(where: { $0.profileID == profileID }) {
            entries[index].steps = steps
        } else {
            entries.append(CleanupEntry(profileID: profileID, steps: steps))
        }
    }

    @discardableResult
    mutating func markStep(profileID: ProfileID, index: Int, status: CleanupStepStatus) -> Bool {
        guard let entryIndex = entries.firstIndex(where: { $0.profileID == profileID }),
              entries[entryIndex].steps.indices.contains(index)
        else {
            return false
        }
        entries[entryIndex].steps[index] = entries[entryIndex].steps[index].withStatus(status)
        return true
    }

    mutating func removeEntry(profileID: ProfileID) {
        entries.removeAll { $0.profileID == profileID }
    }

    /// With the longest status in every step: as large as the updates of the
    /// steps can make it.
    var atItsLargest: CleanupManifest {
        var largest = self
        for index in entries.indices {
            largest.entries[index].steps = entries[index].steps.map { $0.withStatus(.failed(retryable: false, code: .min)) }
        }
        return largest
    }

    var pending: [CleanupEntry] {
        entries.filter { entry in entry.steps.contains(where: \.isPending) }
    }

    func isTombstoned(_ profileID: ProfileID) -> Bool {
        entries.contains { $0.profileID == profileID }
    }

    /// Appends an intent. Returns false when the operation ID is already
    /// recorded for a different profile; an identical pair is a no-op.
    mutating func recordIntent(_ intent: LeaseIntent) -> Bool {
        if let existing = leaseIntents.first(where: { $0.operation == intent.operation }) {
            return existing == intent
        }
        leaseIntents.append(intent)
        return true
    }

    mutating func clearIntent(_ intent: LeaseIntent) {
        leaseIntents.removeAll { $0 == intent }
    }
}

/// The frozen, closed key grammar of the cleanup-manifest file.
///
/// The full set of object keys is pinned so a test can assert the serialized
/// manifest contains only these keys and thus no secret-bearing field.
enum ManifestContract {
    static let schemaVersion = 3
    /// The known older versions, migrated in memory. v2 has v3's root keys
    /// and no `removeClientIdentity` step; v1 also has no lease ledger and
    /// migrates with `leaseIntents = []`. Writers only ever emit
    /// ``schemaVersion``.
    static let ledgerSchemaVersion = 2
    static let legacySchemaVersion = 1
    static let rootKeys = ["entries", "leaseIntents", "schemaVersion"]
    static let legacyRootKeys = ["entries", "schemaVersion"]
    static let entryKeys = ["profileID", "steps"]
    static let leaseIntentKeys = ["operationID", "profileID"]
    /// Matches the helper's lease capacity; a larger decoded ledger is invalid.
    static let maximumLeaseIntents = 128
    static let credentialSweepKeys = ["kind", "slotID", "status"]
    static let helperLeaseRecoverKeys = ["kind", "operationID", "status"]
    static let removeClientIdentityKeys = ["identityID", "kind", "status"]
    static let terminalStatusKeys = ["state"]
    static let failedStatusKeys = ["code", "retryable", "state"]

    static let stepKindCredentialSweep = "credentialSweep"
    static let stepKindHelperLeaseRecover = "helperLeaseRecover"
    /// Written and read only at v3 and later.
    static let stepKindRemoveClientIdentity = "removeClientIdentity"
    static let fieldIdentityID = "identityID"

    static let statePending = "pending"
    static let stateCompleted = "completed"
    static let stateFailed = "failed"

    /// Every object key the grammar permits, at any nesting level.
    static let allObjectKeys: Set<String> = [
        "entries", "leaseIntents", "schemaVersion",
        "profileID", "steps",
        "kind", "slotID", "operationID", "identityID", "status",
        "code", "retryable", "state",
    ]
}

/// Serializes and strictly reconstructs the cleanup-manifest file.
enum CleanupManifestCodec {
    static func encode(_ manifest: CleanupManifest) throws -> Data {
        try JSONEncoder.canonical.encode(ManifestRoot(manifest))
    }

    /// Strictly decodes the manifest, rejecting unknown keys, duplicate keys,
    /// oversize input (charged by the caller), and any grammar violation.
    static func decode(_ data: Data) throws -> CleanupManifest {
        let value: JSONValue
        do {
            value = try JSONScanner.parse(data, maxDepth: ProfileStoreLimits.maximumNestingDepth)
        } catch {
            throw ProfileStoreError.manifestCorrupt
        }
        return try mapManifest(value)
    }

    // MARK: Encoding DTOs

    private struct ManifestRoot: Encodable {
        let schemaVersion: Int
        let entries: [ManifestEntry]
        let leaseIntents: [ManifestLeaseIntent]

        init(_ manifest: CleanupManifest) {
            schemaVersion = ManifestContract.schemaVersion
            entries = manifest.entries.map(ManifestEntry.init)
            leaseIntents = manifest.leaseIntents.map(ManifestLeaseIntent.init)
        }

        enum CodingKeys: String, CodingKey {
            case schemaVersion
            case entries
            case leaseIntents
        }
    }

    private struct ManifestLeaseIntent: Encodable {
        let intent: LeaseIntent

        init(_ intent: LeaseIntent) { self.intent = intent }

        enum CodingKeys: String, CodingKey {
            case profileID
            case operationID
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(intent.profileID, forKey: .profileID)
            try container.encode(intent.operation.rawValue, forKey: .operationID)
        }
    }

    private struct ManifestEntry: Encodable {
        let entry: CleanupEntry

        init(_ entry: CleanupEntry) { self.entry = entry }

        enum CodingKeys: String, CodingKey {
            case profileID
            case steps
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(entry.profileID, forKey: .profileID)
            try container.encode(entry.steps.map(ManifestStep.init), forKey: .steps)
        }
    }

    private struct ManifestStep: Encodable {
        let step: CleanupStep

        init(_ step: CleanupStep) { self.step = step }

        enum CodingKeys: String, CodingKey {
            case kind
            case slotID
            case operationID
            case identityID
            case status
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            switch step {
            case .credentialSweep(let slot, let status):
                try container.encode(ManifestContract.stepKindCredentialSweep, forKey: .kind)
                if let slot {
                    try container.encode(slot.rawValue, forKey: .slotID)
                } else {
                    try container.encodeNil(forKey: .slotID)
                }
                try container.encode(ManifestStatus(status), forKey: .status)
            case .helperLeaseRecover(let operation, let status):
                try container.encode(ManifestContract.stepKindHelperLeaseRecover, forKey: .kind)
                try container.encode(operation.rawValue, forKey: .operationID)
                try container.encode(ManifestStatus(status), forKey: .status)
            case .removeClientIdentity(let identity, let status):
                try container.encode(ManifestContract.stepKindRemoveClientIdentity, forKey: .kind)
                try container.encode(identity.rawValue, forKey: .identityID)
                try container.encode(ManifestStatus(status), forKey: .status)
            }
        }
    }

    private struct ManifestStatus: Encodable {
        let status: CleanupStepStatus

        init(_ status: CleanupStepStatus) { self.status = status }

        enum CodingKeys: String, CodingKey {
            case state
            case retryable
            case code
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            switch status {
            case .pending:
                try container.encode(ManifestContract.statePending, forKey: .state)
            case .completed:
                try container.encode(ManifestContract.stateCompleted, forKey: .state)
            case .failed(let retryable, let code):
                try container.encode(ManifestContract.stateFailed, forKey: .state)
                try container.encode(retryable, forKey: .retryable)
                try container.encode(code, forKey: .code)
            }
        }
    }

    // MARK: Decoding

    /// Maps a v3 root, or migrates a known older version (v2, or v1 with no
    /// ledger) in memory. Any other version, including a future one, is corrupt; load
    /// never writes, so the original stays byte-identical.
    private static func mapManifest(_ value: JSONValue) throws -> CleanupManifest {
        guard case .object(let root) = value,
              case .number(let versionToken)? = root["schemaVersion"],
              let version = integerValue(from: versionToken),
              case .array(let rawEntries)? = root["entries"]
        else {
            throw ProfileStoreError.manifestCorrupt
        }
        let rawIntents: [JSONValue]
        switch version {
        case ManifestContract.schemaVersion, ManifestContract.ledgerSchemaVersion:
            guard Set(root.keys) == Set(ManifestContract.rootKeys),
                  case .array(let intents)? = root["leaseIntents"]
            else {
                throw ProfileStoreError.manifestCorrupt
            }
            rawIntents = intents
        case ManifestContract.legacySchemaVersion:
            guard Set(root.keys) == Set(ManifestContract.legacyRootKeys) else {
                throw ProfileStoreError.manifestCorrupt
            }
            rawIntents = []
        default:
            throw ProfileStoreError.manifestCorrupt
        }
        guard rawIntents.count <= ManifestContract.maximumLeaseIntents else {
            throw ProfileStoreError.manifestCorrupt
        }

        var manifest = CleanupManifest()
        var seen: Set<String> = []
        for rawEntry in rawEntries {
            let entry = try mapEntry(rawEntry, version: version)
            guard seen.insert(entry.profileID.rawValue).inserted else {
                throw ProfileStoreError.manifestCorrupt
            }
            manifest.record(profileID: entry.profileID, steps: entry.steps)
        }
        var seenOperations: Set<OperationReference> = []
        for rawIntent in rawIntents {
            let intent = try mapLeaseIntent(rawIntent)
            guard seenOperations.insert(intent.operation).inserted, manifest.recordIntent(intent) else {
                throw ProfileStoreError.manifestCorrupt
            }
        }
        return manifest
    }

    private static func mapLeaseIntent(_ value: JSONValue) throws -> LeaseIntent {
        guard case .object(let object) = value,
              Set(object.keys) == Set(ManifestContract.leaseIntentKeys),
              case .string(let idString)? = object["profileID"],
              let profileID = ProfileID(rawValue: idString),
              case .string(let operationString)? = object["operationID"],
              let operation = OperationReference(rawValue: operationString)
        else {
            throw ProfileStoreError.manifestCorrupt
        }
        return LeaseIntent(profileID: profileID, operation: operation)
    }

    private static func mapEntry(_ value: JSONValue, version: Int) throws -> CleanupEntry {
        guard case .object(let object) = value,
              Set(object.keys) == Set(ManifestContract.entryKeys),
              case .string(let idString)? = object["profileID"],
              let profileID = ProfileID(rawValue: idString),
              case .array(let rawSteps)? = object["steps"]
        else {
            throw ProfileStoreError.manifestCorrupt
        }
        let steps = try rawSteps.map { try mapStep($0, version: version) }
        return CleanupEntry(profileID: profileID, steps: steps)
    }

    /// Maps one step. The step kinds a file may carry depend on its version:
    /// `removeClientIdentity` exists only from v3.
    private static func mapStep(_ value: JSONValue, version: Int) throws -> CleanupStep {
        guard case .object(let object) = value, case .string(let kind)? = object["kind"] else {
            throw ProfileStoreError.manifestCorrupt
        }
        switch kind {
        case ManifestContract.stepKindCredentialSweep:
            guard Set(object.keys) == Set(ManifestContract.credentialSweepKeys) else {
                throw ProfileStoreError.manifestCorrupt
            }
            let slot = try mapOptionalSlot(object["slotID"])
            let status = try mapStatus(object["status"])
            return .credentialSweep(slot: slot, status: status)
        case ManifestContract.stepKindHelperLeaseRecover:
            guard Set(object.keys) == Set(ManifestContract.helperLeaseRecoverKeys),
                  case .string(let operationString)? = object["operationID"],
                  let operation = OperationReference(rawValue: operationString)
            else {
                throw ProfileStoreError.manifestCorrupt
            }
            let status = try mapStatus(object["status"])
            return .helperLeaseRecover(operation: operation, status: status)
        case ManifestContract.stepKindRemoveClientIdentity:
            guard version >= ManifestContract.schemaVersion,
                  Set(object.keys) == Set(ManifestContract.removeClientIdentityKeys),
                  case .string(let identityString)? = object["identityID"],
                  let identity = ClientIdentityID(rawValue: identityString)
            else {
                throw ProfileStoreError.manifestCorrupt
            }
            let status = try mapStatus(object["status"])
            return .removeClientIdentity(identity: identity, status: status)
        default:
            throw ProfileStoreError.manifestCorrupt
        }
    }

    private static func mapOptionalSlot(_ value: JSONValue?) throws -> CredentialSlotID? {
        switch value {
        case .null?:
            return nil
        case .string(let raw)?:
            guard let slot = CredentialSlotID(rawValue: raw) else { throw ProfileStoreError.manifestCorrupt }
            return slot
        default:
            throw ProfileStoreError.manifestCorrupt
        }
    }

    private static func mapStatus(_ value: JSONValue?) throws -> CleanupStepStatus {
        guard case .object(let object)? = value, case .string(let state)? = object["state"] else {
            throw ProfileStoreError.manifestCorrupt
        }
        switch state {
        case ManifestContract.statePending:
            guard Set(object.keys) == Set(ManifestContract.terminalStatusKeys) else {
                throw ProfileStoreError.manifestCorrupt
            }
            return .pending
        case ManifestContract.stateCompleted:
            guard Set(object.keys) == Set(ManifestContract.terminalStatusKeys) else {
                throw ProfileStoreError.manifestCorrupt
            }
            return .completed
        case ManifestContract.stateFailed:
            guard Set(object.keys) == Set(ManifestContract.failedStatusKeys),
                  case .bool(let retryable)? = object["retryable"],
                  case .number(let codeToken)? = object["code"],
                  let code = integerValue(from: codeToken)
            else {
                throw ProfileStoreError.manifestCorrupt
            }
            return .failed(retryable: retryable, code: code)
        default:
            throw ProfileStoreError.manifestCorrupt
        }
    }
}

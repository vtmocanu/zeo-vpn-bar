import Foundation
import PrivilegedIPC
import VPNCore

/// The helper's durable whole-state snapshot, `journal.json`.
///
/// Every field is listed in an explicit `CodingKeys`, so the encoded form is an
/// allowlist by construction: lease, profile, and create-operation IDs, the
/// helper mode, and each lease's phase. Capabilities, verifiers, request IDs,
/// names, and hosts have no field here and cannot be journaled.
struct LeaseJournalSnapshot: Codable, Equatable {
    static let currentSchemaVersion = 1
    static let maximumLeases = Int(PrivilegedIPCWireContract.maximumActiveLeases)
    static let maximumTombstones = 1_024
    /// A journal larger than this is invalid; reads stop one byte past it.
    static let maximumByteCount = 1_048_576

    enum Mode: String, Codable {
        case active
        case quiescing
    }

    enum Phase: String, Codable {
        case active
        case removing
    }

    struct Lease: Codable, Equatable {
        var leaseID: LeaseID
        var profileID: ProfileID
        var createOperationID: OperationID
        var phase: Phase

        enum CodingKeys: String, CodingKey {
            case leaseID
            case profileID
            case createOperationID
            case phase
        }
    }

    struct Tombstone: Codable, Equatable {
        var createOperationID: OperationID
        var profileID: ProfileID

        enum CodingKeys: String, CodingKey {
            case createOperationID
            case profileID
        }
    }

    var schemaVersion: Int
    var mode: Mode
    var leases: [Lease]
    var tombstones: [Tombstone]

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case mode
        case leases
        case tombstones
    }

    static let empty = LeaseJournalSnapshot(
        schemaVersion: currentSchemaVersion,
        mode: .active,
        leases: [],
        tombstones: []
    )
}

/// Why a stored journal was refused. Any of these puts the helper into
/// degraded, manual-recovery mode; the journal bytes are never rewritten. The
/// size bound is enforced by the store's bounded read, before decoding.
enum LeaseJournalError: Error, Equatable {
    case malformed
    case unsupportedSchemaVersion
    case invalidContents
}

enum LeaseJournalCodec {
    private struct VersionProbe: Decodable {
        let schemaVersion: Int
    }

    static func encode(_ snapshot: LeaseJournalSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(snapshot)
    }

    /// Decodes a snapshot and validates its contents: canonical identifiers,
    /// bounds, and uniqueness. Unknown keys are ignored. The schema version is
    /// checked before the body is interpreted, so a future format is refused as
    /// such.
    static func decode(_ data: Data) throws -> LeaseJournalSnapshot {
        let decoder = JSONDecoder()
        let probe: VersionProbe
        do {
            probe = try decoder.decode(VersionProbe.self, from: data)
        } catch {
            throw LeaseJournalError.malformed
        }
        guard probe.schemaVersion == LeaseJournalSnapshot.currentSchemaVersion else {
            throw LeaseJournalError.unsupportedSchemaVersion
        }
        let snapshot: LeaseJournalSnapshot
        do {
            snapshot = try decoder.decode(LeaseJournalSnapshot.self, from: data)
        } catch {
            throw LeaseJournalError.malformed
        }
        try validate(snapshot)
        return snapshot
    }

    static func validate(_ snapshot: LeaseJournalSnapshot) throws {
        guard snapshot.leases.count <= LeaseJournalSnapshot.maximumLeases,
              snapshot.tombstones.count <= LeaseJournalSnapshot.maximumTombstones
        else {
            throw LeaseJournalError.invalidContents
        }
        let leaseIDs = Set(snapshot.leases.map(\.leaseID))
        guard leaseIDs.count == snapshot.leases.count else {
            throw LeaseJournalError.invalidContents
        }
        // A create-operation ID is single-use: it may appear once, either on a
        // tracked lease or on a tombstone.
        let operationIDs = snapshot.leases.map(\.createOperationID)
            + snapshot.tombstones.map(\.createOperationID)
        guard Set(operationIDs).count == operationIDs.count else {
            throw LeaseJournalError.invalidContents
        }
    }
}

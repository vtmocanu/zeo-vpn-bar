import Foundation
import PrivilegedIPC
import VPNCore

/// The helper's durable whole-state snapshot, `journal.json`.
///
/// Every field is listed in an explicit `CodingKeys`, so the encoded form is an
/// allowlist by construction: lease, profile, and create-operation IDs, the
/// helper mode, each lease's phase and engine record, and the quarantined
/// engine identities. Capabilities, verifiers, request IDs, secrets, names,
/// and hosts have no field here and cannot be journaled.
///
/// Schema v2 adds the engine record and the quarantine list. A v1 journal is
/// read as v2 with neither, and the next write stores v2.
struct LeaseJournalSnapshot: Codable, Equatable {
    static let currentSchemaVersion = 2
    static let readableSchemaVersions: Set<Int> = [1, 2]
    static let maximumLeases = Int(PrivilegedIPCWireContract.maximumActiveLeases)
    static let maximumTombstones = 1_024
    /// A journal larger than this is invalid; reads stop one byte past it.
    static let maximumByteCount = 1_048_576
    static let interfaceUnits = TunnelInterfaceName.unitRange
    static let engineIdentities = UInt32(EngineIdentityRange.first)...UInt32(EngineIdentityRange.last)

    enum Mode: String, Codable {
        case active
        case quiescing
    }

    enum Phase: String, Codable {
        case active
        case removing
    }

    /// One lease's engine, journaled in two phases: the intent (attempt,
    /// interface unit and identity) before anything is created, then the
    /// process ID and start time right after the launch.
    struct Engine: Codable, Equatable {
        var attemptID: AttemptID
        var interfaceUnit: Int
        var engineUID: UInt32
        var engineGID: UInt32
        var processID: Int32?
        var processStartSeconds: Int64?
        var processStartMicroseconds: Int32?

        enum CodingKeys: String, CodingKey {
            case attemptID
            case interfaceUnit
            case engineUID
            case engineGID
            case processID
            case processStartSeconds
            case processStartMicroseconds
        }

        /// The launched process, when phase 2 has been journaled.
        var process: EngineProcessIdentity? {
            guard let processID, let processStartSeconds, let processStartMicroseconds else { return nil }
            return EngineProcessIdentity(
                processID: processID,
                startSeconds: processStartSeconds,
                startMicroseconds: processStartMicroseconds
            )
        }
    }

    struct Lease: Codable, Equatable {
        var leaseID: LeaseID
        var profileID: ProfileID
        var createOperationID: OperationID
        var phase: Phase
        var engine: Engine?

        enum CodingKeys: String, CodingKey {
            case leaseID
            case profileID
            case createOperationID
            case phase
            case engine
        }

        init(leaseID: LeaseID, profileID: ProfileID, createOperationID: OperationID, phase: Phase, engine: Engine? = nil) {
            self.leaseID = leaseID
            self.profileID = profileID
            self.createOperationID = createOperationID
            self.phase = phase
            self.engine = engine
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
    /// Engine UIDs a sweep has not yet confirmed empty. Each stays out of the
    /// allocation pool until a later sweep succeeds.
    var quarantinedIdentities: [UInt32]

    enum CodingKeys: String, CodingKey {
        case schemaVersion
        case mode
        case leases
        case tombstones
        case quarantinedIdentities
    }

    init(schemaVersion: Int, mode: Mode, leases: [Lease], tombstones: [Tombstone], quarantinedIdentities: [UInt32] = []) {
        self.schemaVersion = schemaVersion
        self.mode = mode
        self.leases = leases
        self.tombstones = tombstones
        self.quarantinedIdentities = quarantinedIdentities
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        mode = try container.decode(Mode.self, forKey: .mode)
        leases = try container.decode([Lease].self, forKey: .leases)
        tombstones = try container.decode([Tombstone].self, forKey: .tombstones)
        quarantinedIdentities = try container.decodeIfPresent([UInt32].self, forKey: .quarantinedIdentities) ?? []
    }

    static let empty = LeaseJournalSnapshot(
        schemaVersion: currentSchemaVersion,
        mode: .active,
        leases: [],
        tombstones: []
    )
}

/// A launched engine process as the kernel identifies it: the process ID and
/// its start time, which together survive process ID reuse.
struct EngineProcessIdentity: Equatable, Sendable {
    let processID: Int32
    let startSeconds: Int64
    let startMicroseconds: Int32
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

    /// Top-level and lease keys that only schema v2 may carry.
    private struct VersionTwoKeyProbe: Decodable {
        struct LeaseKeys: Decodable {
            let engine: AnyPresence?
        }

        let quarantinedIdentities: AnyPresence?
        let leases: [LeaseKeys]
    }

    /// Decodes whatever value a key holds, to record only that it is present.
    private struct AnyPresence: Decodable {
        init(from decoder: any Decoder) throws {}
    }

    /// Always writes the current schema version.
    static func encode(_ snapshot: LeaseJournalSnapshot) throws -> Data {
        var current = snapshot
        current.schemaVersion = LeaseJournalSnapshot.currentSchemaVersion
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(current)
    }

    /// Decodes a snapshot and validates its contents: canonical identifiers,
    /// bounds, ranges and uniqueness. Unknown keys are ignored, except that a
    /// v1 journal carrying a v2 key is invalid. The schema version is checked
    /// before the body is interpreted, so a future format is refused as such.
    /// A v1 journal is returned as a v2 snapshot.
    static func decode(_ data: Data) throws -> LeaseJournalSnapshot {
        let decoder = JSONDecoder()
        let probe: VersionProbe
        do {
            probe = try decoder.decode(VersionProbe.self, from: data)
        } catch {
            throw LeaseJournalError.malformed
        }
        guard LeaseJournalSnapshot.readableSchemaVersions.contains(probe.schemaVersion) else {
            throw LeaseJournalError.unsupportedSchemaVersion
        }
        var snapshot: LeaseJournalSnapshot
        let keys: VersionTwoKeyProbe
        do {
            snapshot = try decoder.decode(LeaseJournalSnapshot.self, from: data)
            keys = try decoder.decode(VersionTwoKeyProbe.self, from: data)
        } catch {
            throw LeaseJournalError.malformed
        }
        if probe.schemaVersion == 1 {
            guard keys.quarantinedIdentities == nil, keys.leases.allSatisfy({ $0.engine == nil }) else {
                throw LeaseJournalError.invalidContents
            }
            snapshot.schemaVersion = LeaseJournalSnapshot.currentSchemaVersion
        }
        try validate(snapshot)
        return snapshot
    }

    static func validate(_ snapshot: LeaseJournalSnapshot) throws {
        guard snapshot.leases.count <= LeaseJournalSnapshot.maximumLeases,
              snapshot.tombstones.count <= LeaseJournalSnapshot.maximumTombstones,
              snapshot.quarantinedIdentities.count <= LeaseJournalSnapshot.engineIdentities.count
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
        try validateEngines(snapshot)
    }

    /// Every engine field in range, both process-identity phases present
    /// together, and no interface unit, UID, GID or process ID shared by two
    /// engines. A quarantined UID is in range, listed once, and held by no
    /// engine.
    private static func validateEngines(_ snapshot: LeaseJournalSnapshot) throws {
        let engines = snapshot.leases.compactMap(\.engine)
        let identities = LeaseJournalSnapshot.engineIdentities
        for engine in engines {
            guard LeaseJournalSnapshot.interfaceUnits.contains(engine.interfaceUnit),
                  identities.contains(engine.engineUID),
                  identities.contains(engine.engineGID)
            else {
                throw LeaseJournalError.invalidContents
            }
            let phaseTwo = [engine.processID != nil, engine.processStartSeconds != nil, engine.processStartMicroseconds != nil]
            guard phaseTwo.allSatisfy({ $0 }) || phaseTwo.allSatisfy({ !$0 }) else {
                throw LeaseJournalError.invalidContents
            }
            if let process = engine.process {
                guard process.processID > 1, process.startSeconds >= 0,
                      (0..<1_000_000).contains(process.startMicroseconds)
                else {
                    throw LeaseJournalError.invalidContents
                }
            }
        }
        let processIDs = engines.compactMap(\.processID)
        guard Set(engines.map(\.interfaceUnit)).count == engines.count,
              Set(engines.map(\.engineUID)).count == engines.count,
              Set(engines.map(\.engineGID)).count == engines.count,
              Set(processIDs).count == processIDs.count
        else {
            throw LeaseJournalError.invalidContents
        }
        let quarantined = snapshot.quarantinedIdentities
        guard quarantined.allSatisfy(identities.contains),
              Set(quarantined).count == quarantined.count,
              Set(quarantined).isDisjoint(with: engines.map(\.engineUID))
        else {
            throw LeaseJournalError.invalidContents
        }
    }
}

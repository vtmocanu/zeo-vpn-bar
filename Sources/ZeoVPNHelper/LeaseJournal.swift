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
///
/// Schema v3 is provisional and route-only: an engine may carry the
/// protection routes it owns. Only route-slice builds read it; other builds
/// refuse a v3 file before interpreting it. Route-slice builds before M2
/// wrote v3 while an engine record existed.
///
/// Schema v4 is an offline prototype only (`LeaseJournalFormat.v4Prototype`):
/// an engine's network state may also carry its resolver ownership records.
/// No production format reads or writes v4.
///
/// Schema v5 is the route-slice writer version from M2 on, with the v3 body.
/// From M2 on, validation of every version requires a protection-route key
/// to be unique across the whole journal, not only within one engine, so a
/// route moves between engines only by an atomic transfer
/// (`transferringProtectionRoute`). A route-slice build writes v5 while any engine record exists (see
/// `LeaseJournalCodec.encode`) and still reads v3, migrating it to v5 in
/// memory. Route-slice builds from before M2 read only up to v3, so they
/// refuse a v5 file by its version before interpreting it, and records added
/// later in M2 can be gated on v5 alone. An engine-free journal is still
/// written as v2 and stays readable by every build. The first such record
/// is the `changing` protection phase with its previous members: only a v5
/// file may carry it, and no format below v5 writes it.
struct LeaseJournalSnapshot: Codable, Equatable {
    static let currentSchemaVersion = LeaseJournalFormat.production.current
    static let readableSchemaVersions = LeaseJournalFormat.production.readable
    static let maximumProtectionRoutesPerEngine = 16
    /// Provisional: room for a replacement's overlapping second key without
    /// adopting a replacement policy.
    static let maximumResolversPerEngine = 2
    /// M3 D1, schema v6: one scoped resolver per engine, without replacement.
    static let maximumDNSResolversPerEngine = 1
    /// One loopback reject guard per published server at most.
    static let maximumGuardsPerEngine = 3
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

    /// A host route the helper adds on the physical path so a gateway or
    /// system resolver stays reachable while a tunnel prefix covers it.
    /// Journaled before every change: `intent` before the add, `applied` after
    /// a verified add, `removing` before the delete, and (schema v5 only)
    /// `changing` before an in-place re-point. The next hop is either an
    /// address gateway (with a scope only for an IPv6 link-local one) or an
    /// on-link interface route (`gatewayIndex`). Addresses are stored as their
    /// canonical text and validated on decode; unknown keys are refused.
    ///
    /// A `changing` record names both route identities at its key: the
    /// target next hop in the ordinary members and the previous, last
    /// verified one in the `previous` members, which every other phase omits.
    /// Both have the same gateway kind and the same kernel key.
    struct ProtectionRoute: Codable, Equatable {
        enum Phase: String, Codable { case intent, applied, removing, changing }
        enum GatewayKind: String, Codable { case address, link }
        var destination: String
        var gatewayKind: GatewayKind
        var gateway: String?
        var gatewayIndex: UInt32?
        var gatewayScope: UInt32
        var interfaceIndex: UInt32
        var scoped: Bool
        var phase: Phase
        /// The previous identity of a `changing` record; nil otherwise.
        var previousGatewayKind: GatewayKind?
        var previousGateway: String?
        var previousGatewayIndex: UInt32?
        var previousGatewayScope: UInt32?
        var previousInterfaceIndex: UInt32?

        enum CodingKeys: String, CodingKey, CaseIterable {
            case destination, gatewayKind, gateway, gatewayIndex, gatewayScope, interfaceIndex, scoped, phase
            case previousGatewayKind, previousGateway, previousGatewayIndex, previousGatewayScope, previousInterfaceIndex
        }

        init(destination: String, gatewayKind: GatewayKind, gateway: String?, gatewayIndex: UInt32?, gatewayScope: UInt32,
             interfaceIndex: UInt32, scoped: Bool, phase: Phase) {
            self.destination = destination; self.gatewayKind = gatewayKind; self.gateway = gateway
            self.gatewayIndex = gatewayIndex; self.gatewayScope = gatewayScope; self.interfaceIndex = interfaceIndex
            self.scoped = scoped; self.phase = phase
        }

        init(from decoder: any Decoder) throws {
            try JournalKeys.refuseUnknown(in: decoder, allowed: CodingKeys.allCases.map(\.rawValue))
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.init(destination: try c.decode(String.self, forKey: .destination),
                      gatewayKind: try c.decode(GatewayKind.self, forKey: .gatewayKind),
                      gateway: try c.decodeIfPresent(String.self, forKey: .gateway),
                      gatewayIndex: try c.decodeIfPresent(UInt32.self, forKey: .gatewayIndex),
                      gatewayScope: try c.decode(UInt32.self, forKey: .gatewayScope),
                      interfaceIndex: try c.decode(UInt32.self, forKey: .interfaceIndex),
                      scoped: try c.decode(Bool.self, forKey: .scoped), phase: try c.decode(Phase.self, forKey: .phase))
            previousGatewayKind = try c.decodeIfPresent(GatewayKind.self, forKey: .previousGatewayKind)
            previousGateway = try c.decodeIfPresent(String.self, forKey: .previousGateway)
            previousGatewayIndex = try c.decodeIfPresent(UInt32.self, forKey: .previousGatewayIndex)
            previousGatewayScope = try c.decodeIfPresent(UInt32.self, forKey: .previousGatewayScope)
            previousInterfaceIndex = try c.decodeIfPresent(UInt32.self, forKey: .previousInterfaceIndex)
        }

        /// The kernel key: destination plus scope.
        var key: String { "\(destination)|\(scoped ? interfaceIndex : 0)" }

        /// Whether any previous member is present.
        var hasPreviousMembers: Bool {
            previousGatewayKind != nil || previousGateway != nil || previousGatewayIndex != nil
                || previousGatewayScope != nil || previousInterfaceIndex != nil
        }

        /// The previous identity of a `changing` record, as the `applied`
        /// record it was; nil for every other record.
        var previous: ProtectionRoute? {
            guard phase == .changing, let previousGatewayKind, let previousGatewayScope, let previousInterfaceIndex else { return nil }
            return ProtectionRoute(destination: destination, gatewayKind: previousGatewayKind, gateway: previousGateway,
                                   gatewayIndex: previousGatewayIndex, gatewayScope: previousGatewayScope,
                                   interfaceIndex: previousInterfaceIndex, scoped: scoped, phase: .applied)
        }

        /// This record's identity (its ordinary members) with `phase` and no
        /// previous members.
        func settled(_ phase: Phase) -> ProtectionRoute {
            ProtectionRoute(destination: destination, gatewayKind: gatewayKind, gateway: gateway, gatewayIndex: gatewayIndex,
                            gatewayScope: gatewayScope, interfaceIndex: interfaceIndex, scoped: scoped, phase: phase)
        }

        /// The `changing` record for re-pointing `current` to this record's
        /// identity: the target in the ordinary members, `current`'s next hop
        /// in the previous ones. Validation decides whether it is allowed.
        func changing(from current: ProtectionRoute) -> ProtectionRoute {
            var record = settled(.changing)
            record.previousGatewayKind = current.gatewayKind
            record.previousGateway = current.gateway
            record.previousGatewayIndex = current.gatewayIndex
            record.previousGatewayScope = current.gatewayScope
            record.previousInterfaceIndex = current.interfaceIndex
            return record
        }
    }

    /// One resolver ownership record (v4 prototype): the key's token, the
    /// value digest and the ownership phase. Unknown keys are refused.
    struct Resolver: Codable, Equatable {
        var token: String
        var digest: String
        var phase: ResolverRecord.Phase
        enum CodingKeys: String, CodingKey, CaseIterable { case token, digest, phase }
        init(token: String, digest: String, phase: ResolverRecord.Phase) { self.token = token; self.digest = digest; self.phase = phase }
        init(from decoder: any Decoder) throws {
            try JournalKeys.refuseUnknown(in: decoder, allowed: CodingKeys.allCases.map(\.rawValue))
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.init(token: try c.decode(String.self, forKey: .token), digest: try c.decode(String.self, forKey: .digest),
                      phase: try c.decode(ResolverRecord.Phase.self, forKey: .phase))
        }
    }

    /// One loopback reject guard (schema v6): the IPv4 `/31` covering a
    /// published server, the loopback interface index it was written on, and
    /// its phase. Unknown keys are refused.
    struct Guard: Codable, Equatable {
        var prefix: String
        var loopbackIndex: UInt32
        var phase: GuardRecord.Phase
        enum CodingKeys: String, CodingKey, CaseIterable { case prefix, loopbackIndex, phase }
        init(prefix: String, loopbackIndex: UInt32, phase: GuardRecord.Phase) {
            self.prefix = prefix; self.loopbackIndex = loopbackIndex; self.phase = phase
        }
        init(from decoder: any Decoder) throws {
            try JournalKeys.refuseUnknown(in: decoder, allowed: CodingKeys.allCases.map(\.rawValue))
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.init(prefix: try c.decode(String.self, forKey: .prefix), loopbackIndex: try c.decode(UInt32.self, forKey: .loopbackIndex),
                      phase: try c.decode(GuardRecord.Phase.self, forKey: .phase))
        }
    }

    struct Network: Codable, Equatable {
        var protectionRoutes: [ProtectionRoute]
        /// The v4 prototype and schema v6 only; nil (omitted) otherwise.
        var resolvers: [Resolver]?
        /// Schema v6 only; nil (omitted) otherwise.
        var guards: [Guard]?
        enum CodingKeys: String, CodingKey, CaseIterable { case protectionRoutes, resolvers, guards }
        init(protectionRoutes: [ProtectionRoute], resolvers: [Resolver]? = nil, guards: [Guard]? = nil) {
            self.protectionRoutes = protectionRoutes; self.resolvers = resolvers; self.guards = guards
        }
        init(from decoder: any Decoder) throws {
            try JournalKeys.refuseUnknown(in: decoder, allowed: CodingKeys.allCases.map(\.rawValue))
            let c = try decoder.container(keyedBy: CodingKeys.self)
            protectionRoutes = try c.decode([ProtectionRoute].self, forKey: .protectionRoutes)
            resolvers = try c.decodeIfPresent([Resolver].self, forKey: .resolvers)
            guards = try c.decodeIfPresent([Guard].self, forKey: .guards)
        }

        /// Whether resolver or guard records are present, even empty lists:
        /// only v6 (and, for resolvers, the v4 prototype) may carry them.
        var carriesDNS: Bool { resolvers != nil || guards != nil }
    }

    /// One lease's engine, journaled in two phases: the intent (attempt,
    /// interface unit and identity) before anything is created, then the
    /// process ID and start time right after the launch. Schema v3 adds the
    /// engine's protection routes.
    struct Engine: Codable, Equatable {
        var attemptID: AttemptID
        var interfaceUnit: Int
        var engineUID: UInt32
        var engineGID: UInt32
        var processID: Int32?
        var processStartSeconds: Int64?
        var processStartMicroseconds: Int32?
        var network: Network?

        enum CodingKeys: String, CodingKey {
            case attemptID
            case interfaceUnit
            case engineUID
            case engineGID
            case processID
            case processStartSeconds
            case processStartMicroseconds
            case network
        }

        init(attemptID: AttemptID, interfaceUnit: Int, engineUID: UInt32, engineGID: UInt32, processID: Int32? = nil,
             processStartSeconds: Int64? = nil, processStartMicroseconds: Int32? = nil, network: Network? = nil) {
            self.attemptID = attemptID; self.interfaceUnit = interfaceUnit; self.engineUID = engineUID
            self.engineGID = engineGID; self.processID = processID; self.processStartSeconds = processStartSeconds
            self.processStartMicroseconds = processStartMicroseconds; self.network = network
        }

        /// Whether protection routes, resolver records or guard records still
        /// need cleanup before this record may be cleared. Every clear path
        /// checks this, so DNS cleanup held after an engine exits keeps the
        /// record, with or without protection routes.
        var holdsNetworkState: Bool {
            !(network?.protectionRoutes.isEmpty ?? true) || !(network?.resolvers?.isEmpty ?? true)
                || !(network?.guards?.isEmpty ?? true)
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

    /// Moves one protection route, by its key, from the source lease's engine
    /// to the target lease's engine, record unchanged (phase included), and
    /// returns the new snapshot so the move is one journal write. The
    /// receiver is never changed. The target engine's network state is
    /// created when absent; the source's is dropped when the move leaves it
    /// with no routes and no resolver records. The result must pass
    /// `LeaseJournalCodec.validate`, which throws `invalidContents` otherwise.
    func transferringProtectionRoute(key: String, from source: LeaseID, to target: LeaseID) throws -> LeaseJournalSnapshot {
        guard source != target else { throw ProtectionRouteTransferError.sameLease }
        guard let sourceIndex = leases.firstIndex(where: { $0.leaseID == source }),
              let targetIndex = leases.firstIndex(where: { $0.leaseID == target }),
              let sourceEngine = leases[sourceIndex].engine, let targetEngine = leases[targetIndex].engine
        else { throw ProtectionRouteTransferError.engineMissing }
        var sourceRoutes = sourceEngine.network?.protectionRoutes ?? []
        guard let position = sourceRoutes.firstIndex(where: { $0.key == key }) else {
            throw ProtectionRouteTransferError.routeMissing
        }
        var targetNetwork = targetEngine.network ?? Network(protectionRoutes: [])
        guard targetNetwork.protectionRoutes.count < Self.maximumProtectionRoutesPerEngine else {
            throw ProtectionRouteTransferError.targetFull
        }
        let moved = sourceRoutes.remove(at: position)
        targetNetwork.protectionRoutes.append(moved)
        var sourceNetwork = sourceEngine.network
        sourceNetwork?.protectionRoutes = sourceRoutes
        if sourceRoutes.isEmpty, sourceNetwork?.carriesDNS != true { sourceNetwork = nil }
        var result = self
        result.leases[sourceIndex].engine?.network = sourceNetwork
        result.leases[targetIndex].engine?.network = targetNetwork
        try LeaseJournalCodec.validate(result)
        return result
    }

    static let empty = LeaseJournalSnapshot(
        schemaVersion: currentSchemaVersion,
        mode: .active,
        leases: [],
        tombstones: []
    )
}

/// Strict key sets for the provisional v3 and later structures; older structures keep
/// their established tolerance of unknown keys.
enum JournalKeys {
    private struct AnyKey: CodingKey {
        let stringValue: String
        init?(stringValue: String) { self.stringValue = stringValue }
        var intValue: Int? { nil }
        init?(intValue: Int) { nil }
    }

    static func refuseUnknown(in decoder: any Decoder, allowed: [String]) throws {
        let keys = try decoder.container(keyedBy: AnyKey.self).allKeys.map(\.stringValue)
        guard Set(keys).isSubset(of: Set(allowed)) else { throw LeaseJournalError.invalidContents }
    }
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

/// Why an atomic protection-route transfer was refused. The snapshot it was
/// asked of is unchanged; a result that fails validation throws
/// `LeaseJournalError.invalidContents` instead.
enum ProtectionRouteTransferError: Error, Equatable {
    /// The source and target name the same lease.
    case sameLease
    /// Either lease is absent or has no engine record.
    case engineMissing
    /// The source engine holds no protection route with the key.
    case routeMissing
    /// The target engine already holds the per-engine maximum.
    case targetFull
}

/// The closed set of journal formats a codec call may use. Production uses
/// `production`, selected by the build exactly as before; `v4Prototype` is for
/// offline tests of the resolver records and is never selected by a build.
/// `preM2RouteSlice` models the route-slice helper released before M2
/// (reads up to v3, writes v3) and exists only so compatibility tests can
/// show what an older installed helper does with a newer journal; no build
/// selects it.
enum LeaseJournalFormat: Equatable, Sendable {
    case normal, routeSlice, v4Prototype, preM2RouteSlice

    static var production: LeaseJournalFormat {
        #if ZEOVPN_ROUTE_SLICE
        .routeSlice
        #else
        .normal
        #endif
    }

    var readable: Set<Int> {
        switch self {
        case .normal: [1, 2]
        case .routeSlice: [1, 2, 3, 5, 6]
        case .v4Prototype: [1, 2, 3, 4]
        case .preM2RouteSlice: [1, 2, 3]
        }
    }

    var current: Int {
        switch self {
        case .normal: 2
        case .routeSlice: 5
        case .v4Prototype: 4
        case .preM2RouteSlice: 3
        }
    }

    var allowsResolvers: Bool { self == .v4Prototype || self == .routeSlice }

    /// The version written while any engine carries resolver or guard
    /// records: v6 in a route-slice build. Nil where none may be written.
    var dnsVersion: Int? {
        switch self {
        case .routeSlice: 6
        case .v4Prototype: 4
        case .normal, .preM2RouteSlice: nil
        }
    }
}

enum LeaseJournalCodec {
    private struct VersionProbe: Decodable {
        let schemaVersion: Int
    }

    /// Top-level and lease keys that only schema v2 may carry, the engine key
    /// only schema v3 and later may carry, and the resolver member only
    /// schema v4 may carry.
    private struct VersionTwoKeyProbe: Decodable {
        struct EngineKeys: Decodable {
            let network: AnyPresence?
            /// The resolver member (v4 prototype and v6), present even as null or a wrong type.
            let hasResolvers: Bool
            /// The v6-only guard member, present even as null or a wrong type.
            let hasGuards: Bool
            private enum CodingKeys: String, CodingKey { case network }
            private enum NetworkKeys: String, CodingKey { case resolvers, guards }
            init(from decoder: any Decoder) throws {
                let container = try decoder.container(keyedBy: CodingKeys.self)
                // Presence, even of null or a wrongly typed value.
                network = container.contains(.network) ? AnyPresence() : nil
                let nested = try? container.nestedContainer(keyedBy: NetworkKeys.self, forKey: .network)
                hasResolvers = nested?.contains(.resolvers) ?? false
                hasGuards = nested?.contains(.guards) ?? false
            }
        }
        struct LeaseKeys: Decodable {
            let engine: EngineKeys?
            private enum CodingKeys: String, CodingKey { case engine }
            init(from decoder: any Decoder) throws {
                let container = try decoder.container(keyedBy: CodingKeys.self)
                engine = container.contains(.engine) ? try? container.decode(EngineKeys.self, forKey: .engine) : nil
                hasEngineKey = container.contains(.engine)
            }
            let hasEngineKey: Bool
        }

        let quarantinedIdentities: AnyPresence?
        let leases: [LeaseKeys]
    }

    /// Decodes whatever value a key holds, to record only that it is present.
    private struct AnyPresence: Decodable {
        init() {}
        init(from decoder: any Decoder) throws {}
    }

    /// Writes the current schema version while any engine record exists, and
    /// v2 otherwise; a route-slice build's current version is v5. In a
    /// route-slice build any engine record, even one with no network state,
    /// may stand for an unreaped process or an interface not yet proven
    /// absent, which only this build's recovery guards; keeping it v5 makes a
    /// normal helper (which reads up to v2) and a pre-M2 route-slice helper
    /// (which reads up to v3) refuse the file rather than recover it with
    /// their own rules. With no engine record, and so no cleanup obligation,
    /// the contents are exactly what a v2 helper writes (nil members are
    /// omitted), so restoring a normal helper after a clean route-slice run
    /// needs no extra step. A build that cannot write v3 or later refuses
    /// network state rather than writing a v2 journal its own decoder would
    /// reject.
    /// Resolver records are refused, even in memory, by every format that
    /// cannot write v4.
    static func encode(_ snapshot: LeaseJournalSnapshot, format: LeaseJournalFormat = .production) throws -> Data {
        var current = snapshot
        current.schemaVersion = writtenSchemaVersion(snapshot, format: format)
        guard current.schemaVersion >= 3 || current.leases.allSatisfy({ $0.engine?.network == nil }) else {
            throw LeaseJournalError.invalidContents
        }
        guard format.allowsResolvers || current.leases.allSatisfy({ $0.engine?.network?.resolvers == nil }) else {
            throw LeaseJournalError.invalidContents
        }
        // Guards exist only in v6.
        guard current.schemaVersion == 6 || current.leases.allSatisfy({ $0.engine?.network?.guards == nil }) else {
            throw LeaseJournalError.invalidContents
        }
        // A re-point record exists only in v5 and v6.
        guard current.schemaVersion >= 5 || !carriesChange(current) else { throw LeaseJournalError.invalidContents }
        // The prototype and v6 never write what their own decoder would
        // refuse. Other production encoding keeps its existing behaviour.
        if format == .v4Prototype || current.schemaVersion == 6 { try validate(current) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(current)
    }

    /// v6 (route slice) while any engine, live or exited, still carries a
    /// resolver or guard record, so every reader without the v6 recovery
    /// rules refuses the file. The only way back to v5 or v2 is a snapshot
    /// in which every such record is gone, and a record is dropped only on a
    /// verified outcome (the resolver proven absent or removed by its live
    /// session; the guard proven absent after its delete). An emptied but
    /// present list keeps v6 until the record is cleared.
    static func writtenSchemaVersion(_ snapshot: LeaseJournalSnapshot, format: LeaseJournalFormat = .production) -> Int {
        guard snapshot.leases.contains(where: { $0.engine != nil }) else { return 2 }
        if let dns = format.dnsVersion, format == .routeSlice,
           snapshot.leases.contains(where: { $0.engine?.network?.carriesDNS == true }) {
            return dns
        }
        return format.current
    }

    /// Whether any protection route is `changing` or carries a previous member.
    private static func carriesChange(_ snapshot: LeaseJournalSnapshot) -> Bool {
        snapshot.leases.contains { lease in
            lease.engine?.network?.protectionRoutes.contains { $0.phase == .changing || $0.hasPreviousMembers } ?? false
        }
    }

    /// Decodes a snapshot and validates its contents: canonical identifiers,
    /// bounds, ranges and uniqueness. Unknown keys are ignored, except that a
    /// v1 journal carrying a v2 key is invalid. The schema version is checked
    /// before the body is interpreted, so a future format is refused as such.
    /// A v1 journal is returned as a v2 snapshot.
    static func decode(_ data: Data, format: LeaseJournalFormat = .production) throws -> LeaseJournalSnapshot {
        let decoder = JSONDecoder()
        let probe: VersionProbe
        do {
            probe = try decoder.decode(VersionProbe.self, from: data)
        } catch {
            throw LeaseJournalError.malformed
        }
        guard format.readable.contains(probe.schemaVersion) else {
            throw LeaseJournalError.unsupportedSchemaVersion
        }
        var snapshot: LeaseJournalSnapshot
        let keys: VersionTwoKeyProbe
        do {
            snapshot = try decoder.decode(LeaseJournalSnapshot.self, from: data)
            keys = try decoder.decode(VersionTwoKeyProbe.self, from: data)
        } catch let error as LeaseJournalError {
            // A strict v3 or later structure refused its contents (an unknown key).
            throw error
        } catch {
            throw LeaseJournalError.malformed
        }
        if probe.schemaVersion == 1 {
            guard keys.quarantinedIdentities == nil, keys.leases.allSatisfy({ !$0.hasEngineKey }) else {
                throw LeaseJournalError.invalidContents
            }
        }
        if probe.schemaVersion < 3 {
            guard keys.leases.allSatisfy({ $0.engine?.network == nil }) else { throw LeaseJournalError.invalidContents }
        }
        // Gated by the file's own version, before migration: only the v4
        // prototype and v6 carry resolver records, so neither v3 nor v5 may.
        if probe.schemaVersion != 4 && probe.schemaVersion != 6 {
            guard keys.leases.allSatisfy({ !($0.engine?.hasResolvers ?? false) }) else { throw LeaseJournalError.invalidContents }
        }
        // Only v6 carries guard records.
        if probe.schemaVersion != 6 {
            guard keys.leases.allSatisfy({ !($0.engine?.hasGuards ?? false) }) else { throw LeaseJournalError.invalidContents }
        }
        // Gated by the file's own version, before migration: only v5 and v6
        // may carry a re-point record, so a v3 (or v4 prototype) file may not.
        if probe.schemaVersion != 5 && probe.schemaVersion != 6 {
            guard !carriesChange(snapshot) else { throw LeaseJournalError.invalidContents }
        }
        // A v6 file must carry what only v6 may: otherwise it is not one
        // this build wrote, since v6 is written only while records remain.
        if probe.schemaVersion == 6 {
            guard snapshot.leases.contains(where: { $0.engine?.network?.carriesDNS == true }) else {
                throw LeaseJournalError.invalidContents
            }
        }
        if probe.schemaVersion < format.current {
            snapshot.schemaVersion = format.current
        }
        // Validated under the file's own version (v6 limits a v6 file), then
        // held in memory at the format's current version like every other
        // snapshot: the written version is always chosen again on encode.
        try validate(snapshot)
        if snapshot.schemaVersion == format.dnsVersion, format == .routeSlice { snapshot.schemaVersion = format.current }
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
    /// together, and no interface unit, UID, GID, process ID or
    /// protection-route key shared by two engines. A quarantined UID is in
    /// range, listed once, and held by no engine.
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
        for engine in engines {
            try validateNetwork(engine.network, schemaVersion: snapshot.schemaVersion)
        }
        // Resolver keys share one store namespace: unique across the journal.
        let tokens = engines.flatMap { $0.network?.resolvers ?? [] }.map(\.token)
        guard Set(tokens).count == tokens.count else { throw LeaseJournalError.invalidContents }
        // A guard is one kernel route key: unique across the journal.
        let guardPrefixes = engines.flatMap { $0.network?.guards ?? [] }.map(\.prefix)
        guard Set(guardPrefixes).count == guardPrefixes.count else { throw LeaseJournalError.invalidContents }
        // A kernel route has one owner: protection keys are unique across the journal.
        let keys = engines.flatMap { $0.network?.protectionRoutes ?? [] }.map(\.key)
        guard Set(keys).count == keys.count else { throw LeaseJournalError.invalidContents }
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

    /// Every protection route a host prefix with a same-family gateway, a
    /// scope only on an IPv6 link-local gateway (matching a nonzero interface
    /// when one is set), a nonzero interface, bounded and unique by key; a
    /// `changing` record's previous identity valid by the same rules, and
    /// previous members on no other phase.
    static func validateNetwork(_ network: LeaseJournalSnapshot.Network?, schemaVersion: Int = LeaseJournalSnapshot.currentSchemaVersion) throws {
        if let resolvers = network?.resolvers {
            let maximum = schemaVersion == 6 ? LeaseJournalSnapshot.maximumDNSResolversPerEngine
                : LeaseJournalSnapshot.maximumResolversPerEngine
            guard resolvers.count <= maximum else { throw LeaseJournalError.invalidContents }
            for resolver in resolvers {
                guard ResolverKey(token: resolver.token) != nil, resolver.digest.utf8.count == 64,
                      resolver.digest.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) })
                else { throw LeaseJournalError.invalidContents }
            }
        }
        if let guards = network?.guards {
            guard guards.count <= LeaseJournalSnapshot.maximumGuardsPerEngine else { throw LeaseJournalError.invalidContents }
            for record in guards {
                // A canonical IPv4 /31 on a valid interface index: exactly
                // what `GuardRoute` accepts.
                guard let prefix = IPPrefix(rawValue: record.prefix), prefix.rawValue == record.prefix,
                      GuardRoute(prefix: prefix, loopbackIndex: record.loopbackIndex) != nil
                else { throw LeaseJournalError.invalidContents }
            }
        }
        guard let routes = network?.protectionRoutes else { return }
        guard routes.count <= LeaseJournalSnapshot.maximumProtectionRoutesPerEngine,
              Set(routes.map(\.key)).count == routes.count else { throw LeaseJournalError.invalidContents }
        for route in routes {
            try validateIdentity(route)
            guard route.phase == .changing else {
                guard !route.hasPreviousMembers else { throw LeaseJournalError.invalidContents }
                continue
            }
            // A re-point: both identities valid, the same gateway kind and
            // kernel key (a scoped route keeps its interface), and different.
            guard let previous = route.previous, previous.gatewayKind == route.gatewayKind,
                  !route.scoped || previous.interfaceIndex == route.interfaceIndex,
                  previous != route.settled(.applied)
            else { throw LeaseJournalError.invalidContents }
            try validateIdentity(previous)
        }
    }

    /// One route identity: a canonical host destination, a nonzero
    /// interface, and a next hop consistent with its gateway kind.
    private static func validateIdentity(_ route: LeaseJournalSnapshot.ProtectionRoute) throws {
        guard let destination = IPPrefix(rawValue: route.destination), destination.rawValue == route.destination,
              destination.length == destination.address.bitWidth, route.interfaceIndex != 0,
              route.interfaceIndex <= UInt32(UInt16.max)
        else { throw LeaseJournalError.invalidContents }
        if route.gatewayKind == .link {
            // An on-link interface route: the link index names the outgoing interface.
            guard route.gateway == nil, route.gatewayScope == 0, let index = route.gatewayIndex, index == route.interfaceIndex else {
                throw LeaseJournalError.invalidContents
            }
            return
        }
        guard route.gatewayIndex == nil, let text = route.gateway, let gateway = IPAddressLiteral(rawValue: text),
              gateway.rawValue == text, gateway.family == destination.address.family
        else { throw LeaseJournalError.invalidContents }
        let bytes = gateway.bytes
        let linkLocal = gateway.family == .ipv6 && bytes.count == 16 && bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
        guard linkLocal ? route.gatewayScope != 0 && route.gatewayScope == route.interfaceIndex : route.gatewayScope == 0 else {
            throw LeaseJournalError.invalidContents
        }
    }
}

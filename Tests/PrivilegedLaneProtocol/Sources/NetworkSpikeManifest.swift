import Foundation

public enum NetworkSpikeOwnershipError: Error, Equatable {
    case digest, interface, route, storeSlot, schema, bounds, sequence, baseline, transition, duplicate, targetChanged
}

public struct NetworkSpikeDigest: Codable, Equatable, Hashable, Sendable {
    public let hex: String
    public init(_ hex: String) throws {
        guard hex.utf8.count == 64, hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw NetworkSpikeOwnershipError.digest
        }
        self.hex = hex
    }
    public init(from decoder: any Decoder) throws { try self.init(decoder.singleValueContainer().decode(String.self)) }
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer(); try c.encode(hex)
    }
}

public enum NetworkSpikeInterfaceKind: String, Codable, Sendable { case tunnel, fakeEthernet }
public struct NetworkSpikeInterfaceIdentity: Codable, Equatable, Sendable {
    public let kind: NetworkSpikeInterfaceKind
    public let unit: UInt16
    /// Zero means the interface creation outcome is still unknown.
    public let index: UInt32
    public var name: String { (kind == .tunnel ? "utun" : "feth") + String(unit) }
    /// Accepted tunnel identities match production's unit range: the helper-kill
    /// case records a tunnel the production allocator chose, and older manifests
    /// hold units from the earlier 256...383 window. Ownership is proven by exact
    /// unit and index checks, never by the range.
    public static let tunnelUnits = 256...1_023
    /// The spike's own allocation window, above retained foreign tunnels that
    /// fill the low units (observed contiguous through 462 on 2026-10-30).
    public static let tunnelAllocationUnits = 768...895
    public init(kind: NetworkSpikeInterfaceKind, unit: UInt16, index: UInt32 = 0) throws {
        guard (kind == .tunnel ? Self.tunnelUnits : 4_096...4_223).contains(Int(unit)), index <= 65_535 else {
            throw NetworkSpikeOwnershipError.interface
        }
        self.kind = kind; self.unit = unit; self.index = index
    }
    private enum CodingKeys: String, CodingKey { case kind, unit, index }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(kind: c.decode(NetworkSpikeInterfaceKind.self, forKey: .kind),
            unit: c.decode(UInt16.self, forKey: .unit), index: c.decode(UInt32.self, forKey: .index))
    }
}

public enum NetworkSpikeRoutePrefix: String, Codable, Sendable {
    case firstServer, secondServer, firstNetwork, secondNetwork, lanNetwork, ipv6Server, ipv6Network, ipv6SecondServer
    /// 203.0.113.52/30: the only route to the /31 guard's neighbour (measurement 13 stage 2).
    case neighbourCover
    /// 192.0.2.0/25: a tunnel route more specific than the fixture LAN's /24 (measurement 7b).
    case lanLowerHalf
    /// 192.0.2.128/25: the upper half of a split tunnel prefix (measurement 7c only).
    case lanUpperHalf
    public var destination: String {
        switch self {
        case .firstServer: "198.51.100.53"
        case .secondServer: "203.0.113.53"
        case .firstNetwork: "198.51.100.0"
        case .secondNetwork: "203.0.113.0"
        case .lanNetwork: "192.0.2.0"
        case .ipv6Server: "2001:db8::53"
        case .ipv6Network: "2001:db8::"
        case .ipv6SecondServer: "2001:db8::54"
        case .neighbourCover: "203.0.113.52"
        case .lanLowerHalf: "192.0.2.0"
        case .lanUpperHalf: "192.0.2.128"
        }
    }
    public var prefixLength: UInt8 {
        switch self {
        case .firstServer, .secondServer: 32
        case .firstNetwork, .secondNetwork, .lanNetwork: 24
        case .ipv6Server, .ipv6SecondServer: 128
        case .ipv6Network: 64
        case .neighbourCover: 30
        case .lanLowerHalf, .lanUpperHalf: 25
        }
    }
    public var ipv6: Bool { self == .ipv6Server || self == .ipv6Network || self == .ipv6SecondServer }
    public var nativeID: Int32 {
        switch self {
        case .firstServer: 0; case .secondServer: 1; case .firstNetwork: 2; case .secondNetwork: 3
        case .lanNetwork: 4; case .ipv6Server: 5; case .ipv6Network: 6; case .ipv6SecondServer: 7
        case .neighbourCover: 10
        case .lanLowerHalf: 12
        case .lanUpperHalf: 13
        }
    }
}

/// Whether a tunnel route is unscoped, or scoped to its own tunnel interface
/// (RTF_IFSCOPE with the tunnel's index as the scope). The two are distinct
/// kernel keys for the same prefix.
public enum NetworkSpikeRouteScope: String, Codable, Sendable { case unscoped, interfaceScoped }

/// Closed documentation interface routes only: link gateway is this interface,
/// no gateway or default route can be expressed by the spike manifest. Only
/// the second server's host route may be scoped (measurement 13).
public struct NetworkSpikeRouteIdentity: Codable, Equatable, Sendable {
    public let prefix: NetworkSpikeRoutePrefix
    public let interface: NetworkSpikeInterfaceIdentity
    public let scope: NetworkSpikeRouteScope
    public var flags: UInt32 {
        // RTF_UP | RTF_STATIC | RTF_PROTO1, RTF_HOST for /32 or /128, and RTF_IFSCOPE when scoped.
        0x8801 | ((prefix.prefixLength == 32 || prefix.prefixLength == 128) ? 4 : 0) | (scope == .interfaceScoped ? 0x100_0000 : 0)
    }
    public init(prefix: NetworkSpikeRoutePrefix, interface: NetworkSpikeInterfaceIdentity, scope: NetworkSpikeRouteScope = .unscoped) throws {
        guard interface.kind == .tunnel, interface.index != 0, scope == .unscoped || prefix == .secondServer else {
            throw NetworkSpikeOwnershipError.route
        }
        self.prefix = prefix; self.interface = interface; self.scope = scope
    }
    private enum CodingKeys: String, CodingKey { case prefix, interface, scope }
    /// An absent scope is a record from before scoping: unscoped. A present
    /// scope, including an explicit null, must be one of the known values.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let scope = c.contains(.scope) ? try c.decode(NetworkSpikeRouteScope.self, forKey: .scope) : .unscoped
        try self.init(prefix: c.decode(NetworkSpikeRoutePrefix.self, forKey: .prefix),
            interface: c.decode(NetworkSpikeInterfaceIdentity.self, forKey: .interface), scope: scope)
    }
    /// An unscoped identity encodes exactly as before scoping existed.
    public func encode(to encoder: any Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(prefix, forKey: .prefix); try c.encode(interface, forKey: .interface)
        if scope != .unscoped { try c.encode(scope, forKey: .scope) }
    }
}

public enum NetworkSpikeGuardPrefix: String, Codable, Sendable {
    /// 203.0.113.52/31: the second server and its documentation neighbour.
    case secondServerPair
    /// 203.0.113.53/32: the second server only (measurement 13).
    case secondServerHost
    /// 198.51.100.52/31: the first server and its documentation neighbour (measurement 14).
    case firstServerPair
    public var destination: String {
        switch self {
        case .secondServerPair: "203.0.113.52"
        case .secondServerHost: "203.0.113.53"
        case .firstServerPair: "198.51.100.52"
        }
    }
    /// The destination's four octets, as a route reply carries them.
    public var destinationBytes: [UInt8] {
        switch self {
        case .secondServerPair: [203, 0, 113, 52]
        case .secondServerHost: [203, 0, 113, 53]
        case .firstServerPair: [198, 51, 100, 52]
        }
    }
    public var prefixLength: UInt8 { self == .secondServerHost ? 32 : 31 }
    /// Native target id; admitted only by the dedicated guard writer.
    public var nativeID: Int32 {
        switch self {
        case .secondServerPair: 8
        case .secondServerHost: 9
        case .firstServerPair: 11
        }
    }
    /// The fixture server host prefix this guard covers.
    public var server: NetworkSpikeRoutePrefix { self == .firstServerPair ? .firstServer : .secondServer }
    /// A covering /31 pair guard.
    public var isPair: Bool { self != .secondServerHost }
}

/// A closed, unscoped reject route on the loopback interface. Never an
/// interface resource: lo0 is pinned by index and never created or removed.
public struct NetworkSpikeGuardIdentity: Codable, Equatable, Sendable {
    public let prefix: NetworkSpikeGuardPrefix
    public let loopbackIndex: UInt32
    /// RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT, plus RTF_HOST for the
    /// host guard; never GATEWAY, IFSCOPE or BLACKHOLE.
    public var flags: UInt32 { 0x8809 | (prefix == .secondServerHost ? 4 : 0) }
    /// What the installed route reads back as. XNU adds RTF_PRCLONING to every
    /// IPv4 route without RTF_HOST, RTF_CLONING or RTF_MULTICAST, so the /31
    /// gains it; the host guard's readback is frozen to exactly what it writes.
    public var observedFlags: UInt32 { prefix == .secondServerHost ? flags : flags | 0x10000 }
    public init(prefix: NetworkSpikeGuardPrefix, loopbackIndex: UInt32) throws {
        guard (1...65_535).contains(loopbackIndex) else { throw NetworkSpikeOwnershipError.route }
        self.prefix = prefix; self.loopbackIndex = loopbackIndex
    }
    private enum CodingKeys: String, CodingKey { case prefix, loopbackIndex }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(prefix: c.decode(NetworkSpikeGuardPrefix.self, forKey: .prefix),
            loopbackIndex: c.decode(UInt32.self, forKey: .loopbackIndex))
    }
}

public enum NetworkSpikeStoreEntity: String, Codable, Sendable { case dns = "DNS", ipv4 = "IPv4" }
public struct NetworkSpikeStoreIdentity: Codable, Equatable, Sendable {
    public let slot: UInt8
    public let entity: NetworkSpikeStoreEntity
    public let valueDigest: NetworkSpikeDigest
    public init(slot: UInt8, entity: NetworkSpikeStoreEntity, valueDigest: NetworkSpikeDigest) throws {
        guard slot < 8 else { throw NetworkSpikeOwnershipError.storeSlot }
        self.slot = slot; self.entity = entity; self.valueDigest = valueDigest
    }
    public func key(nonce: NetworkSpikeNonce) -> String {
        Self.servicePrefix + Self.serviceID(nonce: nonce, slot: slot) + "/" + entity.rawValue
    }
    public static func prefix(nonce: NetworkSpikeNonce) -> String {
        servicePrefix + serviceID(nonce: nonce, slot: nil)
    }
    /// The service component of the key for `slot`: what a trusted entry
    /// names as its own service. With no slot, the prefix shared by every slot.
    public static func serviceID(nonce: NetworkSpikeNonce, slot: UInt8?) -> String {
        "io.github.vtmocanu.zeo-vpn-bar.spike." + nonce.label + "." + (slot.map(String.init) ?? "")
    }
    private static let servicePrefix = "State:/Network/Service/"
    private enum CodingKeys: String, CodingKey { case slot, entity, valueDigest }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(slot: c.decode(UInt8.self, forKey: .slot), entity: c.decode(NetworkSpikeStoreEntity.self, forKey: .entity),
            valueDigest: c.decode(NetworkSpikeDigest.self, forKey: .valueDigest))
    }
}

public enum NetworkSpikeResource: Codable, Equatable, Sendable {
    case interface(NetworkSpikeInterfaceIdentity)
    case route(NetworkSpikeRouteIdentity)
    case store(NetworkSpikeStoreIdentity)
    case guardRoute(NetworkSpikeGuardIdentity)

    public func sameTarget(as other: Self) -> Bool {
        switch (self, other) {
        case (.interface(let a), .interface(let b)): a.kind == b.kind && a.unit == b.unit
        case (.route(let a), .route(let b)): a.prefix == b.prefix && a.interface == b.interface && a.scope == b.scope
        case (.store(let a), .store(let b)): a.slot == b.slot && a.entity == b.entity
        // The kernel key is the unscoped prefix, whatever the loopback index.
        case (.guardRoute(let a), .guardRoute(let b)): a.prefix == b.prefix
        default: false
        }
    }
    /// Whether two resources occupy the same kernel key. Stricter than
    /// `sameTarget` for the second server: one unscoped host row whatever the
    /// tunnel, one scoped row per scope index, and the host guard shares the
    /// unscoped row's key. Checked for every new grant; a stored manifest is
    /// validated by `sameTarget` only, so a valid earlier manifest that held
    /// two such routes on different tunnels still decodes for guarded recovery.
    public func sameKernelKey(as other: Self) -> Bool {
        switch (self, other) {
        case (.route(let a), .route(let b)) where a.prefix == .secondServer && b.prefix == .secondServer:
            switch (a.scope, b.scope) {
            case (.unscoped, .unscoped): return true
            case (.interfaceScoped, .interfaceScoped): return a.interface.index == b.interface.index
            default: return false
            }
        case (.guardRoute(let g), .route(let r)), (.route(let r), .guardRoute(let g)):
            return g.prefix == .secondServerHost && r.prefix == .secondServer && r.scope == .unscoped
        default: return sameTarget(as: other)
        }
    }
    var cleanupOrder: Int {
        switch self { case .store: 0; case .route: 1; case .interface: 2; case .guardRoute: 3 }
    }
    var appliedIdentityKnown: Bool {
        if case .interface(let value) = self { return value.index != 0 }
        return true
    }
}

public struct NetworkSpikeBaseline: Codable, Equatable, Sendable {
    public let markedRoutes: NetworkSpikeDigest
    public let defaultRoutes: NetworkSpikeDigest
    public let primaryIdentity: NetworkSpikeDigest
    public let physicalInterfaces: NetworkSpikeDigest
    public let resolverConfiguration: NetworkSpikeDigest
    public let ownedStoreKeyCount: UInt32
    public init(markedRoutes: NetworkSpikeDigest, defaultRoutes: NetworkSpikeDigest, primaryIdentity: NetworkSpikeDigest,
                physicalInterfaces: NetworkSpikeDigest, ownedStoreKeyCount: UInt32, resolverConfiguration: NetworkSpikeDigest? = nil) throws {
        guard ownedStoreKeyCount <= 128 else { throw NetworkSpikeOwnershipError.bounds }
        self.markedRoutes = markedRoutes; self.defaultRoutes = defaultRoutes; self.primaryIdentity = primaryIdentity
        self.resolverConfiguration = resolverConfiguration ?? primaryIdentity
        self.physicalInterfaces = physicalInterfaces; self.ownedStoreKeyCount = ownedStoreKeyCount
    }
    private enum CodingKeys: String, CodingKey { case markedRoutes, defaultRoutes, primaryIdentity, physicalInterfaces, ownedStoreKeyCount, resolverConfiguration }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(markedRoutes: c.decode(NetworkSpikeDigest.self, forKey: .markedRoutes),
            defaultRoutes: c.decode(NetworkSpikeDigest.self, forKey: .defaultRoutes),
            primaryIdentity: c.decode(NetworkSpikeDigest.self, forKey: .primaryIdentity),
            physicalInterfaces: c.decode(NetworkSpikeDigest.self, forKey: .physicalInterfaces),
            ownedStoreKeyCount: c.decode(UInt32.self, forKey: .ownedStoreKeyCount),
            resolverConfiguration: c.decode(NetworkSpikeDigest.self, forKey: .resolverConfiguration))
    }
}

public enum NetworkSpikeMutationPhase: String, Codable, Sendable { case intent, applied, removalIntent, removed, superseded }
public struct NetworkSpikeManifestEntry: Codable, Equatable, Sendable {
    public let sequence: UInt32
    public let resource: NetworkSpikeResource
    public let phase: NetworkSpikeMutationPhase
    public let supersedes: UInt32?
    init(sequence: UInt32, resource: NetworkSpikeResource, phase: NetworkSpikeMutationPhase, supersedes: UInt32? = nil) {
        self.sequence = sequence; self.resource = resource; self.phase = phase; self.supersedes = supersedes
    }
}

public struct NetworkSpikeManifest: Codable, Equatable, Sendable {
    public static let maximumBytes = 65_536
    public static let maximumEntries = 128
    public let schemaVersion: Int
    public let nonce: NetworkSpikeNonce
    public let baseline: NetworkSpikeBaseline
    public let entries: [NetworkSpikeManifestEntry]

    public init(nonce: NetworkSpikeNonce, baseline: NetworkSpikeBaseline, entries: [NetworkSpikeManifestEntry] = []) throws {
        guard entries.count <= Self.maximumEntries else { throw NetworkSpikeOwnershipError.bounds }
        for (offset, entry) in entries.enumerated() {
            guard entry.sequence == UInt32(offset + 1) else { throw NetworkSpikeOwnershipError.sequence }
            guard (entry.phase != .applied && entry.phase != .removalIntent) || entry.resource.appliedIdentityKnown else {
                throw NetworkSpikeOwnershipError.transition
            }
            if let supersedes = entry.supersedes {
                guard supersedes < entry.sequence, let previous = entries[..<offset].first(where: { $0.sequence == supersedes }),
                      previous.resource.sameTarget(as: entry.resource),
                      previous.phase == .applied || previous.phase == .superseded else { throw NetworkSpikeOwnershipError.transition }
                guard case .store = entry.resource else { throw NetworkSpikeOwnershipError.transition }
            }
            if entry.phase != .removed && entry.phase != .superseded {
                guard !entries[..<offset].contains(where: {
                    $0.phase != .removed && $0.phase != .superseded && $0.sequence != entry.supersedes && $0.resource.sameTarget(as: entry.resource)
                }) else {
                    throw NetworkSpikeOwnershipError.duplicate
                }
            }
        }
        schemaVersion = 1; self.nonce = nonce; self.baseline = baseline; self.entries = entries
    }
    public func encoded() throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(self)
        guard data.count <= Self.maximumBytes else { throw NetworkSpikeOwnershipError.bounds }
        return data
    }
    public static func decode(_ data: Data) throws -> Self {
        guard data.count <= maximumBytes else { throw NetworkSpikeOwnershipError.bounds }
        return try JSONDecoder().decode(Self.self, from: data)
    }
    private enum CodingKeys: String, CodingKey { case schemaVersion, nonce, baseline, entries }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard try c.decode(Int.self, forKey: .schemaVersion) == 1 else { throw NetworkSpikeOwnershipError.schema }
        try self.init(nonce: c.decode(NetworkSpikeNonce.self, forKey: .nonce), baseline: c.decode(NetworkSpikeBaseline.self, forKey: .baseline),
            entries: c.decode([NetworkSpikeManifestEntry].self, forKey: .entries))
    }
}

public enum NetworkSpikeResourceState: String, Codable, Equatable, Sendable { case absent, matches, changed, unavailable }
public enum NetworkSpikeCleanupDecision: Equatable, Sendable {
    case alreadyAbsent, remove, preserveIntent, preserveChanged, preserveUnavailable, preserveTunnelDescriptor
    /// A guard whose DNS publications were not all freshly observed absent.
    case preserveDependency
}

public enum NetworkSpikeCleanupOutcome: String, Codable, Equatable, Sendable {
    case removed, alreadyAbsent, preservedIntent, preservedChanged, preservedUnavailable, preservedTunnelDescriptor
    case removalFailed, persistenceFailed, preservedDependency
}

/// The result of the supervisor's live guard release. Only `released` lets
/// the worker continue; every other result stops the case for cleanup.
public enum NetworkSpikeGuardRelease: String, Codable, Equatable, Sendable {
    case released
    /// A DNS publication the manifest recorded was not observed absent. No intent written.
    case refusedDependency
    /// The guard did not read back exact before the intent. No intent written.
    case refusedState
    /// The dependency or the exact readback failed after the durable intent; nothing deleted.
    case preservedIntent
    /// The delete failed or the guard did not read back absent after it.
    case removalFailed
    /// A durable save failed, before the intent or after the delete.
    case persistenceFailed
}

public struct NetworkSpikeCleanupResult: Equatable, Sendable {
    public let sequence: UInt32
    public let outcome: NetworkSpikeCleanupOutcome
}

public enum NetworkSpikeCleanup {
    public static func decision(entry: NetworkSpikeManifestEntry, state: NetworkSpikeResourceState) -> NetworkSpikeCleanupDecision {
        if state == .absent { return .alreadyAbsent }
        if state == .unavailable { return .preserveUnavailable }
        if entry.phase != .applied { return .preserveIntent }
        if state == .changed { return .preserveChanged }
        if case .interface(let value) = entry.resource, value.kind == .tunnel { return .preserveTunnelDescriptor }
        return .remove
    }
    /// A guard may be removed only when every DNS publication the manifest
    /// ever recorded is freshly observed absent. Cleanup continues past
    /// failed entries, so ordering alone cannot provide this.
    public static func guardReleasable(_ manifest: NetworkSpikeManifest, observe: (NetworkSpikeResource) -> NetworkSpikeResourceState) -> Bool {
        manifest.entries.allSatisfy { entry in
            guard case .store = entry.resource else { return true }
            return observe(entry.resource) == .absent
        }
    }
    public static func orderedEntries(_ manifest: NetworkSpikeManifest) -> [NetworkSpikeManifestEntry] {
        manifest.entries.filter { entry in
            entry.phase != .removed && entry.phase != .superseded && !manifest.entries.contains(where: { $0.supersedes == entry.sequence })
        }.sorted {
            if $0.resource.cleanupOrder != $1.resource.cleanupOrder { return $0.resource.cleanupOrder < $1.resource.cleanupOrder }
            return $0.sequence > $1.sequence
        }
    }
}

/// The save closure must finish durable persistence before a mutation grant
/// is returned. Failed persistence leaves the in-memory ledger unchanged.
public struct NetworkSpikeMutationLedger {
    public private(set) var manifest: NetworkSpikeManifest
    public init(_ manifest: NetworkSpikeManifest) { self.manifest = manifest }

    public mutating func prepare(_ resource: NetworkSpikeResource, save: (NetworkSpikeManifest) throws -> Void) throws -> UInt32 {
        guard manifest.baseline.ownedStoreKeyCount == 0 else { throw NetworkSpikeOwnershipError.baseline }
        // A new grant never shares a kernel key with any entry not yet removed.
        guard !manifest.entries.contains(where: { $0.phase != .removed && $0.phase != .superseded && $0.resource.sameKernelKey(as: resource) }) else {
            throw NetworkSpikeOwnershipError.duplicate
        }
        let sequence = UInt32(manifest.entries.count + 1)
        let entry = NetworkSpikeManifestEntry(sequence: sequence, resource: resource, phase: .intent)
        let next = try NetworkSpikeManifest(nonce: manifest.nonce, baseline: manifest.baseline, entries: manifest.entries + [entry])
        try save(next)
        manifest = next
        return sequence
    }

    public mutating func applied(sequence: UInt32, resource: NetworkSpikeResource, save: (NetworkSpikeManifest) throws -> Void) throws {
        guard let entry = manifest.entries.first(where: { $0.sequence == sequence }), entry.phase == .intent else {
            throw NetworkSpikeOwnershipError.transition
        }
        guard entry.resource.sameTarget(as: resource), resource.appliedIdentityKnown else { throw NetworkSpikeOwnershipError.targetChanged }
        // Only interface creation discovers an index. A route/value digest
        // cannot change between the durable intent and the acknowledged write.
        if case .interface = resource {} else if entry.resource != resource { throw NetworkSpikeOwnershipError.targetChanged }
        try replace(sequence: sequence, resource: resource, phase: .applied, save: save)
    }

    public mutating func prepareReplacement(previous: UInt32, resource: NetworkSpikeResource,
                                           save: (NetworkSpikeManifest) throws -> Void) throws -> UInt32 {
        guard let original = manifest.entries.first(where: { $0.sequence == previous }), original.phase == .applied,
              original.resource.sameTarget(as: resource), case .store = resource else { throw NetworkSpikeOwnershipError.transition }
        let sequence = UInt32(manifest.entries.count + 1)
        let entry = NetworkSpikeManifestEntry(sequence: sequence, resource: resource, phase: .intent, supersedes: previous)
        let next = try NetworkSpikeManifest(nonce: manifest.nonce, baseline: manifest.baseline, entries: manifest.entries + [entry])
        try save(next); manifest = next; return sequence
    }

    /// An interface is still the same created object after address/peer/MTU
    /// configuration. Persist its ownership before each such mutation; it
    /// cannot be re-created, renamed or changed to another index by this path.
    public func authorizeInterfaceConfiguration(sequence: UInt32, resource: NetworkSpikeResource,
                                               save: (NetworkSpikeManifest) throws -> Void) throws {
        guard let entry = manifest.entries.first(where: { $0.sequence == sequence }), entry.phase == .applied,
              entry.resource == resource, case .interface = resource else { throw NetworkSpikeOwnershipError.transition }
        try save(manifest)
    }

    public mutating func removed(sequence: UInt32, state: NetworkSpikeResourceState, save: (NetworkSpikeManifest) throws -> Void) throws {
        guard state == .absent, let entry = manifest.entries.first(where: { $0.sequence == sequence }) else {
            throw NetworkSpikeOwnershipError.transition
        }
        try replace(sequence: sequence, resource: entry.resource, phase: .removed, save: save)
    }

    /// A route the kernel purged with its retired tunnel: the caller has
    /// independently verified the tunnel gone and the route absent. Only an
    /// applied route entry with exactly this identity is settled.
    public mutating func settlePurged(sequence: UInt32, resource: NetworkSpikeResource, save: (NetworkSpikeManifest) throws -> Void) throws {
        guard case .route = resource, let entry = manifest.entries.first(where: { $0.sequence == sequence }),
              entry.phase == .applied, entry.resource == resource else { throw NetworkSpikeOwnershipError.transition }
        try replace(sequence: sequence, resource: resource, phase: .removed, save: save)
    }

    /// A granted route add the kernel refused (measurement 7b): the caller has
    /// independently verified that no owned row exists. Only a route intent
    /// with exactly this identity is settled.
    public mutating func notApplied(sequence: UInt32, resource: NetworkSpikeResource, save: (NetworkSpikeManifest) throws -> Void) throws {
        guard case .route = resource, let entry = manifest.entries.first(where: { $0.sequence == sequence }),
              entry.phase == .intent, entry.resource == resource else { throw NetworkSpikeOwnershipError.transition }
        try replace(sequence: sequence, resource: resource, phase: .removed, save: save)
    }

    public mutating func prepareRemoval(sequence: UInt32, save: (NetworkSpikeManifest) throws -> Void) throws {
        guard let entry = manifest.entries.first(where: { $0.sequence == sequence }), entry.phase == .applied else {
            throw NetworkSpikeOwnershipError.transition
        }
        try replace(sequence: sequence, resource: entry.resource, phase: .removalIntent, save: save)
    }

    /// Measurement 13 stage 2: the supervisor's own release of the /31 guard
    /// while the worker is alive, under the cleanup rules. The entry must be
    /// the exact applied pair guard. The DNS dependency must hold before the
    /// durable removal intent and again immediately before the delete, the
    /// guard must read back exact before the delete and absent after it, and
    /// only a durable `removed` releases it. Every other result leaves the
    /// entry (applied, or at its durable intent) for guarded cleanup.
    public mutating func releaseGuard(
        sequence: UInt32, resource: NetworkSpikeResource,
        observe: (NetworkSpikeResource) -> NetworkSpikeResourceState,
        remove: (NetworkSpikeResource) -> Bool,
        save: (NetworkSpikeManifest) throws -> Void
    ) throws -> NetworkSpikeGuardRelease {
        // Live release stays the measurement 13 neighbour case's authority only;
        // every other guard, the first server's pair included, leaves through cleanup.
        guard case .guardRoute(let identity) = resource, identity.prefix == .secondServerPair,
              let entry = manifest.entries.first(where: { $0.sequence == sequence }), entry.phase == .applied,
              entry.resource == resource else { throw NetworkSpikeOwnershipError.transition }
        guard NetworkSpikeCleanup.guardReleasable(manifest, observe: observe) else { return .refusedDependency }
        guard observe(resource) == .matches else { return .refusedState }
        do { try prepareRemoval(sequence: sequence, save: save) } catch { return .persistenceFailed }
        guard NetworkSpikeCleanup.guardReleasable(manifest, observe: observe), observe(resource) == .matches else { return .preservedIntent }
        guard remove(resource), observe(resource) == .absent else { return .removalFailed }
        do { try removed(sequence: sequence, state: .absent, save: save) } catch { return .persistenceFailed }
        return .released
    }

    /// Call only after the worker is reaped. Observation failure is never
    /// absence. Every deletion is preceded by durable removal intent; an
    /// interrupted delete cannot authorize removal of a later replacement.
    public mutating func cleanup(
        observe: (NetworkSpikeResource) -> NetworkSpikeResourceState,
        remove: (NetworkSpikeResource) -> Bool,
        save: (NetworkSpikeManifest) throws -> Void
    ) -> [NetworkSpikeCleanupResult] {
        var results: [NetworkSpikeCleanupResult] = []
        for entry in NetworkSpikeCleanup.orderedEntries(manifest) {
            var decision = NetworkSpikeCleanup.decision(entry: entry, state: observe(entry.resource))
            if decision == .remove, case .guardRoute = entry.resource,
               !NetworkSpikeCleanup.guardReleasable(manifest, observe: observe) { decision = .preserveDependency }
            let outcome: NetworkSpikeCleanupOutcome
            switch decision {
            case .alreadyAbsent:
                do { try removed(sequence: entry.sequence, state: .absent, save: save); outcome = .alreadyAbsent }
                catch { outcome = .persistenceFailed }
            case .remove:
                do {
                    try prepareRemoval(sequence: entry.sequence, save: save)
                    // A guard's dependency is rechecked after the durable intent and
                    // immediately before its delete. This is a sequential observation,
                    // not an atomic check against concurrent foreign writers.
                    if case .guardRoute = entry.resource, !NetworkSpikeCleanup.guardReleasable(manifest, observe: observe) {
                        outcome = .preservedDependency
                    } else if observe(entry.resource) == .matches, remove(entry.resource), observe(entry.resource) == .absent {
                        try removed(sequence: entry.sequence, state: .absent, save: save)
                        outcome = .removed
                    } else { outcome = .removalFailed }
                } catch { outcome = .persistenceFailed }
            case .preserveIntent: outcome = .preservedIntent
            case .preserveChanged: outcome = .preservedChanged
            case .preserveUnavailable: outcome = .preservedUnavailable
            case .preserveTunnelDescriptor: outcome = .preservedTunnelDescriptor
            case .preserveDependency: outcome = .preservedDependency
            }
            results.append(NetworkSpikeCleanupResult(sequence: entry.sequence, outcome: outcome))
        }
        return results
    }

    private mutating func replace(sequence: UInt32, resource: NetworkSpikeResource, phase: NetworkSpikeMutationPhase,
                                  save: (NetworkSpikeManifest) throws -> Void) throws {
        let replacing = manifest.entries.first(where: { $0.sequence == sequence })?.supersedes
        let entries = manifest.entries.map { entry in
            if entry.sequence == sequence {
                return NetworkSpikeManifestEntry(sequence: sequence, resource: resource, phase: phase, supersedes: entry.supersedes)
            }
            if (phase == .applied || phase == .removed), entry.sequence == replacing {
                return NetworkSpikeManifestEntry(sequence: entry.sequence, resource: entry.resource, phase: .superseded, supersedes: entry.supersedes)
            }
            return entry
        }
        let next = try NetworkSpikeManifest(nonce: manifest.nonce, baseline: manifest.baseline, entries: entries)
        try save(next)
        manifest = next
    }
}

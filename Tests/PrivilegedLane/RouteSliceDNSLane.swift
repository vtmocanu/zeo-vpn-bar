#if DEBUG
import Darwin
@testable import FixtureDNSActivationStore
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
import SystemConfiguration
import VPNCore
@testable import ZeoVPNHelperCore

/// Slot A's scoped-DNS tuple as the lane gateway pushes it (PRD #4 M3 D3c):
/// one documentation server inside the pushed `/24`, one `.test` domain,
/// and the server's `/31` partner, which nothing on a lane host uses.
enum RootDNSFixture {
    static let server = "192.0.2.53"
    static let partner = "192.0.2.52"
    static let domain = "a.fixture.test"
    static let include = "192.0.2.0/24"
    static let guardPrefix = "192.0.2.52/31"
    /// How long the record authorizes publication; a case takes minutes.
    static let window: Duration = .seconds(15 * 60)
}

enum RootDNSFailure: String, Error {
    case activation, baseline, store, notConfigured, publication, keyMismatch, guardMismatch, removal, notFailed, reverted,
         reAdded, tunnelLost, released, keyKept, prefixKeys, recordsMissing, recovery, residue, stale,
         hostRoute, proposal, pathNotRestored, wrongReason, noSleep, mixedAfterWake, notEnded,
         gatewayRouteUsed, ownRouteMissing
}

/// Names the failing D3c check before throwing it.
func rootDNSFailure(_ failure: RootDNSFailure) -> RootDNSFailure {
    report("dns-step", "fail", failure.rawValue)
    return failure
}

/// The lane's own fixture activation record in the journey's private helper
/// store: the broker's writer, lock and ownership-checked withdrawal, with
/// this lane process (root) as the owner, which outlives every helper a case
/// starts or kills. One entry: slot A's tuple for agent profile 1 at the
/// gateway the journey started.
///
/// The caller keeps the handle from `acquire` before `activate` publishes
/// anything, so a record left after a failed activation is always withdrawn
/// by the caller's cleanup, and a refused withdrawal keeps the run's files.
final class RootDNSActivation {
    let store: FixtureDNSStore
    /// Off only in the lane self-test, whose output carries one result.
    private let reports: Bool

    private init(store: FixtureDNSStore, reports: Bool) { self.store = store; self.reports = reports }

    private func failure(_ failure: RootDNSFailure) -> RootDNSFailure { reports ? rootDNSFailure(failure) : failure }

    /// Takes the fixture directory's lock in the helper store at `storePath`.
    static func acquire(storePath: String, expectedOwner: uid_t = 0, reports: Bool = true) throws -> RootDNSActivation {
        do {
            return RootDNSActivation(store: try FixtureDNSStore.acquire(rootPath: storePath, expectedOwner: expectedOwner), reports: reports)
        } catch { throw reports ? rootDNSFailure(.activation) : RootDNSFailure.activation }
    }

    /// Writes the record. On a failure the record may already be in place;
    /// it stays this handle's until `withdraw` verifies it gone.
    func activate(host: String, port: UInt16, pin: String) throws {
        // A fresh store: any record already in place is not this run's.
        guard case .absent = store.read(), let profile = AuthAgentSetup.profiles[1],
              let owner = FixtureDNSActivation.Owner.currentProcess(runID: UUID()) else { throw failure(.activation) }
        let entry = FixtureDNSEntryInput(profileID: profile.id.rawValue, host: host, port: Int(port), serverPin: pin,
            servers: [RootDNSFixture.server], domains: [RootDNSFixture.domain], unusedPartners: [RootDNSFixture.partner])
        do { try store.activate(entries: [entry], owner: owner, window: RootDNSFixture.window, now: Int64(time(nil))) }
        catch { throw failure(.activation) }
    }

    /// Withdraws the record if this session still holds it, then drops the
    /// lock. Idempotent. A refused withdrawal keeps the lock, records what
    /// the record file showed (a fixed label, never its bytes) and throws.
    func withdraw() throws {
        if store.holdsRecord {
            do { try store.withdraw() } catch {
                let file: String
                switch store.read() {
                case .absent: file = "record-absent"
                case .bytes: file = "record-present-unverified"
                case .refused: file = "record-refused"
                }
                if reports { report("dns-activation-withdrawal", "fail", file) }
                throw failure(.activation)
            }
        }
        store.release()
    }

    /// Offline control: an activation that fails after the rename leaves the
    /// record held by the caller's handle; when the record is then replaced,
    /// the withdrawal is refused and the file stays in place.
    static func selfTest() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-lane-dns-\(UUID())")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)])
        defer { try? FileManager.default.removeItem(at: directory) }
        struct Injected: Error {}
        var address = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else { throw GuardFailure.executableUnsafe }
        let host = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        let pin = ServerPin.prefix + Data(repeating: 0, count: 32).base64EncodedString()
        let activation = try acquire(storePath: directory.path, expectedOwner: getuid(), reports: false)
        defer { activation.store.release() }
        activation.store.hooks.afterRename = { throw Injected() }
        do { try activation.activate(host: host, port: 443, pin: pin); throw GuardFailure.executableUnsafe }
        catch RootDNSFailure.activation {}
        let record = directory.appendingPathComponent(FixtureDNSStore.directoryName).appendingPathComponent(FixtureDNSStore.recordName)
        guard activation.store.holdsRecord, FileManager.default.fileExists(atPath: record.path) else { throw GuardFailure.executableUnsafe }
        // Another record in its place: the withdrawal must refuse and keep it.
        let replacement = record.deletingLastPathComponent().appendingPathComponent("replacement")
        try Data("{}".utf8).write(to: replacement)
        guard rename(replacement.path, record.path) == 0 else { throw GuardFailure.executableUnsafe }
        do { try activation.withdraw(); throw GuardFailure.executableUnsafe } catch RootDNSFailure.activation {}
        guard activation.store.holdsRecord, (try? Data(contentsOf: record)) == Data("{}".utf8) else {
            throw GuardFailure.executableUnsafe
        }
    }
}

/// What the helper journaled for the case's one publication.
struct RootDNSPublication: Equatable {
    let token: String
    let digest: String
    let guardRoute: GuardRoute
    var key: String { ResolverKey.prefix + token + ResolverKey.suffix }
}

/// Dynamic-store, kernel, rendering and journal evidence for the D3c cases.
/// The lane's own store session reads; it removes only the one key a
/// publication names, after re-reading it.
final class RootDNSEvidence {
    private let store: SCDynamicStore

    init() throws {
        guard let store = SCDynamicStoreCreate(nil, "io.github.vtmocanu.zeo-vpn-bar.lane-dns" as CFString, nil, nil) else {
            throw rootDNSFailure(.store)
        }
        self.store = store
    }

    static var expectedEntry: ResolverEntry {
        // Fixed, valid literals: the initializer cannot refuse them.
        try! ResolverEntry(servers: [IPAddressLiteral(rawValue: RootDNSFixture.server)!],
                           matchDomains: [DNSDomain(rawValue: RootDNSFixture.domain)!], interfaceName: nil)
    }
    static var guardPrefix: IPPrefix { IPPrefix(rawValue: RootDNSFixture.guardPrefix)! }
    static var includePrefix: IPPrefix { IPPrefix(rawValue: RootDNSFixture.include)! }
    static var ownRoute: IPPrefix { IPPrefix(rawValue: AuthAgentSetup.ownRoute)! }

    /// Every key under the helper prefix, raw: one that does not parse as a
    /// helper key still counts.
    func helperKeys() throws -> [String] {
        let pattern = NSRegularExpression.escapedPattern(for: ResolverKey.prefix) + ".*"
        guard let listed = SCDynamicStoreCopyKeyList(store, pattern as CFString) as? [String] else { throw rootDNSFailure(.store) }
        return listed.sorted()
    }

    /// The key's full value; nil when absent.
    func value(_ key: String) throws -> [String: Any]? {
        guard let value = SCDynamicStoreCopyValue(store, key as CFString) else {
            if SCError() == kSCStatusNoKey { return nil }
            throw rootDNSFailure(.store)
        }
        guard let dictionary = value as? [String: Any] else { throw rootDNSFailure(.keyMismatch) }
        return dictionary
    }

    /// The store holds exactly the publication's key, and its full value is
    /// the exact entry the helper writes, with the journaled digest.
    func requireOnlyKey(_ publication: RootDNSPublication) throws {
        guard try helperKeys() == [publication.key], let value = try value(publication.key),
              let entry = ResolverEntry(storeValue: value), entry == Self.expectedEntry, entry.digest == publication.digest,
              Set(value.keys) == ["ServerAddresses", "SupplementalMatchDomains", "SupplementalMatchOrders"] else {
            throw rootDNSFailure(.keyMismatch)
        }
    }

    /// Re-reads the key right before removing it; nothing else is touched.
    func removeOnly(_ publication: RootDNSPublication) throws {
        try requireOnlyKey(publication)
        guard SCDynamicStoreRemoveValue(store, publication.key as CFString) else { throw rootDNSFailure(.removal) }
        guard try value(publication.key) == nil else { throw rootDNSFailure(.removal) }
    }

    static func guardObservation(_ route: GuardRoute) throws -> ProtectionRouteObservation {
        guard let observed = GuardRouteMatcher.observe(route, in: try RootRouteSliceEvidence.routes()) else {
            throw rootDNSFailure(.guardMismatch)
        }
        return observed
    }

    /// Every IPv4 row for the guard `/31`, the include or the profile's own
    /// route, whatever its owner.
    static func fixtureRows(_ routes: [KernelRoute]) -> [KernelRoute] {
        routes.filter { [guardPrefix, includePrefix, ownRoute].contains($0.prefix) }
    }

    /// Exactly one row for the include: the slice's tunnel route on the utun.
    static func requireTunnelRoute(_ interface: String) throws {
        let index = if_nametoindex(interface)
        guard index != 0 else { throw rootDNSFailure(.tunnelLost) }
        let rows = try RootRouteSliceEvidence.routes().filter { $0.prefix == includePrefix }
        guard rows.count == 1, RootRouteSliceEvidence.tunnelRoute(includePrefix, index: index, in: rows) == .matching else {
            throw rootDNSFailure(.tunnelLost)
        }
    }

    /// The gateway's route is not used: exactly one row for the profile's own
    /// route, on the utun, and none for the gateway's, on any interface.
    static func requireOwnRouteAlone(_ interface: String) throws {
        let index = if_nametoindex(interface)
        guard index != 0 else { throw rootDNSFailure(.tunnelLost) }
        let rows = try RootRouteSliceEvidence.routes()
        guard !rows.contains(where: { $0.prefix == includePrefix }) else { throw rootDNSFailure(.gatewayRouteUsed) }
        let own = rows.filter { $0.prefix == ownRoute }
        guard own.count == 1, RootRouteSliceEvidence.tunnelRoute(ownRoute, index: index, in: own) == .matching else {
            throw rootDNSFailure(.ownRouteMissing)
        }
    }

    /// Whether no rendered resolver names a fixture domain or server, the
    /// gateway's or the profile's own; nil when the rendering could not be
    /// read. Whoever makes the reader also proves that no child of it is left.
    static func renderingClean(_ reader: ResolverRenderingReader) -> Bool? {
        guard case .success(let dump) = reader.read(until: .now.advanced(by: .seconds(10))) else { return nil }
        return renderingClean(dump)
    }

    static func renderingClean(_ dump: ResolverDump) -> Bool {
        !names(dump, RootDNSFixture.domain, or: RootDNSFixture.server) && !names(dump, AuthAgentSetup.ownName, or: AuthAgentSetup.ownServer)
    }

    /// Whether a resolver, in any section, is for `domain` or asks `server`.
    static func names(_ dump: ResolverDump, _ domain: String, or server: String) -> Bool {
        dump.resolvers.contains { resolver in
            var name = resolver.domain?.lowercased() ?? ""
            if name.hasSuffix(".") { name.removeLast() }
            return name == domain || resolver.nameservers.contains(.ipv4(server))
        }
    }

    /// No rendered resolver within `window`: the rendering may trail the
    /// store briefly, so a clean read inside the window counts. One reader
    /// serves the whole wait, and a child of it that stays is a residue too.
    static func requireNoRendering(within window: Duration = .seconds(10)) throws {
        let reader = ResolverRenderingReader.production(), deadline = ContinuousClock.now.advanced(by: window)
        var isClean = renderingClean(reader) == true
        while !isClean, ContinuousClock.now < deadline {
            Thread.sleep(forTimeInterval: 0.25)
            isClean = renderingClean(reader) == true
        }
        let isReaped = reap(reader)
        guard isClean, isReaped else { throw rootDNSFailure(.residue) }
    }

    /// No helper key and no row for the guard, the include or the own route, read once;
    /// then no rendering.
    func requireAbsent(_ failure: RootDNSFailure) throws {
        guard try helperKeys().isEmpty, Self.fixtureRows(try RootRouteSliceEvidence.routes()).isEmpty else {
            throw rootDNSFailure(failure)
        }
        try Self.requireNoRendering()
    }

    /// One read of the journal for the attempt's publication.
    enum JournalLook: Equatable {
        case unreadable
        /// Readable, with no published resolver record.
        case none
        /// Readable, but what it holds is not this attempt's one publication.
        case mismatched
        case published(RootDNSPublication)
    }

    /// The run's one publication from the v6 journal: one lease whose engine
    /// is this runner and utun, one published resolver with the expected
    /// entry's digest, and one applied guard for the server's `/31`.
    static func journalLook(_ root: String, interface: String, pid: Int32, uid: UInt32) -> JournalLook {
        guard let (written, snapshot) = try? RootRouteSliceEvidence.journal(root) else { return .unreadable }
        return journalLook(written: written, snapshot, interface: interface, pid: pid, uid: uid)
    }
    static func journalLook(written: Int, _ snapshot: LeaseJournalSnapshot, interface: String, pid: Int32, uid: UInt32) -> JournalLook {
        let engines = snapshot.leases.compactMap(\.engine)
        guard engines.contains(where: { $0.network?.resolvers?.contains { $0.phase == .published } ?? false }) else { return .none }
        guard written == 6, snapshot.leases.count == 1, engines.count == 1, let engine = engines.first,
              "utun\(engine.interfaceUnit)" == interface, engine.processID == pid, engine.engineUID == uid,
              snapshot.quarantinedIdentities.isEmpty,
              let resolvers = engine.network?.resolvers, resolvers.count == 1, let resolver = resolvers.first,
              resolver.phase == .published, ResolverKey(token: resolver.token) != nil, resolver.digest == expectedEntry.digest,
              let guards = engine.network?.guards, guards.count == 1, let record = guards.first, record.phase == .applied,
              let prefix = IPPrefix(rawValue: record.prefix), prefix == guardPrefix,
              let route = GuardRoute(prefix: prefix, loopbackIndex: record.loopbackIndex) else { return .mismatched }
        return .published(RootDNSPublication(token: resolver.token, digest: resolver.digest, guardRoute: route))
    }

    /// The same, required.
    static func publication(_ root: String, interface: String, pid: Int32, uid: UInt32) throws -> RootDNSPublication {
        guard case .published(let publication) = journalLook(root, interface: interface, pid: pid, uid: uid) else {
            throw rootDNSFailure(.publication)
        }
        return publication
    }

    /// While up after the drift: the same engine, and no resolver or guard
    /// record left (an empty list or none).
    static func requireReleased(_ root: String, interface: String, pid: Int32, uid: UInt32) throws {
        let (_, snapshot) = try RootRouteSliceEvidence.journal(root)
        let engines = snapshot.leases.compactMap(\.engine)
        guard snapshot.leases.count == 1, engines.count == 1, let engine = engines.first,
              "utun\(engine.interfaceUnit)" == interface, engine.processID == pid, engine.engineUID == uid,
              snapshot.quarantinedIdentities.isEmpty,
              engine.network?.resolvers?.isEmpty ?? true, engine.network?.guards?.isEmpty ?? true else {
            throw rootDNSFailure(.released)
        }
    }

    /// After the helper died, before recovery: the dead engine's v6 records
    /// still name exactly the publication.
    static func requireRetained(_ root: String, _ publication: RootDNSPublication) throws {
        let (written, snapshot) = try RootRouteSliceEvidence.journal(root)
        let engines = snapshot.leases.compactMap(\.engine)
        guard written == 6, engines.count == 1, let network = engines.first?.network,
              network.resolvers == [.init(token: publication.token, digest: publication.digest, phase: .published)],
              network.guards == [.init(prefix: publication.guardRoute.prefix.rawValue,
                                       loopbackIndex: publication.guardRoute.loopbackIndex, phase: .applied)] else {
            throw rootDNSFailure(.recordsMissing)
        }
    }

    /// The baseline every D3c case starts from, and the protected rows it
    /// must leave unchanged.
    func requireBaseline() throws -> [String] {
        let routes = try RootRouteSliceEvidence.routes()
        // Before the rendering, which takes a moment: a key may go meanwhile.
        guard try helperKeys().isEmpty, Self.fixtureRows(routes).isEmpty else { throw rootDNSFailure(.baseline) }
        let reader = ResolverRenderingReader.production()
        let isClean = Self.renderingClean(reader) == true, isReaped = Self.reap(reader)
        guard isClean, isReaped else { throw rootDNSFailure(.baseline) }
        return RootRouteSliceEvidence.protected(routes)
    }
}

/// One read-only look at the case's publication: whether the journaled key
/// reads back, how the system rendered it, which interface the kernel
/// selects for each fixture server, and each expected guard. Closed labels,
/// counts and ages only: another resolver's domain, server, interface name
/// or stored value never appears, since a host's own configuration may be
/// private.
struct RootDNSSnapshot: Equatable {
    enum Readback: String { case matching, different, absent, unreadable }
    enum Selected: String { case tunnel, loopback, other, none, unreadable }

    /// The rendering of the fixture's domain and server.
    enum Rendering: Equatable {
        case unreadable(String)
        case read(Blocks)
    }
    struct Blocks: Equatable {
        /// Ordinary and scoped-query blocks for the fixture domain.
        var ordinary = 0, scoped = 0
        /// Ordinary blocks naming the fixture server under another domain or none.
        var serverElsewhere = 0
        /// How the one ordinary block prints; nil unless there is exactly one.
        var shape: Shape?
    }
    struct Shape: Equatable {
        enum Port: String { case absent = "none", standard = "53", other }
        let serversExact: Bool
        let port: Port
        let interface: Selected
    }

    let readback: Readback
    let rendering: Rendering
    /// In the expected entry's server order.
    let selected: [Selected]
    /// In the expected guards' order; nil when the table could not be read.
    let guards: [ProtectionRouteObservation?]
    /// How long the rendering read took: the helper's polls run the same read.
    let renderingTook: Duration

    static func classify(_ index: UInt32?, tunnel: UInt32, loopback: UInt32) -> Selected {
        guard let index, index != 0 else { return .none }
        if tunnel != 0, index == tunnel { return .tunnel }
        return loopback != 0 && index == loopback ? .loopback : .other
    }

    static func blocks(_ dump: ResolverDump, expected: ResolverEntry, tunnel: UInt32, loopback: UInt32) -> Blocks {
        let domains = Set(expected.matchDomains.map(\.rawValue))
        let servers = expected.servers.map { $0.family == .ipv4 ? ResolverDump.Nameserver.ipv4($0.rawValue) : .ipv6($0.rawValue) }
        func named(_ resolver: ResolverDump.Resolver) -> Bool {
            guard var domain = resolver.domain?.lowercased() else { return false }
            if domain.hasSuffix(".") { domain.removeLast() }
            return domains.contains(domain)
        }
        let ordinary = dump.resolvers.filter { $0.section == .ordinary }
        let matching = ordinary.filter(named)
        var blocks = Blocks(ordinary: matching.count, scoped: dump.resolvers.filter { $0.section == .scoped && named($0) }.count,
                            serverElsewhere: ordinary.filter { !named($0) && $0.nameservers.contains(where: servers.contains) }.count)
        if matching.count == 1, let block = matching.first {
            blocks.shape = Shape(serversExact: block.nameservers == servers,
                                 port: block.port == nil ? .absent : block.port == 53 ? .standard : .other,
                                 interface: classify(block.interface?.index, tunnel: tunnel, loopback: loopback))
        }
        return blocks
    }

    /// A fixed label for a failed rendering read, never the dump's text.
    static func label(_ failure: ResolverRenderingReader.Failure) -> String {
        switch failure {
        case .spawnFailed: "spawnFailed"
        case .timedOut: "timedOut"
        case .oversized: "oversized"
        case .exited: "exited"
        case .childPending: "childPending"
        case .unreadable(let reason):
            switch reason {
            case .empty: "parse-empty"
            case .oversized: "parse-oversized"
            case .invalidUTF8: "parse-invalidUTF8"
            case .truncated: "parse-truncated"
            case .unknownSection: "parse-unknownSection"
            case .unknownKey: "parse-unknownKey"
            case .malformed: "parse-malformed"
            case .repeated: "parse-repeated"
            case .numbering: "parse-numbering"
            case .inconsistentScope: "parse-inconsistentScope"
            }
        }
    }

    var rendered: String {
        let rendering = switch self.rendering {
        case .unreadable(let label): "unreadable-" + label
        case .read(let blocks):
            "ordinary-\(blocks.ordinary)-scoped-\(blocks.scoped)-server-elsewhere-\(blocks.serverElsewhere)"
                + (blocks.shape.map { "-servers-\($0.serversExact ? "exact" : "different")-port-\($0.port.rawValue)-if-index-\($0.interface.rawValue)" } ?? "")
        }
        let guards = self.guards.map { observation in
            switch observation {
            case .matching?: "matching"
            case .absent?: "absent"
            case .foreign?: "foreign"
            case nil: "unreadable"
            }
        }
        return "readback-\(readback.rawValue)-rendering-\(rendering)-rendering-ms-\(RouteSliceStatusRecorder.milliseconds(renderingTook))"
            + "-server-interface-\(selected.map(\.rawValue).joined(separator: "+"))-guard-\(guards.joined(separator: "+"))"
    }
}

/// Snapshots of one publication while the helper holds it, before its
/// readiness deadline withdraws it (M3 D3c). The first is taken when the
/// lane first reads the attempt's published record in the journal, the rest
/// at fixed ages from then: at most `ages.count` in all. The helper added
/// the key before it committed that record, so the key is older than an age
/// says, by an unmeasured amount. Each snapshot is pinned to the attempt's
/// publication by a journal read before it and one after it.
struct RootDNSSnapshotSeries {
    /// Counted from the first journal sighting, while the lifecycle's 10 s
    /// readiness deadline counts from the add: a late look may miss the
    /// publication, and its `journal-after` says whether it did.
    static let ages: [Duration] = [.zero, .milliseconds(1_500), .seconds(4), .seconds(8)]

    private(set) var publication: RootDNSPublication?
    private var firstSeen: ContinuousClock.Instant?
    private var taken = 0
    private var reads = (none: 0, unreadable: 0, mismatched: 0)
    private var looks: [String] = []

    /// The journal reads that showed no publication of the attempt, then
    /// every snapshot.
    var lines: [String] {
        ["publication-\(publication == nil ? "never-seen" : "seen")-journal-reads-without-\(reads.none)"
            + "-unreadable-\(reads.unreadable)-mismatched-\(reads.mismatched)"] + looks
    }

    /// The publication to look at now, if a snapshot is due.
    mutating func due(_ journal: RootDNSEvidence.JournalLook, at now: ContinuousClock.Instant)
        -> (publication: RootDNSPublication, age: Duration)? {
        let current: RootDNSPublication
        switch journal {
        case .none: reads.none += 1; return nil
        case .unreadable: reads.unreadable += 1; return nil
        case .mismatched: reads.mismatched += 1; return nil
        case .published(let found): current = found
        }
        if publication == nil { publication = current; firstSeen = now }
        guard let firstSeen, current == publication, taken < Self.ages.count else { return nil }
        let age = firstSeen.duration(to: now)
        guard age >= Self.ages[taken] else { return nil }
        // An age that passed while an earlier look ran is skipped, not bunched.
        while taken < Self.ages.count, age >= Self.ages[taken] { taken += 1 }
        return (current, age)
    }

    /// `after` is the journal read once the snapshot ended.
    mutating func add(_ snapshot: RootDNSSnapshot, age: Duration, after: RootDNSEvidence.JournalLook) {
        let held = switch after {
        case .published(let current): current == publication ? "held" : "replaced"
        case .none: "withdrawn"
        case .mismatched: "mismatched"
        case .unreadable: "unreadable"
        }
        looks.append("in-publication-since-first-seen-ms-\(RouteSliceStatusRecorder.milliseconds(age))-journal-after-\(held)-" + snapshot.rendered)
    }

    /// Offline controls for the lane self-test.
    static func selfTest() throws {
        func require(_ holds: Bool) throws { guard holds else { throw GuardFailure.executableUnsafe } }
        let entry = RootDNSEvidence.expectedEntry
        func dump(_ blocks: [String], scoped: String? = nil) throws -> ResolverDump {
            let primary = "  nameserver[0] : 198.51.100.1\n  flags    : Request A records\n  reach    : 0x00000002 (Reachable)\n"
            let text = "DNS configuration\n\n" + ([primary] + blocks).enumerated().map { "resolver #\($0.offset + 1)\n" + $0.element }
                .joined(separator: "\n") + (scoped.map { "\nDNS configuration (for scoped queries)\n\nresolver #1\n" + $0 } ?? "")
            guard case .success(let dump) = ResolverDump.parse(Array(text.utf8)) else { throw GuardFailure.executableUnsafe }
            return dump
        }
        func block(_ domain: String, _ server: String, extra: String = "", flags: String = "Supplemental") -> String {
            "  domain   : \(domain)\n  nameserver[0] : \(server)\n" + extra
                + "  flags    : \(flags), Request A records\n  reach    : 0x00000002 (Reachable)\n"
        }
        func read(_ dump: ResolverDump) -> RootDNSSnapshot.Blocks { RootDNSSnapshot.blocks(dump, expected: entry, tunnel: 21, loopback: 1) }
        let ours = block(RootDNSFixture.domain, RootDNSFixture.server)
        try require(read(try dump([ours])) == .init(ordinary: 1, shape: .init(serversExact: true, port: .absent, interface: .none)))
        try require(read(try dump([])) == .init())
        try require(read(try dump([ours, ours])) == .init(ordinary: 2))
        try require(read(try dump([block("other.test", RootDNSFixture.server)])) == .init(serverElsewhere: 1))
        try require(read(try dump([block(RootDNSFixture.domain + ".", "198.51.100.9",
                                         extra: "  if_index : 21 (utun9)\n  port     : 5353\n")]))
                    == .init(ordinary: 1, shape: .init(serversExact: false, port: .other, interface: .tunnel)))
        try require(read(try dump([], scoped: block(RootDNSFixture.domain, RootDNSFixture.server, extra: "  if_index : 4 (en0)\n", flags: "Scoped")))
                    == .init(scoped: 1))
        try require(RootDNSSnapshot.classify(nil, tunnel: 21, loopback: 1) == .none && RootDNSSnapshot.classify(0, tunnel: 0, loopback: 0) == .none
                    && RootDNSSnapshot.classify(1, tunnel: 21, loopback: 1) == .loopback && RootDNSSnapshot.classify(4, tunnel: 21, loopback: 1) == .other)
        // A foreign block's names never reach the rendered line.
        let snapshot = RootDNSSnapshot(readback: .matching, rendering: .read(read(try dump([ours, block("private.example", "198.51.100.77")]))),
                                       selected: [.other], guards: [.matching, nil], renderingTook: .milliseconds(12))
        try require(snapshot.rendered == "readback-matching-rendering-ordinary-1-scoped-0-server-elsewhere-0-servers-exact-port-none-if-index-none"
                    + "-rendering-ms-12-server-interface-other-guard-matching+unreadable")
        let failed = RootDNSSnapshot(readback: .absent, rendering: .unreadable(RootDNSSnapshot.label(.unreadable(.unknownKey))),
                                     selected: [.unreadable], guards: [.absent], renderingTook: .zero)
        try require(failed.rendered
                    == "readback-absent-rendering-unreadable-parse-unknownKey-rendering-ms-0-server-interface-unreadable-guard-absent")

        // The schedule: nothing before the record, one look per age, none
        // for another publication or once the record is gone, never more
        // than the bound; and what the journal read after a look said.
        let route = GuardRoute(prefix: RootDNSEvidence.guardPrefix, loopbackIndex: 1)!
        let ours1 = RootDNSPublication(token: String(repeating: "a", count: 32), digest: entry.digest, guardRoute: route)
        let other = RootDNSPublication(token: String(repeating: "b", count: 32), digest: entry.digest, guardRoute: route)
        let t0 = ContinuousClock.now
        func at(_ milliseconds: Int) -> ContinuousClock.Instant { t0.advanced(by: .milliseconds(milliseconds)) }
        var series = RootDNSSnapshotSeries()
        try require(series.due(.none, at: at(0)) == nil && series.due(.unreadable, at: at(10)) == nil
                    && series.due(.unreadable, at: at(20)) == nil && series.due(.mismatched, at: at(30)) == nil)
        try require(series.lines == ["publication-never-seen-journal-reads-without-1-unreadable-2-mismatched-1"])
        try require(series.due(.published(ours1), at: at(50))?.age == .zero)
        for (after, label) in [(RootDNSEvidence.JournalLook.published(ours1), "held"), (.published(other), "replaced"), (.none, "withdrawn"),
                               (.mismatched, "mismatched"), (.unreadable, "unreadable")] {
            series.add(snapshot, age: .zero, after: after)
            try require(series.lines.last == "in-publication-since-first-seen-ms-0-journal-after-\(label)-" + snapshot.rendered)
        }
        try require(series.lines.first == "publication-seen-journal-reads-without-1-unreadable-2-mismatched-1")
        try require(series.due(.published(ours1), at: at(1_549)) == nil)
        try require(series.due(.published(ours1), at: at(1_550))?.age == .milliseconds(1_500))
        try require(series.due(.published(other), at: at(4_100)) == nil && series.due(.none, at: at(4_100)) == nil)
        // A late look takes one snapshot for every age it passed.
        try require(series.due(.published(ours1), at: at(9_000)) != nil && series.due(.published(ours1), at: at(9_001)) == nil)
        try require(ages.first == .zero && ages.allSatisfy { $0 < ResolverLifecycle.deadline })
        try journalControls(entry)
    }

    /// The journal read is this attempt's publication only when the engine,
    /// token, digest and guard all match.
    private static func journalControls(_ entry: ResolverEntry) throws {
        typealias Snapshot = LeaseJournalSnapshot
        func require(_ holds: Bool) throws { guard holds else { throw GuardFailure.executableUnsafe } }
        guard let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000001"),
              let lease = LeaseID(rawValue: "0000feed-0000-4000-8000-000000000002"),
              let profile = ProfileID(rawValue: "0000feed-0000-4000-8000-000000000003"),
              let operation = OperationID(rawValue: "0000feed-0000-4000-8000-000000000004") else { throw GuardFailure.executableUnsafe }
        let token = String(repeating: "a", count: 32)
        func look(written: Int = 6, unit: Int = 260, pid: Int32 = 77, uid: UInt32 = 34_000, token: String = token, digest: String? = nil,
                  phase: ResolverRecord.Phase = .published, guardPrefix: String = RootDNSFixture.guardPrefix, guardIndex: UInt32 = 3,
                  guardPhase: GuardRecord.Phase = .applied, network: Bool = true, leases: Int = 1) -> RootDNSEvidence.JournalLook {
            let records = Snapshot.Network(protectionRoutes: [],
                                           resolvers: [.init(token: token, digest: digest ?? entry.digest, phase: phase)],
                                           guards: [.init(prefix: guardPrefix, loopbackIndex: guardIndex, phase: guardPhase)])
            let engine = Snapshot.Engine(attemptID: attempt, interfaceUnit: unit, engineUID: uid, engineGID: 20, processID: pid,
                                         network: network ? records : nil)
            let one = Snapshot.Lease(leaseID: lease, profileID: profile, createOperationID: operation, phase: .active, engine: engine)
            let snapshot = Snapshot(schemaVersion: Snapshot.currentSchemaVersion, mode: .active,
                                    leases: Array(repeating: one, count: leases), tombstones: [])
            return RootDNSEvidence.journalLook(written: written, snapshot, interface: "utun260", pid: 77, uid: 34_000)
        }
        // The guard's own journaled loopback index is what is compared later.
        let expected = RootDNSPublication(token: token, digest: entry.digest,
                                          guardRoute: GuardRoute(prefix: RootDNSEvidence.guardPrefix, loopbackIndex: 3)!)
        try require(look() == .published(expected))
        try require(look(network: false) == .none && look(phase: .intent) == .none && look(phase: .removing) == .none && look(leases: 0) == .none)
        for mismatch in [look(written: 5), look(unit: 261), look(pid: 78), look(uid: 34_001), look(token: "A"), look(digest: "0"),
                         look(guardPrefix: "192.0.2.54/31"), look(guardIndex: 0), look(guardPhase: .intent), look(leases: 2)] {
            try require(mismatch == .mismatched)
        }
    }
}

extension RootDNSEvidence {
    /// Reads only; a source that cannot be read becomes its own label.
    func snapshot(_ publication: RootDNSPublication, interface: String, reader: ResolverRenderingReader) -> RootDNSSnapshot {
        let expected = Self.expectedEntry
        let tunnel = if_nametoindex(interface), loopback = if_nametoindex("lo0")
        let readback: RootDNSSnapshot.Readback
        if let value = SCDynamicStoreCopyValue(store, publication.key as CFString) {
            readback = (value as? [String: Any]).flatMap(ResolverEntry.init(storeValue:)) == expected ? .matching : .different
        } else {
            readback = SCError() == kSCStatusNoKey ? .absent : .unreadable
        }
        let started = ContinuousClock.now
        let read = reader.read(until: started.advanced(by: .seconds(1)))
        let took = started.duration(to: .now)
        let rendering: RootDNSSnapshot.Rendering = switch read {
        case .success(let dump): .read(RootDNSSnapshot.blocks(dump, expected: expected, tunnel: tunnel, loopback: loopback))
        case .failure(let failure): .unreadable(RootDNSSnapshot.label(failure))
        }
        let table = POSIXRouteTable()
        let selected = expected.servers.map { server -> RootDNSSnapshot.Selected in
            guard let prefix = IPPrefix(rawValue: "\(server.rawValue)/\(server.family == .ipv4 ? 32 : 128)") else { return .unreadable }
            do { return RootDNSSnapshot.classify(try table.get(prefix, scope: nil)?.interfaceIndex, tunnel: tunnel, loopback: loopback) }
            catch { return .unreadable }
        }
        let rows = try? table.routes(of: .ipv4)
        let observation = GuardRouteMatcher.observe(publication.guardRoute, in: rows)
        return RootDNSSnapshot(readback: readback, rendering: rendering, selected: selected, guards: [observation], renderingTook: took)
    }

    /// Waits up to 60 s for `configured`, looking at the publication while
    /// the helper holds it. On a timeout, reports what the status replies
    /// said, every look, and one more after the timeout, which shows only
    /// what cleanup left. One reader serves every look, so a rendering child
    /// killed at its deadline stays owned until reaped; the case fails if
    /// one is still pending at the end, however the wait ended.
    func awaitConfigured(_ recorder: RouteSliceStatusRecorder, root: String, interface: String, pid: Int32, uid: UInt32) throws {
        let reader = ResolverRenderingReader.production()
        let configured = lookUntilConfigured(recorder, reader: reader, root: root, interface: interface, pid: pid, uid: uid)
        let isReaped = Self.reap(reader)
        guard configured else { throw rootDNSFailure(.notConfigured) }
        guard isReaped else { throw rootDNSFailure(.residue) }
    }

    /// Whether no rendering child of `reader` is left, after up to 5 s.
    static func reap(_ reader: ResolverRenderingReader) -> Bool {
        let limit = ContinuousClock.now.advanced(by: .seconds(5))
        while !reader.reapPending(), ContinuousClock.now < limit { usleep(5_000) }
        if reader.hasPendingChild { report("dns-step", "observed", "rendering-child-not-reaped") }
        return !reader.hasPendingChild
    }

    private func lookUntilConfigured(_ recorder: RouteSliceStatusRecorder, reader: ResolverRenderingReader, root: String,
                                     interface: String, pid: Int32, uid: UInt32) -> Bool {
        func journal() -> JournalLook { Self.journalLook(root, interface: interface, pid: pid, uid: uid) }
        var series = RootDNSSnapshotSeries()
        let deadline = ContinuousClock.now.advanced(by: .seconds(60))
        while recorder.latest(for: interface)?.report.dns != .configured {
            guard ContinuousClock.now < deadline else {
                report("dns-step", "observed", recorder.diagnosis(for: interface))
                for line in series.lines { report("dns-step", "observed", line) }
                if let publication = series.publication {
                    report("dns-step", "observed", "after-timeout-" + snapshot(publication, interface: interface, reader: reader).rendered)
                }
                return false
            }
            if let due = series.due(journal(), at: .now) {
                let look = snapshot(due.publication, interface: interface, reader: reader)
                series.add(look, age: due.age, after: journal())
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        return true
    }
}

/// The readback-drift case's verdict over its samples, after the lane
/// removed the key at `removedAt`: pure, so the lane self-test drives it.
/// `failed` must be reported within 45 s; from then on it must stay
/// `failed` with the guard row absent; no helper key may be seen at any
/// sample. The case passes only on a report that arrived after the 31 s
/// window (two revalidation intervals) ended: the latest sequence seen at
/// the first sample at or after the window end is stale, and a later one
/// must arrive within 15 s.
struct RootDNSDriftWatch {
    static let failedWithin: Duration = .seconds(45)
    static let window: Duration = .seconds(31)
    static let freshWithin: Duration = .seconds(15)

    enum Verdict: Equatable {
        case waiting, passed
        case failed(RootDNSFailure)
    }

    let removedAt: ContinuousClock.Instant
    private var failedSequence: Int?
    /// The latest sequence at the first sample at or after the window end.
    private var windowSequence: Int?

    init(removedAt: ContinuousClock.Instant) { self.removedAt = removedAt }

    mutating func sample(at now: ContinuousClock.Instant, latest: (sequence: Int, state: EngineNetworkReport.DNSState?)?,
                         keyPresent: Bool, guardAbsent: Bool) -> Verdict {
        if keyPresent { return .failed(.reAdded) }
        // Each cutoff is checked before the report it bounds is accepted.
        if failedSequence == nil {
            guard now < removedAt.advanced(by: Self.failedWithin) else { return .failed(.notFailed) }
            guard let latest, latest.state == .failed else { return .waiting }
            failedSequence = latest.sequence
        }
        guard let failedSequence, let latest else { return .failed(.notFailed) }
        guard latest.state == .failed else { return .failed(.reverted) }
        guard guardAbsent else { return .failed(.guardMismatch) }
        guard now >= removedAt.advanced(by: Self.window) else { return .waiting }
        guard now < removedAt.advanced(by: Self.window + Self.freshWithin) else { return .failed(.stale) }
        let stale = windowSequence ?? max(latest.sequence, failedSequence)
        windowSequence = stale
        return latest.sequence > stale ? .passed : .waiting
    }

    /// Offline controls for the lane self-test.
    static func selfTest() throws {
        let t0 = ContinuousClock.now
        func at(_ seconds: Double) -> ContinuousClock.Instant { t0.advanced(by: .milliseconds(Int(seconds * 1000))) }
        typealias Sample = (Double, (sequence: Int, state: EngineNetworkReport.DNSState?)?, Bool, Bool)
        func run(_ samples: [Sample]) -> Verdict {
            var watch = RootDNSDriftWatch(removedAt: t0)
            var last = Verdict.waiting
            for (time, latest, key, guardAbsent) in samples {
                last = watch.sample(at: at(time), latest: latest, keyPresent: key, guardAbsent: guardAbsent)
                if last != .waiting { return last }
            }
            return last
        }
        let failedEarly: [Sample] = [(1, (1, .configured), false, false), (5, (2, .failed), false, true)]
        let cases: [([Sample], Verdict)] = [
            // A fresh failed report after the window passes.
            (failedEarly + [(31, (3, .failed), false, true), (32, (4, .failed), false, true)], .passed),
            // A report that arrived before the first sample past the window is stale.
            (failedEarly + [(30.9, (3, .failed), false, true), (31, (3, .failed), false, true)], .waiting),
            // Stale reports past the window time out.
            (failedEarly + [(31, (3, .failed), false, true), (46, (3, .failed), false, true)], .failed(.stale)),
            // No report at all: failed never arrives.
            ([(1, nil, false, false), (45, nil, false, false)], .failed(.notFailed)),
            // Failed, then no further report: stale.
            (failedEarly + [(46, (2, .failed), false, true)], .failed(.stale)),
            // Reverting after failed, a re-added key, a guard left behind.
            (failedEarly + [(10, (3, .configured), false, true)], .failed(.reverted)),
            (failedEarly + [(10, (3, .failed), true, true)], .failed(.reAdded)),
            ([(1, (1, .failed), false, false)], .failed(.guardMismatch)),
            // Boundaries: failed first seen at the 45 s cutoff is too late,
            // just before it counts; a fresh reply at the 46 s cutoff is too
            // late, just before it passes.
            ([(1, (1, .configured), false, false), (45, (2, .failed), false, true)], .failed(.notFailed)),
            ([(1, (1, .configured), false, false), (44.9, (2, .failed), false, true), (31 + 14.9, (3, .failed), false, true)],
             .passed),
            (failedEarly + [(31, (3, .failed), false, true), (46, (4, .failed), false, true)], .failed(.stale)),
            (failedEarly + [(31, (3, .failed), false, true), (45.9, (4, .failed), false, true)], .passed),
        ]
        for (samples, expected) in cases {
            guard run(samples) == expected else { throw GuardFailure.executableUnsafe }
        }
    }
}

/// The publication bound before the case's fault, for the later checks.
private final class RootDNSCaseState {
    var publication: RootDNSPublication?
    var root: String?
}

/// `dns-readback-drift`: the gateway pushes slot A's DNS and the include
/// that routes its server, and the lane's record authorizes it. Once the
/// helper reports `configured`, the run's one publication is read from the
/// v6 journal and matched against the store (exactly that key, the exact
/// entry, the journaled digest) and the kernel (the guard). The lane
/// re-reads the key and removes only it. Then: `failed`, reported while the
/// engine stays up, with the tunnel route kept, the guard row gone and the
/// journal's resolver and guard records dropped; and no helper key at any
/// sample for at least two 15-second revalidation intervals after the
/// removal. After a clean disconnect nothing is left: no key, no guard or
/// include row, no rendering, an engine-free journal, protected rows as
/// found.
func rootRouteSliceDNSReadbackDrift() throws -> RootRouteSliceJourney {
    let evidence = try RootDNSEvidence()
    let protected = try evidence.requireBaseline()
    let recorder = RouteSliceStatusRecorder()
    var journey = RootRouteSliceJourney(caseName: "dns-readback-drift",
        passReason: "readback-drift-failed-engine-up-tunnel-kept-guard-and-records-released-no-readd-two-intervals-clean-teardown",
        splitIncludes: [RootDNSFixture.include],
        afterUp: { interface, root, pid, uid in
            try evidence.awaitConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
            let publication = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            try evidence.requireOnlyKey(publication)
            guard try RootDNSEvidence.guardObservation(publication.guardRoute) == .matching else { throw rootDNSFailure(.guardMismatch) }
            try RootDNSEvidence.requireTunnelRoute(interface)
            // Immediately before the removal: the same journal record, then
            // the same key and value (removeOnly re-reads it).
            guard try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid) == publication else {
                throw rootDNSFailure(.publication)
            }
            try evidence.removeOnly(publication)
            var watch = RootDNSDriftWatch(removedAt: ContinuousClock.now)
            while true {
                let keyPresent = try !evidence.helperKeys().isEmpty
                guard let process = POSIXEngineProcesses().inspect(pid), process.realUID == uid else { throw rootDNSFailure(.tunnelLost) }
                try RootDNSEvidence.requireTunnelRoute(interface)
                let latest = recorder.latest(for: interface).map { (sequence: $0.sequence, state: $0.report.dns) }
                let guardAbsent = try RootDNSEvidence.guardObservation(publication.guardRoute) == .absent
                switch watch.sample(at: ContinuousClock.now, latest: latest, keyPresent: keyPresent, guardAbsent: guardAbsent) {
                case .waiting: Thread.sleep(forTimeInterval: 0.5); continue
                case .passed: break
                case .failed(let failure): throw rootDNSFailure(failure)
                }
                break
            }
            try RootDNSEvidence.requireReleased(root, interface: interface, pid: pid, uid: uid)
        },
        afterTeardown: { root in
            try evidence.requireAbsent(.residue)
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceEvidence.protected(try RootRouteSliceEvidence.routes()) == protected else {
                throw RouteSliceCaseFailure.foreignChanged
            }
        })
    journey.observeReply = { try recorder.observe($0) }
    journey.fixtureDNS = true
    return journey
}

/// `dns-crash-recovery`: as `dns-readback-drift` up to the bound
/// publication, with the helper in the lane's driver process. After SIGKILL
/// and the driver's reaping, and before any recovery: the key went away with
/// the dead helper's store session, while the journal still holds its v6
/// resolver and guard records and the guard row is still in the kernel.
/// Right after startup recovery in a fresh coordinator (another process,
/// not a launchd restart), before the separate lease removal: no key, no
/// guard or include row, no rendering, engine-free v2, and protected rows as
/// found.
func rootRouteSliceDNSCrashRecovery() throws -> RootRouteSliceCrash {
    let evidence = try RootDNSEvidence()
    let protected = try evidence.requireBaseline()
    let recorder = RouteSliceStatusRecorder()
    let state = RootDNSCaseState()
    var crash = RootRouteSliceCrash(caseName: "dns-crash-recovery", splitIncludes: [RootDNSFixture.include],
        beforeKill: { interface, root, pid, uid in
            try evidence.awaitConfigured(recorder, root: root, interface: interface, pid: pid, uid: uid)
            let publication = try RootDNSEvidence.publication(root, interface: interface, pid: pid, uid: uid)
            try evidence.requireOnlyKey(publication)
            guard try RootDNSEvidence.guardObservation(publication.guardRoute) == .matching else { throw rootDNSFailure(.guardMismatch) }
            try RootDNSEvidence.requireTunnelRoute(interface)
            state.publication = publication
            state.root = root
        },
        presentBeforeRecovery: {
            guard let publication = state.publication, let root = state.root else { throw rootDNSFailure(.publication) }
            // The exact journal-named key, read directly; the empty prefix
            // list is a separate observation.
            let deadline = ContinuousClock.now.advanced(by: .seconds(10))
            while try evidence.value(publication.key) != nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.1) }
            guard try evidence.value(publication.key) == nil else { throw rootDNSFailure(.keyKept) }
            guard try evidence.helperKeys().isEmpty else { throw rootDNSFailure(.prefixKeys) }
            try RootDNSEvidence.requireRetained(root, publication)
            guard try RootDNSEvidence.guardObservation(publication.guardRoute) == .matching else { throw rootDNSFailure(.guardMismatch) }
            report("dns-before-recovery", "measured", "key-gone-with-helper-session-records-and-guard-retained")
            return try RootRouteSliceEvidence.routes().contains { $0.prefix == RootDNSEvidence.includePrefix }
        },
        afterRecovery: { root in
            do { try evidence.requireAbsent(.recovery) } catch { throw rootDNSFailure(.recovery) }
            try RootRouteSliceEvidence.requireEngineFree(root)
            guard RootRouteSliceEvidence.protected(try RootRouteSliceEvidence.routes()) == protected else {
                throw RouteSliceCaseFailure.foreignChanged
            }
        })
    crash.observeReply = { try recorder.observe($0) }
    crash.fixtureDNS = true
    crash.passReasonOverride = "key-gone-with-helper-records-and-guard-retained-then-startup-recovery-pruned-released-engine-free-v2"
    return crash
}
#endif

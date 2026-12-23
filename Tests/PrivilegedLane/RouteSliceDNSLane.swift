#if DEBUG
import Darwin
@testable import FixtureDNSActivationStore
import FixtureDNSRecord
import Foundation
import PrivilegedIPC
#if ZEOVPN_ROUTE_SLICE
import SystemConfiguration
#endif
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
         reAdded, tunnelLost, released, keyKept, prefixKeys, recordsMissing, recovery, residue, stale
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

#if ZEOVPN_ROUTE_SLICE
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

    /// Every IPv4 row for the guard `/31` or the include, whatever its owner.
    static func fixtureRows(_ routes: [KernelRoute]) -> [KernelRoute] {
        routes.filter { $0.prefix == guardPrefix || $0.prefix == includePrefix }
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

    /// Whether no rendered resolver names the fixture domain or server; nil
    /// when the rendering could not be read.
    static func renderingClean() -> Bool? {
        guard case .success(let dump) = ResolverRenderingReader.production().read(until: .now.advanced(by: .seconds(10))) else {
            return nil
        }
        return dump.resolvers.allSatisfy { resolver in
            var domain = resolver.domain?.lowercased() ?? ""
            if domain.hasSuffix(".") { domain.removeLast() }
            return domain != RootDNSFixture.domain && !resolver.nameservers.contains(.ipv4(RootDNSFixture.server))
        }
    }

    /// No rendered resolver within `window`: the rendering may trail the
    /// store briefly, so a clean read inside the window counts.
    static func requireNoRendering(within window: Duration = .seconds(10)) throws {
        let deadline = ContinuousClock.now.advanced(by: window)
        while renderingClean() != true {
            guard ContinuousClock.now < deadline else { throw rootDNSFailure(.residue) }
            Thread.sleep(forTimeInterval: 0.25)
        }
    }

    /// No helper key and no row for the guard or the include, read once;
    /// then no rendering.
    func requireAbsent(_ failure: RootDNSFailure) throws {
        guard try helperKeys().isEmpty, Self.fixtureRows(try RootRouteSliceEvidence.routes()).isEmpty else {
            throw rootDNSFailure(failure)
        }
        try Self.requireNoRendering()
    }

    /// The run's one publication from the v6 journal: one lease whose engine
    /// is this runner and utun, one published resolver with the expected
    /// entry's digest, and one applied guard for the server's `/31`.
    static func publication(_ root: String, interface: String, pid: Int32, uid: UInt32) throws -> RootDNSPublication {
        let (written, snapshot) = try RootRouteSliceEvidence.journal(root)
        let engines = snapshot.leases.compactMap(\.engine)
        guard written == 6, snapshot.leases.count == 1, engines.count == 1, let engine = engines.first,
              "utun\(engine.interfaceUnit)" == interface, engine.processID == pid, engine.engineUID == uid,
              snapshot.quarantinedIdentities.isEmpty,
              let resolvers = engine.network?.resolvers, resolvers.count == 1, let resolver = resolvers.first,
              resolver.phase == .published, ResolverKey(token: resolver.token) != nil, resolver.digest == expectedEntry.digest,
              let guards = engine.network?.guards, guards.count == 1, let record = guards.first, record.phase == .applied,
              let prefix = IPPrefix(rawValue: record.prefix), prefix == guardPrefix,
              let route = GuardRoute(prefix: prefix, loopbackIndex: record.loopbackIndex) else {
            throw rootDNSFailure(.publication)
        }
        return RootDNSPublication(token: resolver.token, digest: resolver.digest, guardRoute: route)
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
        guard try helperKeys().isEmpty, Self.fixtureRows(routes).isEmpty, Self.renderingClean() == true else {
            throw rootDNSFailure(.baseline)
        }
        return RootRouteSliceEvidence.protected(routes)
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
            guard recorder.report(for: interface, until: .now.advanced(by: .seconds(60)), where: { $0.dns == .configured }) != nil else {
                report("dns-step", "observed", recorder.diagnosis(for: interface))
                throw rootDNSFailure(.notConfigured)
            }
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
            guard recorder.report(for: interface, until: .now.advanced(by: .seconds(60)), where: { $0.dns == .configured }) != nil else {
                report("dns-step", "observed", recorder.diagnosis(for: interface))
                throw rootDNSFailure(.notConfigured)
            }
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
#endif

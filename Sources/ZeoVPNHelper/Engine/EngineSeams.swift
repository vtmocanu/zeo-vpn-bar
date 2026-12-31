import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import RunnerTrust
import VPNCore

// The engine supervisor's seams. Each production implementation needs root
// (a control socket, an identity drop, signals to other users' processes);
// tests inject doubles, so the supervisor's decisions run as the desktop
// user while the privileged behaviour is proven in the privileged lane.

/// Stages the runner copies the helper executes. Each staging is a new
/// generation under its own name; a name handed out is never renamed over,
/// and its file stays until every holder released it.
protocol RunnerStaging: Sendable {
    /// Hands out the current generation's absolute path, staging a new
    /// generation first when there is none, and counts the caller as a
    /// holder until `releaseStagedRunner(at:)`. Throws when staging fails; a
    /// later call tries again.
    func stagedRunnerPath() throws -> String
    /// Verifies the generation at `path` with the runner rules. A refusal
    /// retires that generation, so the next hand-out stages a new one.
    func verifyStagedRunner(at path: String) throws
    /// Drops one hold on the generation at `path`; a retired generation
    /// with no holder is removed.
    func releaseStagedRunner(at path: String)
    /// Whether `path` names a generation in the staging directory.
    func isStagedRunnerPath(_ path: String) -> Bool
    /// Removes every generation without a holder, and leftover temporary
    /// files.
    func removeUnreferencedGenerations()
}

enum TunnelInterfaceError: Error, Equatable {
    /// The explicit unit is taken (`EBUSY`).
    case unitBusy
    /// The name read back does not match the unit.
    case unexpectedName
    case failed(errno: Int32)
}

/// A helper-created tunnel interface, held open for the engine's life.
protocol TunnelInterface: AnyObject, Sendable {
    var name: TunnelInterfaceName { get }
    /// A fresh duplicate of the control descriptor for the runner. The
    /// caller closes it once the launch returned.
    func duplicateDescriptor() throws -> Int32
    /// Applies the IPv4 address as a point-to-point /32, the IPv6 address as
    /// a /128, and the MTU.
    func applyHostAddresses(ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16) throws
    /// Removes what `applyHostAddresses` applied. Idempotent.
    func removeHostAddresses()
    /// Closes the control descriptor; the interface detaches once no process
    /// holds it. Idempotent.
    func close()
}

protocol TunnelInterfaceProvider: Sendable {
    /// Connects a control socket with `sc_unit` = unit + 1 and reads the
    /// name back.
    func openInterface(unit: Int) throws -> any TunnelInterface
}

/// Addresses assigned to interfaces the supervisor does not own.
protocol InterfaceAddressTable: Sendable {
    /// Nil when the table cannot be read; the caller then fails closed.
    func assignedAddresses(excluding interface: TunnelInterfaceName?) -> Set<IPAddressLiteral>?
}

/// Whether a user or group record exists for a number, by lookups that
/// report errors (`getpwuid_r`, `getgrgid_r`).
enum IdentityRecordLookup: Equatable, Sendable {
    case noRecord
    case recordExists
    case lookupFailed
}

protocol EngineIdentityDirectory: Sendable {
    /// Checks both the user and the group record for `identity`.
    func lookup(_ identity: UInt32) -> IdentityRecordLookup
}

/// How a child ended.
enum ChildExit: Equatable, Sendable {
    case exited(Int32)
    case signaled(Int32)
}

/// What the helper reads about a process before signalling it from its own
/// context.
struct InspectedProcess: Equatable, Sendable {
    let effectiveUID: UInt32
    let realUID: UInt32
    let identity: EngineProcessIdentity
    /// The executable path, when it can be read.
    let executablePath: String?
}

/// The launch request for one tunnel runner.
struct TunnelLaunch: Sendable {
    var kind = RunnerKind.openConnect
    let executablePath: String
    let uid: UInt32
    let gid: UInt32
    let socketDescriptor: Int32
    let tunnelDescriptor: Int32
    let identityDescriptor: Int32?
    /// The runner's end of its channel to the app. Only an OpenVPN runner
    /// has one, and it has no identity descriptor.
    var channelDescriptor: Int32?

    /// The launch shim reads a negative number as "none", so one that is
    /// given must be real.
    var hasDescriptorsOfItsKind: Bool {
        guard (identityDescriptor ?? 0) >= 0, (channelDescriptor ?? 0) >= 0 else { return false }
        return switch kind {
        case .openConnect: channelDescriptor == nil
        case .openVPN: channelDescriptor != nil && identityDescriptor == nil
        }
    }
}

protocol EngineProcessControl: Sendable {
    /// Starts the runner through the launch shim. Returns its process ID.
    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32
    /// Starts a sweeper for one engine identity through the launch shim.
    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32
    /// Reaps a child that has exited (`WNOHANG`); nil while it runs.
    func pollExit(_ processID: Int32) -> ChildExit?
    /// Sends SIGKILL to an unreaped child of the helper.
    func killChild(_ processID: Int32)
    /// Every process whose effective or real UID is `uid`.
    func processes(ownedBy uid: UInt32) throws -> [Int32]
    func inspect(_ processID: Int32) -> InspectedProcess?
    /// Sends SIGKILL to a process that is not the helper's child.
    func kill(_ processID: Int32)
}

/// The helper's end of one runner's socket pair.
protocol TunnelChannel: AnyObject, Sendable {
    func send(_ command: consuming TunnelRunnerCommand) throws
    /// Blocks for the next event. Throws at end of stream or on any frame
    /// violation.
    func nextEvent() throws -> TunnelRunnerEvent
    /// Closes the helper's end. Idempotent; a blocked `nextEvent` then
    /// returns.
    func close()
}

protocol TunnelChannelFactory: Sendable {
    /// A connected pair: the helper's channel and the descriptor the runner
    /// inherits, which the caller closes after the launch.
    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32)
}

/// Runs each engine's work off the caller's thread, and delayed work.
protocol EngineScheduler: Sendable {
    /// Runs `work` on its own thread; it may block.
    func run(_ work: @escaping @Sendable () -> Void)
    func run(after delay: Duration, _ work: @escaping @Sendable () -> Void)
}

/// Every seam the supervisor uses.
/// Whether a tunnel interface name still exists.
enum InterfacePresence: Equatable, Sendable {
    case absent
    /// The name exists; it may have been reused, so it never proves the
    /// helper's interface is gone.
    case present
    /// The lookup failed for another reason, with its errno.
    case unknown(errno: Int32)
}

protocol InterfacePresenceObserver: Sendable {
    func observe(_ name: String) -> InterfacePresence
    /// The interface index for a name, or nil when it cannot be read.
    func index(of name: String) -> UInt32?
}

/// `if_nametoindex`, with errno read immediately after a zero result.
struct POSIXInterfacePresenceObserver: InterfacePresenceObserver {
    func observe(_ name: String) -> InterfacePresence {
        errno = 0
        let index = if_nametoindex(name)
        let code = errno
        if index != 0 { return .present }
        return code == ENXIO || code == ENODEV ? .absent : .unknown(errno: code)
    }

    func index(of name: String) -> UInt32? {
        let index = if_nametoindex(name)
        return index == 0 ? nil : index
    }
}

/// Refuses every request: an environment without routing access never
/// changes routes and never proves an absence.
struct UnavailableRouteTable: RouteTable {
    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] { throw RouteTableError.unavailable(errno: EPERM) }
    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? { throw RouteTableError.unavailable(errno: EPERM) }
    func add(_ request: RouteRequest) throws { throw RouteTableError.unavailable(errno: EPERM) }
    func change(_ request: RouteRequest) throws { throw RouteTableError.unavailable(errno: EPERM) }
    func delete(_ request: RouteRequest) throws { throw RouteTableError.unavailable(errno: EPERM) }
}

struct UnknownInterfacePresenceObserver: InterfacePresenceObserver {
    func observe(_ name: String) -> InterfacePresence { .unknown(errno: EPERM) }
    func index(of name: String) -> UInt32? { nil }
}

struct EngineEnvironment: Sendable {
    /// The OpenConnect runner's. Whoever does not know the kind uses the calls
    /// below, which ask both.
    var staging: any RunnerStaging
    var openVPNStaging: any RunnerStaging = UnavailableEngineSeams.refusing
    var interfaces: any TunnelInterfaceProvider
    var addresses: any InterfaceAddressTable
    /// DNS servers and routers no tunnel may get as its address. Unknown
    /// unless set, which refuses every address.
    var networkServices: any NetworkServiceReader = UnknownNetworkServiceReader()
    var directory: any EngineIdentityDirectory
    var processes: any EngineProcessControl
    var channels: any TunnelChannelFactory
    var scheduler: any EngineScheduler
    /// How long a stop waits for the runner before SIGKILL, below the app's
    /// 15-second disconnect timeout.
    var stopTimeout: Duration = .seconds(5)
    /// How long an OpenVPN attempt may take from its registration until it is
    /// up. Nobody is asked anything in this time.
    var openVPNStartLimit: Duration = .seconds(60)
    /// How long the helper waits for a sweeper or a killed child.
    var reapTimeout: Duration = .seconds(5)
    var now: @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    /// Protection-route cleanup; only route-slice builds journal routes.
    var routes: any RouteTable = UnavailableRouteTable()
    var interfacePresence: any InterfacePresenceObserver = UnknownInterfacePresenceObserver()
    /// M3 D1d: startup DNS cleanup. Both default to unavailable, so a
    /// recorded resolver or guard is held, never assumed absent.
    var resolverStore: @Sendable () -> any ResolverStoreSession = { UnavailableResolverStoreSession() }
    var guardTable: any ResolverGuardTable = UnavailableGuardTable()
    /// Local networks and system resolvers for the route plan.
    var networkSnapshot: any NetworkSnapshotReader = UnknownNetworkSnapshotReader()
    /// The progress deadline for applying one engine's route plan, checked
    /// between operations and at publication.
    var networkApplyTimeout: Duration = .seconds(10)
    /// How often a connected route-slice attempt's split routes are read
    /// back: the polling target, before any wait for the network section.
    var routeCheckInterval: Duration = .seconds(5)
    /// `NetworkOwnership.repointsEnabled` for this helper's network section:
    /// on in production since the lane readback of the kernel route change
    /// passed (2026-12-01), for `Repoint.executable` re-points only. A test
    /// seam: tests turn it off to exercise the path for re-points that
    /// cannot run.
    var networkRepointsEnabled = true
    /// A test seam: runs inside the network section after a connect apply
    /// succeeded and right before its publication. Nil in production.
    var routePublicationProbe: (@Sendable () -> Void)? = nil
    /// A test seam: runs in a start, between registering the engine and
    /// claiming its lease, with no lock held. Nil in production.
    var leaseClaimProbe: (@Sendable () -> Void)? = nil
    #if ZEOVPN_ROUTE_SLICE
    /// M3 D2c-2: wall-clock seconds for fixture activation expiry, the
    /// activation owner's liveness probe, and one rendering reader per DNS
    /// driver.
    var wallSeconds: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }
    var fixtureOwnerProbe: any FixtureOwnerProbe = ProcessOwnerProbe.production
    var renderingReader: @Sendable () -> ResolverRenderingReader = { ResolverRenderingReader.production() }
    #endif
}

/// The calls for a staged file whose kind is not recorded. A stager ignores a
/// path that is not one of its own.
extension EngineEnvironment {
    func staging(of kind: RunnerKind) -> any RunnerStaging {
        switch kind {
        case .openConnect: staging
        case .openVPN: openVPNStaging
        }
    }

    func releaseStagedRunner(at path: String) {
        for kind in RunnerKind.allCases { staging(of: kind).releaseStagedRunner(at: path) }
    }

    func isStagedRunnerPath(_ path: String) -> Bool {
        RunnerKind.allCases.contains { staging(of: $0).isStagedRunnerPath(path) }
    }

    func removeUnreferencedGenerations() {
        for kind in RunnerKind.allCases { staging(of: kind).removeUnreferencedGenerations() }
    }
}

/// A thread per engine; delayed work on a global queue.
struct ThreadEngineScheduler: EngineScheduler {
    func run(_ work: @escaping @Sendable () -> Void) {
        let thread = Thread(block: work)
        thread.name = "engine"
        thread.start()
    }

    func run(after delay: Duration, _ work: @escaping @Sendable () -> Void) {
        let components = delay.components
        let nanoseconds = Int(components.seconds) * 1_000_000_000 + Int(components.attoseconds / 1_000_000_000)
        DispatchQueue.global().asyncAfter(deadline: .now() + .nanoseconds(nanoseconds), execute: work)
    }
}

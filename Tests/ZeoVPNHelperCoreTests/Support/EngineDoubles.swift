import Darwin
import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Doubles for the engine supervisor's seams. None of them needs root, sends
// a signal, or starts a process: a "runner" is a scripted event queue and a
// fake process ID.

/// Polls `condition` until it holds or `timeout` passes. It suspends
/// between polls rather than blocking, so a waiting test never holds a
/// thread of the shared test pool.
func eventually(
    timeout: Duration = .seconds(10),
    sourceLocation: SourceLocation = #_sourceLocation,
    _ condition: () -> Bool
) async -> Bool {
    let deadline = ContinuousClock.now.advanced(by: timeout)
    while !condition() {
        guard ContinuousClock.now < deadline else {
            Issue.record("condition not reached in time", sourceLocation: sourceLocation)
            return false
        }
        try? await Task.sleep(for: .milliseconds(5))
    }
    return true
}

/// A one-shot gate a double can block on until the test opens it.
final class Gate: @unchecked Sendable {
    private let condition = NSCondition()
    private var open = false
    private var waiting = false

    func wait() {
        condition.lock()
        waiting = true
        condition.broadcast()
        while !open { condition.wait() }
        condition.unlock()
    }

    var hasWaiter: Bool {
        condition.lock()
        defer { condition.unlock() }
        return waiting
    }

    var hasOpened: Bool {
        condition.lock()
        defer { condition.unlock() }
        return open
    }

    func release() {
        condition.lock()
        open = true
        condition.broadcast()
        condition.unlock()
    }
}

/// The staged runner generation `FakeStaging` hands out.
let fakeStagedRunner = "/staged/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner.00000000000000a1"

let fakeStagedOpenVPNRunner = "/staged-openvpn/io.github.vtmocanu.zeo-vpn-bar.openvpn-runner.00000000000000b2"

final class FakeStaging: RunnerStaging, @unchecked Sendable {
    let lock = NSLock()
    @Guarded var failure = false
    @Guarded var gate: Gate? = nil
    // `failure`, `gate`, `holders` and `pruneCount` are written only inside
    // `lock.withLock`.
    private var holders = 0
    private var pruneCount = 0
    /// Runs inside each release and each prune, outside `lock`.
    let onRelease = Locked<(@Sendable () -> Void)?>(nil)
    /// The one generation this double hands out.
    let stagedRunnerLocation: String

    init(at path: String = fakeStagedRunner) { stagedRunnerLocation = path }

    func stagedRunnerPath() throws -> String {
        let (fail, gate) = lock.withLock { (failure, self.gate) }
        gate?.wait()
        if fail { throw TunnelInterfaceError.failed(errno: EPERM) }
        lock.withLock { holders += 1 }
        return stagedRunnerLocation
    }

    func verifyStagedRunner(at path: String) throws {
        guard path == stagedRunnerLocation else { throw TunnelInterfaceError.failed(errno: EPERM) }
    }

    func releaseStagedRunner(at path: String) {
        guard path == stagedRunnerLocation else { return }
        onRelease.value?()
        lock.withLock { holders -= 1 }
    }

    func isStagedRunnerPath(_ path: String) -> Bool {
        path == stagedRunnerLocation
    }

    func removeUnreferencedGenerations() {
        onRelease.value?()
        lock.withLock { pruneCount += 1 }
    }

    /// Hand-outs not yet released.
    var heldGenerations: Int { lock.withLock { holders } }

    /// Calls to `removeUnreferencedGenerations`.
    var prunes: Int { lock.withLock { pruneCount } }
}

final class FakeInterface: TunnelInterface, @unchecked Sendable {
    let name: TunnelInterfaceName
    private let lock = NSLock()
    private var appliedValue: (ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16)?
    private var closedValue = false
    private var removedValue = false
    private var applyFailsValue = false

    var applyFails: Bool {
        get { lock.withLock { applyFailsValue } }
        set { lock.withLock { applyFailsValue = newValue } }
    }

    private let onClose: (@Sendable (String) -> Void)?

    init(unit: Int, name: String? = nil, onClose: (@Sendable (String) -> Void)? = nil) {
        self.name = TunnelInterfaceName(rawValue: name ?? "utun\(unit)")!
        self.onClose = onClose
    }

    var applied: (ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16)? { lock.withLock { appliedValue } }
    var isClosed: Bool { lock.withLock { closedValue } }
    var addressesRemoved: Bool { lock.withLock { removedValue } }

    func duplicateDescriptor() throws -> Int32 {
        Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
    }

    func applyHostAddresses(ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16) throws {
        try lock.withLock {
            if applyFailsValue { throw TunnelInterfaceError.failed(errno: EINVAL) }
            appliedValue = (ipv4, ipv6, mtu)
        }
    }

    func removeHostAddresses() {
        lock.withLock { removedValue = true }
    }

    func close() {
        let first = lock.withLock {
            defer { closedValue = true }
            return !closedValue
        }
        if first { onClose?(name.rawValue) }
    }
}

final class FakeInterfaces: TunnelInterfaceProvider, @unchecked Sendable {
    private let lock = NSLock()
    private var busy: Set<Int> = []
    private var gateValue: Gate?
    private var attempts: [Int] = []
    private var opened: [FakeInterface] = []
    private var names: [Int: String] = [:]

    /// The name a unit's interface reports instead of its own.
    var misnamedUnits: [Int: String] {
        get { lock.withLock { names } }
        set { lock.withLock { names = newValue } }
    }

    var busyUnits: Set<Int> {
        get { lock.withLock { busy } }
        set { lock.withLock { busy = newValue } }
    }

    var gate: Gate? {
        get { lock.withLock { gateValue } }
        set { lock.withLock { gateValue = newValue } }
    }

    var attemptedUnits: [Int] { lock.withLock { attempts } }
    var openedInterfaces: [FakeInterface] { lock.withLock { opened } }
    private var closeHook: (@Sendable (String) -> Void)?

    /// Runs once when an interface opened after it was set first closes,
    /// with the interface's name (a test can purge its routes there).
    var onClose: (@Sendable (String) -> Void)? {
        get { lock.withLock { closeHook } }
        set { lock.withLock { closeHook = newValue } }
    }

    /// Whether an interface with this name is open (opened, not closed).
    func isOpen(_ name: String) -> Bool {
        lock.withLock { opened.contains { $0.name.rawValue == name && !$0.isClosed } }
    }

    func openInterface(unit: Int) throws -> any TunnelInterface {
        gate?.wait()
        return try lock.withLock {
            attempts.append(unit)
            if busy.contains(unit) { throw TunnelInterfaceError.unitBusy }
            let interface = FakeInterface(unit: unit, name: names[unit], onClose: closeHook)
            opened.append(interface)
            return interface
        }
    }
}

final class FakeAddressTable: InterfaceAddressTable, @unchecked Sendable {
    let lock = NSLock()
    /// Nil reads as a failed `getifaddrs`. Written only inside `lock`.
    @Guarded var addresses: Set<IPAddressLiteral>? = []
    /// The first read blocks on this gate, when set. Written only inside `lock`.
    @Guarded var firstReadGate: Gate? = nil

    func assignedAddresses(excluding interface: TunnelInterfaceName?) -> Set<IPAddressLiteral>? {
        let gate = lock.withLock { $firstReadGate.take() }
        gate?.wait()
        return lock.withLock { addresses }
    }
}

final class FakeNetworkServices: NetworkServiceReader, @unchecked Sendable {
    let lock = NSLock()
    /// Written only inside `lock`.
    @Guarded var addressSet: Set<IPAddressLiteral> = []
    @Guarded var failure: NetworkServiceAddresses.Unreadable? = nil

    func addresses() throws(NetworkServiceAddresses.Unreadable) -> Set<IPAddressLiteral> {
        let (addresses, failure) = lock.withLock { (addressSet, self.failure) }
        if let failure { throw failure }
        return addresses
    }
}

final class FakeDirectory: EngineIdentityDirectory, @unchecked Sendable {
    let lock = NSLock()
    @Guarded var answers: [UInt32: IdentityRecordLookup] = [:]

    func lookup(_ identity: UInt32) -> IdentityRecordLookup {
        lock.withLock { answers[identity] ?? .noRecord }
    }
}

/// A scripted runner: the helper's channel reads the events the test
/// pushes; the "process" ends when the runner exits or is killed.
final class FakeRunner: TunnelChannel, @unchecked Sendable {
    private let condition = NSCondition()
    private var events: [TunnelRunnerEvent] = []
    private var violation = false
    private var closed = false
    private var ended = false
    private var exitValue: ChildExit?
    private var sent: [String] = []
    private var reconnects: [UInt64] = []
    private var openVPNStartValue: OpenVPNStartCommand?
    private var cookieValue: [UInt8]?
    private var passphraseValue: [UInt8]?
    private var obeysStopValue = true

    /// An obedient runner exits 0 when it receives `stop`.
    var obeysStop: Bool {
        get {
            condition.lock()
            defer { condition.unlock() }
            return obeysStopValue
        }
        set {
            condition.lock()
            obeysStopValue = newValue
            condition.unlock()
        }
    }

    func push(_ event: TunnelRunnerEvent) {
        condition.lock()
        events.append(event)
        condition.broadcast()
        condition.unlock()
    }

    /// The next read throws a frame violation.
    func pushViolation() {
        condition.lock()
        violation = true
        condition.broadcast()
        condition.unlock()
    }

    /// The runner process ends: its socket closes.
    func end(_ exit: ChildExit) {
        condition.lock()
        if exitValue == nil { exitValue = exit }
        ended = true
        condition.broadcast()
        condition.unlock()
    }

    var exit: ChildExit? {
        condition.lock()
        defer { condition.unlock() }
        return exitValue
    }

    var sentCommands: [String] {
        condition.lock()
        defer { condition.unlock() }
        return sent
    }

    /// The deadlines of the reconnect commands.
    var sentReconnects: [UInt64] {
        condition.lock()
        defer { condition.unlock() }
        return reconnects
    }

    var receivedOpenVPNStart: OpenVPNStartCommand? {
        condition.lock()
        defer { condition.unlock() }
        return openVPNStartValue
    }

    var receivedCookie: [UInt8]? {
        condition.lock()
        defer { condition.unlock() }
        return cookieValue
    }

    var receivedPassphrase: [UInt8]? {
        condition.lock()
        defer { condition.unlock() }
        return passphraseValue
    }

    var isClosed: Bool {
        condition.lock()
        defer { condition.unlock() }
        return closed
    }

    func send(_ command: consuming TunnelRunnerCommand) throws {
        switch consume command {
        case .tunnelStart(let start):
            let cookie = start.withCookieBytes { [UInt8]($0) }
            let passphrase = start.withCertificatePassphraseBytes { [UInt8]($0) }
            condition.lock()
            sent.append("tunnelStart")
            cookieValue = cookie
            passphraseValue = passphrase
            condition.unlock()
        case .openVPNStart(let start):
            condition.lock()
            sent.append("openVPNStart")
            openVPNStartValue = start
            condition.unlock()
        case .reconnect(let deadline):
            condition.lock()
            sent.append("reconnect")
            reconnects.append(deadline)
            condition.unlock()
        case .stop:
            condition.lock()
            sent.append("stop")
            let obey = obeysStopValue
            condition.unlock()
            if obey { end(.exited(0)) }
        }
    }

    func nextEvent() throws -> TunnelRunnerEvent {
        condition.lock()
        defer { condition.unlock() }
        while true {
            if violation {
                violation = false
                throw RunnerProtocolError.malformedFrame
            }
            if !events.isEmpty { return events.removeFirst() }
            if ended || closed { throw RunnerProtocolError.endOfStream }
            condition.wait()
        }
    }

    func close() {
        condition.lock()
        closed = true
        condition.broadcast()
        condition.unlock()
    }
}

final class FakeChannels: TunnelChannelFactory, @unchecked Sendable {
    private let lock = NSLock()
    private var made: [FakeRunner] = []
    private var failureValue = false

    var failure: Bool {
        get { lock.withLock { failureValue } }
        set { lock.withLock { failureValue = newValue } }
    }

    var runners: [FakeRunner] { lock.withLock { made } }

    func makeChannel() throws -> (channel: any TunnelChannel, runnerDescriptor: Int32) {
        try lock.withLock {
            if failureValue { throw TunnelInterfaceError.failed(errno: EMFILE) }
            let runner = FakeRunner()
            made.append(runner)
            return (runner, Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC))
        }
    }
}

final class FakeProcesses: EngineProcessControl, @unchecked Sendable {
    private let lock = NSLock()
    private var nextID: Int32 = 60_000
    private var launchedRunners: [Int32: FakeRunner] = [:]
    private var launchedLaunches: [TunnelLaunch] = []
    private var sweepers: [Int32: UInt32] = [:]
    private var sweptIdentities: [UInt32] = []
    private var helperKills: [Int32] = []
    private var survivorsValue: [UInt32: [Int32]] = [:]
    private var inspectedValue: [Int32: InspectedProcess] = [:]
    private var launchUIDs: [Int32: UInt32] = [:]
    private var launchFailureValue = false
    private var stubbornValue = false
    private var listingFailureValue = false
    private var uninspectableValue = false
    private var launchGateValue: Gate?
    private var inspectGateValue: Gate?
    private var inspectionQueue: [Int32: [InspectedProcess]] = [:]

    /// Every process listing throws.
    var listingFailure: Bool {
        get { lock.withLock { listingFailureValue } }
        set { lock.withLock { listingFailureValue = newValue } }
    }

    /// A launched runner cannot be inspected.
    var uninspectableLaunches: Bool {
        get { lock.withLock { uninspectableValue } }
        set { lock.withLock { uninspectableValue = newValue } }
    }

    /// Holds a launch after the process exists and before its ID returns.
    var launchGate: Gate? {
        get { lock.withLock { launchGateValue } }
        set { lock.withLock { launchGateValue = newValue } }
    }

    var launchFailure: Bool {
        get { lock.withLock { launchFailureValue } }
        set { lock.withLock { launchFailureValue = newValue } }
    }

    /// Survivors stay after the sweeper and the fallback kill.
    var stubbornSurvivors: Bool {
        get { lock.withLock { stubbornValue } }
        set { lock.withLock { stubbornValue = newValue } }
    }
    let channels: FakeChannels

    init(channels: FakeChannels) {
        self.channels = channels
    }

    var launches: [TunnelLaunch] { lock.withLock { launchedLaunches } }
    var sweptUIDs: [UInt32] { lock.withLock { sweptIdentities } }
    var killedFromHelper: [Int32] { lock.withLock { helperKills } }

    func setSurvivors(_ processIDs: [Int32], for uid: UInt32) {
        lock.withLock { survivorsValue[uid] = processIDs }
    }

    func setInspected(_ inspected: InspectedProcess) {
        lock.withLock { inspectedValue[inspected.identity.processID] = inspected }
    }

    func runner(for processID: Int32) -> FakeRunner? { lock.withLock { launchedRunners[processID] } }

    func launchTunnel(_ launch: TunnelLaunch) throws -> Int32 {
        let (processID, gate) = try lock.withLock {
            if launchFailureValue { throw TunnelInterfaceError.failed(errno: EAGAIN) }
            nextID += 1
            launchedLaunches.append(launch)
            launchUIDs[nextID] = launch.uid
            // The runner is the channel made just before the launch.
            launchedRunners[nextID] = channels.runners.last
            return (nextID, launchGateValue)
        }
        gate?.wait()
        return processID
    }

    func launchSweeper(uid: UInt32, gid: UInt32) throws -> Int32 {
        lock.withLock {
            nextID += 1
            sweepers[nextID] = uid
            sweptIdentities.append(uid)
            if !stubbornValue { survivorsValue[uid] = [] }
            return nextID
        }
    }

    func pollExit(_ processID: Int32) -> ChildExit? {
        let runner: FakeRunner? = lock.withLock {
            if sweepers[processID] != nil { return nil }
            return launchedRunners[processID]
        }
        if let runner { return runner.exit }
        return lock.withLock { sweepers[processID] != nil ? .exited(0) : nil }
    }

    /// A child that survives SIGKILL (for example stuck in the kernel).
    var ignoresKill: Bool {
        get { lock.withLock { ignoresKillValue } }
        set { lock.withLock { ignoresKillValue = newValue } }
    }
    private var ignoresKillValue = false

    func killChild(_ processID: Int32) {
        guard !ignoresKill else { return }
        runner(for: processID)?.end(.signaled(SIGKILL))
    }

    func processes(ownedBy uid: UInt32) throws -> [Int32] {
        try lock.withLock {
            if listingFailureValue { throw TunnelInterfaceError.failed(errno: EIO) }
            return survivorsValue[uid] ?? []
        }
    }

    /// Answers for successive inspections of a process, used before the
    /// fixed `setInspected` answer.
    func queueInspections(_ answers: [InspectedProcess], for processID: Int32) {
        lock.withLock { inspectionQueue[processID] = answers }
    }

    /// Holds the first inspection of a launched runner (journal phase 2).
    var inspectGate: Gate? {
        get { lock.withLock { inspectGateValue } }
        set { lock.withLock { inspectGateValue = newValue } }
    }

    func inspect(_ processID: Int32) -> InspectedProcess? {
        let gate: Gate? = lock.withLock {
            guard launchUIDs[processID] != nil else { return nil }
            defer { inspectGateValue = nil }
            return inspectGateValue
        }
        gate?.wait()
        return lock.withLock {
            if var queued = inspectionQueue[processID], !queued.isEmpty {
                let next = queued.removeFirst()
                inspectionQueue[processID] = queued
                return next
            }
            if let inspected = inspectedValue[processID] { return inspected }
            guard let uid = launchUIDs[processID], !uninspectableValue else { return nil }
            return InspectedProcess(
                effectiveUID: uid,
                realUID: uid,
                identity: EngineProcessIdentity(processID: processID, startSeconds: 1_700_000_000, startMicroseconds: 1),
                executablePath: "/staged/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
            )
        }
    }

    func kill(_ processID: Int32) {
        lock.withLock {
            helperKills.append(processID)
            if !stubbornValue {
                for (uid, list) in survivorsValue { survivorsValue[uid] = list.filter { $0 != processID } }
            }
        }
    }
}

/// Real threads, and delayed work after the given delay.
struct TestScheduler: EngineScheduler {
    func run(_ work: @escaping @Sendable () -> Void) {
        Thread(block: work).start()
    }

    func run(after delay: Duration, _ work: @escaping @Sendable () -> Void) {
        // Longer than any test run: never due, and no thread sleeps for it.
        guard delay < .seconds(3_600) else { return }
        Thread {
            Thread.sleep(forTimeInterval: Double(delay.components.seconds) + Double(delay.components.attoseconds) / 1e18)
            work()
        }.start()
    }
}

/// Keeps back the work that was handed over since `hold`, until `release`.
/// After `letPass`, later work runs and the work held so far still waits.
final class HoldingScheduler: EngineScheduler, @unchecked Sendable {
    private let lock = NSLock()
    private var held: [@Sendable () -> Void] = []
    private var isHolding = false

    func hold() { lock.withLock { isHolding = true } }
    func letPass() { lock.withLock { isHolding = false } }

    var heldCount: Int { lock.withLock { held.count } }

    /// Does the work before it returns.
    func release() {
        let work = lock.withLock {
            isHolding = false
            defer { held = [] }
            return held
        }
        for item in work { item() }
    }

    func run(_ work: @escaping @Sendable () -> Void) {
        let isHeld = lock.withLock {
            if isHolding { held.append(work) }
            return isHolding
        }
        if !isHeld { TestScheduler().run(work) }
    }

    func run(after delay: Duration, _ work: @escaping @Sendable () -> Void) { TestScheduler().run(after: delay, work) }
}

/// A manually advanced clock.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var offset = Duration.zero
    private let base = ContinuousClock.now

    func advance(by duration: Duration) {
        lock.withLock { offset += duration }
    }

    var now: ContinuousClock.Instant { lock.withLock { base.advanced(by: offset) } }
}

/// Every double wired into one environment.
struct EngineHarness {
    let staging = FakeStaging()
    let openVPNStaging = FakeStaging(at: fakeStagedOpenVPNRunner)
    let interfaces = FakeInterfaces()
    let addresses = FakeAddressTable()
    let services = FakeNetworkServices()
    let directory = FakeDirectory()
    let channels = FakeChannels()
    let processes: FakeProcesses
    let routes = RouteTableDouble()
    /// Absent unless a test says otherwise.
    let presence = FakeInterfacePresence()
    let snapshot = FakeNetworkSnapshot()

    init() {
        processes = FakeProcesses(channels: channels)
    }

    func environment(stopTimeout: Duration = .milliseconds(200), now: (@Sendable () -> ContinuousClock.Instant)? = nil) -> EngineEnvironment {
        var environment = EngineEnvironment(
            staging: staging,
            interfaces: interfaces,
            addresses: addresses,
            directory: directory,
            processes: processes,
            channels: channels,
            scheduler: TestScheduler()
        )
        environment.openVPNStaging = openVPNStaging
        environment.stopTimeout = stopTimeout
        environment.reapTimeout = .milliseconds(500)
        // The periodic look at the routes runs only in tests that set its
        // interval. On a busy Mac another test can last longer than the real
        // 5 seconds, and its doubles do not answer that look.
        environment.routeCheckInterval = .seconds(3_600)
        environment.routes = routes
        environment.interfacePresence = presence
        environment.networkSnapshot = snapshot
        environment.networkServices = services
        if let now { environment.now = now }
        return environment
    }
}

// MARK: Requests and values

let fixtureCookie = Array("sentinel-cookie-0123".utf8)
let fixturePassphrase = Array("sentinel-passphrase".utf8)
let fixturePKCS12: [UInt8] = (0..<700).map { UInt8(truncatingIfNeeded: $0 &* 7) }
let fixtureGateway = IPAddressLiteral(rawValue: "203.0.113.1")!

func attempt(_ n: Int) -> AttemptID {
    AttemptID(rawValue: String(format: "0000a77e-0000-4000-8000-%012d", n))!
}

func startRequest(
    _ lease: CreatedLease,
    profile: ProfileID,
    attempt attemptID: AttemptID,
    withIdentity: Bool = false,
    capabilityBytes: [UInt8]? = nil,
    gateway: IPAddressLiteral = fixtureGateway,
    leftOut: [String] = [],
    added: [String] = [],
    names: [String] = [],
    servers: [String] = [],
    usesNames: Bool = true,
    usesRoutes: Bool = true,
    host: String = "vpn.example.com",
    allHosts: [String]? = nil
) throws -> EngineStartRequest {
    let identity: EngineClientIdentity? = withIdentity
        ? try EngineClientIdentity(passphrase: SecretBytes(copying: fixturePassphrase), pkcs12: SecretBytes(copying: fixturePKCS12))
        : nil
    let pin = ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!
    // The connection's own server when none are named; an empty list is not sent.
    let gateways = ProfileGateways(endpoints: try (allHosts ?? [host]).map { try VPNEndpoint(host: $0, port: 443) }, keys: [pin])
    return try EngineStartRequest(
        profileID: profile,
        leaseID: lease.leaseID,
        capability: try LeaseCapability(copying: capabilityBytes ?? lease.capabilityBytes),
        attemptID: attemptID,
        engineProtocol: withIdentity ? .anyConnect : .globalProtect,
        connectURL: EngineConnectURL(rawValue: "https://" + host)!,
        gatewayAddress: gateway,
        serverPin: pin,
        cookie: SecretBytes(copying: fixtureCookie),
        clientIdentity: identity,
        excludedRoutes: leftOut.map { IPPrefix(rawValue: $0)! },
        includedRoutes: added.map { IPPrefix(rawValue: $0)! },
        extraDomains: names.map { DNSDomain(rawValue: $0)! },
        dnsServers: servers.map { IPAddressLiteral(rawValue: $0)! },
        gateways: gateways,
        usesGatewayNames: usesNames,
        usesGatewayRoutes: usesRoutes
    )
}

func metadata(
    ipv4 address: String = "198.51.100.10",
    ipv6: String? = nil,
    dns: [String] = ["198.51.100.53"],
    gateway: IPAddressLiteral = fixtureGateway
) throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(
            address: IPAddressLiteral(rawValue: address)!,
            netmask: IPAddressLiteral(rawValue: "255.255.255.0")!
        ),
        ipv6: try ipv6.map { try IPv6Assignment(address: IPAddressLiteral(rawValue: $0)!, prefixLength: 64) },
        mtu: 1_400,
        dnsServers: dns.map { IPAddressLiteral(rawValue: $0)! },
        defaultDomain: nil,
        splitDNSDomains: [],
        ipv4SplitInclude: [],
        ipv4SplitExclude: [],
        ipv6SplitInclude: [],
        ipv6SplitExclude: [],
        gatewayAddress: gateway,
        overflow: []
    )
}

/// Answers interface presence from a test-chosen rule; absent by default.
final class FakeInterfacePresence: InterfacePresenceObserver, @unchecked Sendable {
    let lock = NSLock()
    private var rule: @Sendable (String) -> InterfacePresence = { _ in .absent }
    @Guarded private(set) var observed: [String] = []
    func answer(_ rule: @escaping @Sendable (String) -> InterfacePresence) { lock.withLock { self.rule = rule } }
    func observe(_ name: String) -> InterfacePresence {
        lock.withLock { observed.append(name); return rule(name) }
    }
    /// Names whose index cannot be read.
    private var unreadable: Set<String> = []
    func unreadableIndex(_ names: Set<String>) { lock.withLock { unreadable = names } }
    private var distinct = false
    /// Gives each tunnel its own index (`distinctIndex`) instead of 9.
    func useDistinctIndices() { lock.withLock { distinct = true } }
    /// `utunN` is index 1000 + N.
    static func distinctIndex(_ name: String) -> UInt32? {
        guard name.hasPrefix("utun"), let unit = UInt32(name.dropFirst(4)) else { return nil }
        return 1_000 + unit
    }
    /// Every fake tunnel is interface index 9 (or its distinct index),
    /// unless it is unreadable. The loopback is 1, never a tunnel's index.
    func index(of name: String) -> UInt32? {
        if name == "lo0" { return 1 }
        return lock.withLock { unreadable.contains(name) ? nil : distinct ? Self.distinctIndex(name) : 9 }
    }
}

/// Known-empty local networks and resolvers unless a test says otherwise;
/// `onRead` runs on every local-network read (once per replan), so a test can
/// change the world between checkpoints.
final class FakeNetworkSnapshot: NetworkSnapshotReader, @unchecked Sendable {
    let lock = NSLock()
    @Guarded var lans: [IPPrefix]? = []
    @Guarded var resolvers: [IPAddressLiteral]? = []
    @Guarded var onRead: (@Sendable (Int) -> Void)? = nil
    @Guarded private(set) var reads = 0
    /// Documentation ranges stand for private ones.
    @Guarded var yielding: @Sendable (IPPrefix) -> Bool = { $0.length >= 16 }
    func yields(_ network: IPPrefix) -> Bool { lock.withLock { yielding }(network) }
    func attachedSubnets() -> [IPPrefix]? {
        let (count, hook, value) = lock.withLock { reads += 1; return (reads, onRead, lans) }
        hook?(count)
        return value
    }
    /// The same networks, on interface 5.
    /// Runs once, after the next answer of `attachedNetworks` was taken.
    @Guarded var afterAttachedRead: (@Sendable () -> Void)? = nil
    func attachedNetworks() -> [LocalNetwork]? {
        let (answer, then) = lock.withLock {
            (attached ?? lans?.map { LocalNetwork(prefix: $0, interfaceIndex: 5) }, $afterAttachedRead.take())
        }
        then?()
        return answer
    }
    /// Set: what a read finds that comes after the plan's.
    @Guarded var attached: [LocalNetwork]? = nil
    func systemResolvers() -> [IPAddressLiteral]? { lock.withLock { resolvers } }
}

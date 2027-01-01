#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import RunnerTrust
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #4 M2 lane cases (authored for the combined root session; not run by
// any gate): two fixed lane profiles connected through one helper at once,
// each with its own gateway fixture, auth agent, utun and tunnel address,
// plus the kernel readback of a re-pointed protection route on owned feth
// interfaces. IPv4 documentation prefixes only.

/// One profile of an M2 case: its fixed agent slot, what its fixture pushes
/// and the tunnel address it assigns.
struct RootRouteSliceMember {
    let slot: Int
    let includes: [String]
    let tunnelAddress: String
    /// The ranges its profile leaves out.
    var leftOut: [String] = []
    /// Its gateway leaves a new connection unanswered once, and its agent
    /// asks for one when the lane signals it.
    var freezes = false
    /// Its gateway pushes slot A's DNS and stays for this many connections,
    /// so that an approval for it also holds for a later one.
    var connections: Int? = nil
    /// Its gateway pushes slot A's DNS, answers it from inside the tunnel, and
    /// stops and goes on answering when the lane says so.
    var silencesDNS = false
    /// Its gateway pushes names, so an approval in the app decides about them.
    var pushesNames: Bool { connections != nil || silencesDNS }
    /// Its gateway answers `FixtureCheckQuestion` from inside the tunnel.
    var answersCheck = false
    /// The servers behind its gateway, for each of its connections in turn.
    var websites: [WebsiteCheckServers] = []
    /// It stays for a case that can last longer than two minutes.
    var staysLong = false

    var profileID: ProfileID { AuthAgentSetup.profiles[slot]!.id }
}

enum RouteSliceMultiFailure: String, Error {
    case setup, connect, interface, disconnect, report, journal, routes, foreignChanged, baseline, inconclusive
    /// Measurement 18: a graded case proved exposure (its own record says so).
    case exposed
    /// The case saw something wrong other than an exposure; its own record
    /// says what. Thrown before the cleanup, whose failure replaces it.
    case caseFailed
}

/// The live parts of one connected member. Owned by the journey's resources.
final class RootRouteSliceParticipant {
    let member: RootRouteSliceMember
    let files: RootLaneFiles
    /// Of the present connection: a later one can get the same tunnel name.
    fileprivate(set) var recorder = RouteSliceStatusRecorder()
    /// What the next connection's agent is told beside the usual.
    var adjustAgent: (inout AuthAgentSetup) -> Void = { _ in }
    fileprivate var ready: RootGatewayReady?
    fileprivate var connectionCount = 0
    /// What the present connection's gateway serves.
    fileprivate(set) var website: WebsiteCheckServers?
    var gateway: (child: LaneChild, channel: Int32)?
    var agent: (child: LaneChild, channel: Int32)?
    var relay: RootAgentRelay?
    var interface: String?
    var launch: RootRuntimeProcesses.Launch?
    fileprivate var hasProbe = false
    init(member: RootRouteSliceMember, files: RootLaneFiles) { self.member = member; self.files = files }
}

/// What an M2 case drives: connect and disconnect each member in any order,
/// and read each member's latest network report from its own status replies.
final class RootRouteSliceMulti {
    let helper: LeaseCoordinator
    let environment: RootRuntimeEnvironment
    let resources: RootResources
    let participants: [RootRouteSliceParticipant]
    /// The helper's lane files root (its store, runners and journal).
    let root: String
    private let invoking: InvokingIdentity
    private let source: String
    private let fixture: String
    private let runner: URL
    private let identity: RunnerCodeIdentity
    private let cancellation: LaneCancellation

    init(helper: LeaseCoordinator, environment: RootRuntimeEnvironment, resources: RootResources, participants: [RootRouteSliceParticipant],
         root: String, invoking: InvokingIdentity, source: String, fixture: String, runner: URL, identity: RunnerCodeIdentity,
         cancellation: LaneCancellation) {
        self.helper = helper; self.environment = environment; self.resources = resources; self.participants = participants
        self.root = root; self.invoking = invoking; self.source = source; self.fixture = fixture; self.runner = runner
        self.identity = identity; self.cancellation = cancellation
    }

    /// Starts member `index`'s fixture and agent and waits for its tunnel:
    /// connected, a new owned utun carrying exactly its tunnel address, and a
    /// verified runner. Returns the utun's name.
    @discardableResult
    func connect(_ index: Int) throws -> String {
        let participant = participants[index], member = participant.member
        let interfacesBefore = resources.interfaceNames.count
        let launchesBefore = environment.processes.launched.count
        let (gateway, agent, relay, standing) = try begin(participant)
        // Last: the gateway waits only for a time for the sign-in, and one
        // that comes earlier stays in its listener's queue.
        if participant.connectionCount > 1, standing != nil {
            do { try LaneMessage(kind: .progress, body: Data("next-connection".utf8)).write(to: gateway.channel) }
            catch { reportGatewayEnding(gateway); throw error }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(120))
        while !relay.hasConnected && !relay.hasFailed && relay.terminalProgress == nil && ContinuousClock.now < deadline {
            guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
            guard try agent.child.poll() == nil else {
                reportGatewayEnding(gateway)
                throw journeyFailure("m2-agent-exited-before-connect", relay, as: .childExit)
            }
            guard try gateway.child.poll() == nil else {
                reportGatewayEnding(gateway)
                throw journeyFailure("m2-gateway-exited-before-connect", relay, as: .childExit)
            }
            Thread.sleep(forTimeInterval: 0.025)
        }
        guard relay.hasConnected, !relay.hasFailed, relay.terminalProgress == nil else {
            // The sign-in can have failed because the gateway ended.
            reportGatewayEnding(gateway)
            throw journeyFailure("m2-connect", relay)
        }
        try waitForTunnel(gateway)
        let launches = environment.processes.launched
        guard launches.count == launchesBefore + 1, let launch = launches.last,
              let process = environment.processes.inspect(launch.pid),
              process.realUID == launch.uid, process.effectiveUID == launch.uid,
              process.executablePath == launch.path else {
            throw noted(RootJourneyFailure.runnerIdentity, "new-runners-\(launches.count - launchesBefore)")
        }
        try RunnerVerifier.installed().verifyRunningProcess(launch.pid)
        try verifyRootStagedGeneration(launch.path, root: root)
        participant.launch = launch
        // By position: a member that connects again can get its old name.
        let added = resources.interfaceNames.dropFirst(interfacesBefore)
        guard added.count == 1, let name = added.first, if_nametoindex(name) != 0 else {
            throw noted(RouteSliceMultiFailure.interface, "new-interfaces-\(added.count)")
        }
        try KernelInterfaceSnapshot.read(name).requireHostAddresses([IPAddressLiteral(rawValue: member.tunnelAddress)!], mtu: 1400)
        participant.interface = name
        return name
    }

    /// The gateway's word that the tunnel stands. Any other whole word can be
    /// its last one.
    private func waitForTunnel(_ gateway: (child: LaneChild, channel: Int32)) throws {
        guard let message = try? LaneMessage.read(from: gateway.channel, deadline: .now.advanced(by: .seconds(15))) else {
            reportGatewayEnding(gateway)
            throw noted(AgentReadinessFailure.missingReady)
        }
        guard message.kind == .progress, message.body == Data("tunnel-established".utf8) else {
            reportGatewayEnding(gateway, read: message)
            throw noted(AgentReadinessFailure.malformedReady)
        }
    }

    /// Writes down the last word of a gateway that ended by itself. Only for a
    /// case that fails already; what it finds changes nothing in the result.
    private func reportGatewayEnding(_ gateway: (child: LaneChild, channel: Int32), read first: LaneMessage? = nil) {
        func ending(_ message: LaneMessage?) -> GatewayEnding? {
            guard let message, message.kind == .progress else { return nil }
            return GatewayEnding(text: String(decoding: message.body, as: UTF8.self))
        }
        var found = ending(first)
        // Before it there can be the word that a tunnel stands.
        for _ in 0..<2 where found == nil {
            guard let message = try? LaneMessage.read(from: gateway.channel, deadline: .now.advanced(by: .seconds(1))) else { break }
            found = ending(message)
        }
        // A gateway that still runs has no last word.
        let status = try? gateway.child.poll()
        if let found { ZeoVPNPrivilegedLane.report("gateway-ending", "observed", found.text) } else if let status, status != nil { ZeoVPNPrivilegedLane.report("gateway-ending", "observed", "reason-unknown") }
    }

    /// Member `index` signs in, and its start is refused by the helper, which
    /// starts nothing for it. Returns the helper's answer to the start. The
    /// gateway waits for a tunnel that never comes, and ends with an error.
    func refusedStart(_ index: Int) throws -> PrivilegedIPCErrorCode? {
        let participant = participants[index]
        let interfacesBefore = resources.interfaceNames.count, launchesBefore = environment.processes.launched.count
        let (gateway, agent, relay, _) = try begin(participant)
        func wait(_ limit: Duration, _ step: String, _ holds: () throws -> Bool) throws {
            let end = ContinuousClock.now.advanced(by: limit)
            while try !holds() {
                guard !cancellation.isRequested else { throw RootRunFailure.interrupted }
                guard ContinuousClock.now < end else { throw journeyFailure(step, relay) }
                Thread.sleep(forTimeInterval: 0.025)
            }
        }
        do {
            try wait(.seconds(60), "start-neither-refused-nor-made") { relay.hasConnected || relay.terminalProgress != nil || relay.hasFailed }
            guard !relay.hasConnected, relay.terminalProgress == .failed else { throw journeyFailure("start-not-refused", relay) }
            try relay.finish(expectedAgentFailure: true)
            try wait(.seconds(15), "refused-agent-remained") { try agent.child.poll() != nil }
            try wait(.seconds(30), "refused-gateway-remained") { try gateway.child.poll() != nil }
            guard environment.processes.launched.count == launchesBefore, resources.interfaceNames.count == interfacesBefore else {
                throw journeyFailure("refused-start-left-something", relay)
            }
        } catch {
            reportGatewayEnding(gateway)
            throw error
        }
        // A gateway that ended too early can look like a start that was refused.
        if participant.recorder.startRefusal == nil { reportGatewayEnding(gateway) }
        relay.invalidate()
        participant.agent = nil; participant.relay = nil; participant.gateway = nil; participant.ready = nil
        return participant.recorder.startRefusal
    }

    /// Starts a member's gateway, unless one for several connections still
    /// stands, and its agent, which then signs in.
    private func begin(_ participant: RootRouteSliceParticipant) throws
        -> (gateway: (child: LaneChild, channel: Int32), agent: (child: LaneChild, channel: Int32), relay: RootAgentRelay,
            standing: (child: LaneChild, channel: Int32)?) {
        let member = participant.member
        let files = participant.files
        // A member that connects again has its probe already.
        if !participant.hasProbe { try files.copyProbe(from: source, invokingUID: invoking.uid) }
        participant.hasProbe = true
        let gateway: (child: LaneChild, channel: Int32), ready: RootGatewayReady
        participant.recorder = RouteSliceStatusRecorder()
        // Only a gateway for several connections is still there.
        let standing = participant.gateway, known = participant.ready
        if let standing, let known { (gateway, ready) = (standing, known) } else {
            gateway = try spawnLaneDesktopChild(agent: false, files: files, resources: resources, invoking: invoking, source: source, fixture: fixture)
            participant.gateway = gateway
            var gatewaySetup: [String: Any] = ["directory": files.desktopPath, "clientCertificate": false,
                                               "splitIncludes": member.includes, "tunnelAddress": member.tunnelAddress]
            if member.freezes { gatewaySetup["freezes"] = true }
            if member.staysLong { gatewaySetup["longHold"] = true }
            if member.silencesDNS { gatewaySetup["fixtureDNS"] = true; gatewaySetup["silencesDNS"] = true }
            if member.answersCheck { gatewaySetup["answersCheck"] = true }
            participant.website = member.websites.indices.contains(participant.connectionCount) ? member.websites[participant.connectionCount] : nil
            if let website = participant.website { gatewaySetup["website"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode(website)) }
            if let connections = member.connections { gatewaySetup["fixtureDNS"] = true; gatewaySetup["connections"] = connections }
            try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject: gatewaySetup)).write(to: gateway.channel)
            let readyMessage = try LaneMessage.read(from: gateway.channel, deadline: .now.advanced(by: .seconds(15)))
            guard readyMessage.kind == .setup else { throw noted(RootJourneyFailure.gatewaySetup) }
            ready = try RootGatewayReady.decode(readyMessage.body, directory: files.desktopPath, certificate: false)
            participant.ready = ready
        }
        participant.connectionCount += 1
        let agent = try spawnLaneDesktopChild(agent: true, files: files, resources: resources, invoking: invoking, source: source,
                                              fixture: fixture)
        participant.agent = agent
        do { try waitForAgentReady(descriptor: agent.channel, lifetime: .seconds(15)) }
        catch { _ = try agent.child.killAndReap(); throw noted(error, "agent-not-ready") }
        guard let arm = identity.codeDirectoryHashes[.arm64], let x86 = identity.codeDirectoryHashes[.x86_64] else {
            throw noted(RootJourneyFailure.runnerIdentity)
        }
        var setup = AuthAgentSetup(directory: files.desktopPath, runner: runner.path, arm64Hash: arm.hex, x86Hash: x86.hex,
                                   host: ready.host, port: ready.port, pin: ready.pin, identityFile: nil)
        setup.profileSlot = member.slot
        if !member.leftOut.isEmpty { setup.leftOut = member.leftOut }
        if member.freezes { setup.longHold = true; setup.reconnectOnSignal = true }
        if member.pushesNames || member.staysLong { setup.longHold = true }
        participant.adjustAgent(&setup)
        let recorder = participant.recorder
        // An approval belongs to a user, so the helper must know who asks.
        let router = !member.pushesNames ? HelperServiceFactory.makeRouter(sharing: helper)
            : HelperServiceFactory.makeRouter(sharing: helper, clientUID: invoking.uid)
        let relay = RootAgentRelay(descriptor: agent.channel, router: router,
                                   observeReply: { try recorder.observe($0) })
        participant.relay = relay
        relay.start(lifetime: .seconds(setup.longHold == true ? 660 : 180))
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(setup)).write(to: agent.channel)
        return (gateway, agent, relay, standing)
    }

    /// Disconnects member `index` cooperatively and waits until its runner is
    /// reaped, its UID empty and its utun gone; then stops its fixture.
    func disconnect(_ index: Int) throws {
        let participant = participants[index]
        guard let agent = participant.agent, let relay = participant.relay, let gateway = participant.gateway,
              let launch = participant.launch, let interface = participant.interface else { throw noted(RouteSliceMultiFailure.disconnect) }
        let outcome = try agent.child.stop()
        guard outcome == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw noted(RootJourneyFailure.childExit, "agent-" + outcome.text) }
        try relay.finish()
        guard relay.terminalProgress == .disconnected else { throw noted(RootJourneyFailure.engineTeardown, relay.stateLabel) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        /// What is still there, in this order; nil when nothing is.
        func left() -> String? {
            if environment.processes.recordedExit(launch.pid) == nil { return "runner-not-reaped" }
            if if_nametoindex(interface) != 0 { return "interface-remains" }
            return (try? POSIXEngineProcesses().processes(ownedBy: launch.uid).isEmpty) == true ? nil : "processes-remain-or-unreadable"
        }
        while left() != nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        if let found = left() { throw noted(RootJourneyFailure.engineTeardown, found) }
        if participant.connectionCount >= participant.member.connections ?? 1 {
            do { try stopLaneFixture(gateway.child, channel: gateway.channel) } catch { reportGatewayEnding(gateway); throw error }
            participant.gateway = nil
            participant.ready = nil
        }
        relay.invalidate()
        participant.agent = nil
        participant.relay = nil
    }

    /// Member `index`'s latest up report satisfying `holds`, waiting up to 30 s.
    func report(_ index: Int, where holds: (EngineNetworkReport) -> Bool = { _ in true }) -> EngineNetworkReport? {
        let participant = participants[index]
        guard let interface = participant.interface else { return nil }
        let deadline = ContinuousClock.now.advanced(by: .seconds(30))
        while true {
            if let report = participant.recorder.report(for: interface, until: deadline), holds(report) { return report }
            guard ContinuousClock.now < deadline else { return nil }
            Thread.sleep(forTimeInterval: 0.05)
        }
    }

    /// Every member's runner reaped and utun gone, and no engine left.
    func requireAllGone() throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        while (helper.engineSupervisor.hasActiveEngines || !environment.processes.isClean) && ContinuousClock.now < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard !helper.engineSupervisor.hasActiveEngines else { throw noted(RootJourneyFailure.engineTeardown, "engine-remains") }
        guard environment.processes.isClean else { throw noted(RootJourneyFailure.engineTeardown, "processes-not-clean") }
        guard resources.interfaceNames.allSatisfy({ if_nametoindex($0) == 0 }) else { throw noted(RootJourneyFailure.engineTeardown, "interface-remains") }
    }
}

/// Runs one M2 case: one helper (a fresh lease store and production route
/// seams), one participant per member, `body` driving them. Cleanup stops
/// every child and engine, sweeps owned UIDs and removes every lane file,
/// also when `body` fails.
func rootRouteSliceMultiJourney(
    invoking: InvokingIdentity, source: String, owner: RootResources, fixture: String, runner: URL, identity: RunnerCodeIdentity,
    cancellation: LaneCancellation, members: [RootRouteSliceMember], extraResolvers: [IPAddressLiteral] = [],
    seams: (inout EngineEnvironment) -> Void = { _ in }, body: (RootRouteSliceMulti) throws -> Void
) throws {
    guard (1...3).contains(members.count), Set(members.map(\.slot)).count == members.count,
          Set(members.map(\.tunnelAddress)).count == members.count else { throw LaneMessageError.malformedHeader }
    try RootPreflight.check()
    let resources = try RootResources()
    let participants = try members.map { RootRouteSliceParticipant(member: $0, files: try owner.history.withholdingOnError { try RootLaneFiles(identity: invoking) }) }
    let helperFiles = participants[0].files
    let environment = RootRuntimeEnvironment(runner: runner, root: helperFiles.path, resources: resources,
                                             extraResolvers: extraResolvers, fixtureDNS: members.contains(where: \.pushesNames),
                                             seams: seams)
    var coordinator: LeaseCoordinator?
    func cleanUpOnce() throws {
        try resources.cleanUp(files: helperFiles, stopEngines: {}, enginesGone: {
            !(coordinator?.engineSupervisor.hasActiveEngines ?? false) && environment.processes.isClean
                && participants.allSatisfy { $0.relay?.hasEnded ?? true }
        }, sweep: { uid in
            guard let coordinator else { return (try? POSIXEngineProcesses().processes(ownedBy: uid).isEmpty) == true }
            return coordinator.engineSupervisor.sweep(uid: uid, gid: uid)
        })
        for participant in participants.dropFirst() { try participant.files.cleanUp() }
    }
    func cleanup() throws { try owner.history.attempt(cleanUpOnce) }
    owner.retainJourneyCleanup(cleanup)
    do {
        try RootPreflight.check()
        let helper = LeaseCoordinator(root: helperFiles.storePath, expectedOwnerUID: 0, random: SystemCapabilityRandomSource(),
                                      fileSystem: POSIXLeaseFileSystem(), engineEnvironment: environment.environment)
        coordinator = helper
        guard helper.currentHealth().mode == .active else { throw journeyFailure("m2-helper-not-active", nil) }
        try body(RootRouteSliceMulti(helper: helper, environment: environment, resources: resources, participants: participants,
                                     root: helperFiles.path, invoking: invoking, source: source, fixture: fixture, runner: runner,
                                     identity: identity, cancellation: cancellation))
        try cleanup()
        participants.forEach { $0.relay?.invalidate() }
    } catch {
        let failure = error
        do { try cleanup() }
        catch {
            participants.forEach { $0.relay?.invalidate() }
            report("m2-cleanup", "fail", "owned-resource-cleanup-incomplete")
            throw error
        }
        participants.forEach { $0.relay?.invalidate() }
        throw failure
    }
}

/// Kernel and journal evidence shared by the M2 cases.
enum RootRouteSliceMultiEvidence {
    static let second = IPPrefix(rawValue: "198.51.100.0/24")!
    static let third = IPPrefix(rawValue: "203.0.113.0/24")!
    static let thirdLow = IPPrefix(rawValue: "203.0.113.0/26")!
    /// The re-point case's second include and its own underlying route.
    static let thirdUpper = IPPrefix(rawValue: "203.0.113.32/27")!
    static let underlying = IPPrefix(rawValue: "203.0.113.0/25")!
    static var prefixes: [IPPrefix] { [second, third, thirdLow, thirdUpper, underlying] }
    /// The documentation resolver the protection case adds ahead of the
    /// machine's own: inside both of its members' includes.
    static let resolver = IPAddressLiteral(rawValue: "203.0.113.53")!
    static var resolverHost: IPPrefix { IPPrefix(rawValue: "203.0.113.53/32")! }
    /// The second one, of the case whose old protection is not removed.
    static let secondResolver = IPAddressLiteral(rawValue: "203.0.113.54")!
    static var secondResolverHost: IPPrefix { IPPrefix(rawValue: "203.0.113.54/32")! }
    static var hosts: [IPPrefix] { [resolverHost, secondResolverHost] }

    static func fixtureRows(_ routes: [KernelRoute]) -> [KernelRoute] {
        routes.filter { prefixes.contains($0.prefix) || hosts.contains($0.prefix) }
    }
    /// Defaults and marked rows outside every M2 fixture key.
    static func protected(_ routes: [KernelRoute]) -> [String] {
        routes.filter { $0.prefix.length == 0 || ($0.hasProtocolMarker && !prefixes.contains($0.prefix) && !hosts.contains($0.prefix)) }
            .map { "\($0.prefix.rawValue) \($0.gateway) \($0.interfaceIndex) \($0.flags)" }.sorted()
    }
    /// No fixture row, and no real system resolver inside a fixture prefix
    /// (the cases would then route the machine's DNS).
    static func requireBaseline() throws -> [String] {
        let routes = try RootRouteSliceEvidence.routes()
        guard fixtureRows(routes).isEmpty, let resolvers = SystemNetworkSnapshotReader().systemResolvers(),
              !resolvers.contains(where: { address in prefixes.contains { RoutePrefixArithmetic.contains($0, address: address) } })
        else { throw RouteSliceMultiFailure.baseline }
        return protected(routes)
    }
    /// Exactly one row for `prefix`: the slice tunnel route on `interface`.
    static func requireTunnelRoute(_ prefix: IPPrefix, on interface: String) throws {
        let index = if_nametoindex(interface)
        let rows = try RootRouteSliceEvidence.routes().filter { $0.prefix == prefix }
        guard index != 0, rows.count == 1, RootRouteSliceEvidence.tunnelRoute(prefix, index: index, in: rows) == .matching else {
            throw RouteSliceMultiFailure.routes
        }
    }
    /// The live journal: v5, one engine record per listed interface, each
    /// carrying exactly `protections[interface]` destinations.
    static func requireEngines(_ root: String, _ engines: [String: [String]]) throws {
        let (written, snapshot) = try RootRouteSliceEvidence.journal(root)
        let records = snapshot.leases.compactMap(\.engine)
        guard written == 5, records.count == engines.count, snapshot.quarantinedIdentities.isEmpty else { throw RouteSliceMultiFailure.journal }
        for record in records {
            guard let expected = engines["utun\(record.interfaceUnit)"],
                  (record.network?.protectionRoutes ?? []).map(\.destination).sorted() == expected.sorted(),
                  (record.network?.protectionRoutes ?? []).allSatisfy({ $0.phase == .applied }) else { throw RouteSliceMultiFailure.journal }
        }
    }
    /// After every member left: no fixture row, engine-free v2, defaults and
    /// marked rows as before.
    static func requireRestored(_ root: String, baseline: [String]) throws {
        let routes = try RootRouteSliceEvidence.routes()
        guard fixtureRows(routes).isEmpty else { throw RouteSliceCaseFailure.routesRemained }
        try RootRouteSliceEvidence.requireEngineFree(root)
        guard protected(routes) == baseline else { throw RouteSliceMultiFailure.foreignChanged }
    }
}

private func expect(_ holds: Bool, _ caseName: String, _ reason: String, _ failure: RouteSliceMultiFailure) throws {
    guard holds else { report(caseName, "fail", reason); throw failure }
}

/// `network-two-profiles`: Profile A pushes 198.51.100.0/24 and Profile B
/// 203.0.113.0/24 through one helper. With both up, each prefix is exactly
/// one row, the slice tunnel route on its own profile's utun; each report
/// shows one installed route and no skip; the v5 journal holds both engine
/// records and no protection. B leaves first: its row goes, A's stays and
/// A's journal record alone remains. After A leaves: no fixture row,
/// engine-free v2, defaults and marked rows unchanged.
func rootRouteSliceTwoProfiles(_ lane: RootRouteSliceMulti) throws {
    let name = "network-two-profiles"
    let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
    let a = try lane.connect(0), b = try lane.connect(1)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: a)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.third, on: b)
    for index in 0...1 {
        let report = lane.report(index) { $0.installedRouteCount == 1 }
        try expect(report.map { $0.skipped.isEmpty && $0.protectionRouteCount == 0 && $0.failure == nil } == true,
                   name, "report-\(index)-unexpected", .report)
    }
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: [], b: []])
    try lane.disconnect(1)
    try expect(!(try RootRouteSliceEvidence.routes()).contains { $0.prefix == RootRouteSliceMultiEvidence.third }, name, "b-row-remained", .routes)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: a)
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: []])
    try lane.disconnect(0)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    report(name, "pass", "two-profiles-own-tunnel-routes-concurrently-independent-disconnect-journal-v2-defaults-and-marked-rows-unchanged")
}

/// `network-takeover`: both profiles push 198.51.100.0/24. A connects first
/// and owns it on its utun; B's report skips it as owned by Profile A's ID,
/// with no failure, and B's utun has no row for it. A leaves: after A's utun
/// is gone, B's report shows the prefix installed with no skip and no
/// failure, and exactly one row stands, the slice tunnel route on B's utun.
/// The gap between A's removal and B's add is disclosed, not measured. After
/// B leaves: no fixture row, engine-free v2, defaults and marked rows
/// unchanged.
func rootRouteSliceTakeover(_ lane: RootRouteSliceMulti) throws {
    let name = "network-takeover"
    let prefix = RootRouteSliceMultiEvidence.second
    let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
    let a = try lane.connect(0), b = try lane.connect(1)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(prefix, on: a)
    let owner = lane.participants[0].member.profileID
    let skipped = lane.report(1) { $0.skipped == [.owned(prefix, by: owner)] }
    try expect(skipped.map { $0.installedRouteCount == 0 && $0.failure == nil } == true, name, "owner-skip-missing", .report)
    try lane.disconnect(0)
    let taken = lane.report(1) { $0.installedRouteCount == 1 && $0.skipped.isEmpty }
    try expect(taken?.failure == nil && taken != nil, name, "takeover-report-missing", .report)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(prefix, on: b)
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [b: []])
    try lane.disconnect(1)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    report(name, "pass", "second-profile-skipped-owned-prefix-then-took-it-over-after-release-journal-v2-defaults-and-marked-rows-unchanged")
}

/// `network-protection-routes`: the plan sees the documentation resolver
/// 203.0.113.53 ahead of the machine's own. A pushes 203.0.113.0/24 and B
/// 203.0.113.0/26, so both cover it under different keys. After A is up, one
/// host row 203.0.113.53/32 stands on the physical path (not on a helper
/// utun, marked by the helper) and A's journal record holds it applied.
/// After B is up the row is unchanged (same identity, never re-added) and B
/// shares it: B's report counts no protection of its own. A leaves: the row
/// still stands with the same identity and the record is under B's engine
/// alone. B leaves: the row is gone, the journal engine-free v2, defaults
/// and marked rows unchanged. The machine's DNS is never touched.
func rootRouteSliceProtectionRoutes(_ lane: RootRouteSliceMulti) throws {
    let name = "network-protection-routes"
    let host = RootRouteSliceMultiEvidence.resolverHost
    let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
    func protectionRow(tunnels: [String]) throws -> KernelRoute {
        let rows = try RootRouteSliceEvidence.routes().filter { $0.prefix == host && !$0.isScoped }
        let indices = tunnels.map { if_nametoindex($0) }
        guard rows.count == 1, let row = rows.first, row.hasProtocolMarker, !indices.contains(row.interfaceIndex) else {
            report(name, "fail", "protection-row-unexpected")
            throw RouteSliceMultiFailure.routes
        }
        return row
    }
    func identity(_ row: KernelRoute) -> String {
        "\(row.gateway) \(row.interfaceIndex) \(row.flags & ProtectionRouteMatcher.semanticFlags)"
    }
    let a = try lane.connect(0)
    let installed = try protectionRow(tunnels: [a])
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: [host.rawValue]])
    try expect(lane.report(0) { $0.installedRouteCount == 1 }?.protectionRouteCount == 1, name, "a-protection-count", .report)
    let b = try lane.connect(1)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.third, on: a)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.thirdLow, on: b)
    try expect(identity(try protectionRow(tunnels: [a, b])) == identity(installed), name, "row-changed-on-share", .routes)
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [a: [host.rawValue], b: []])
    let shared = lane.report(1) { $0.installedRouteCount == 1 }
    try expect(shared.map { $0.protectionRouteCount == 0 && $0.retainedProtectionCount == 0 && $0.skipped.isEmpty } == true,
               name, "b-shared-report", .report)
    try lane.disconnect(0)
    try expect(identity(try protectionRow(tunnels: [b])) == identity(installed), name, "row-changed-on-transfer", .routes)
    try RootRouteSliceMultiEvidence.requireEngines(lane.root, [b: [host.rawValue]])
    try expect(lane.report(1) { $0.retainedProtectionCount == 1 } != nil, name, "b-retained-count", .report)
    try lane.disconnect(1)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    report(name, "pass", "shared-resolver-protection-installed-once-transferred-on-release-removed-last-journal-v2-defaults-and-marked-rows-unchanged")
}

/// The M2 member pairs. Profile B always assigns the second tunnel address.
enum RootRouteSliceMultiCases {
    static let twoProfiles = [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24"], tunnelAddress: "192.0.2.10"),
                              RootRouteSliceMember(slot: 2, includes: ["203.0.113.0/24"], tunnelAddress: "192.0.2.11")]
    /// The same, and A's gateway answers one check.
    static let boundCheck = [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24"], tunnelAddress: "192.0.2.10", answersCheck: true),
                             RootRouteSliceMember(slot: 2, includes: ["203.0.113.0/24"], tunnelAddress: "192.0.2.11")]
    static let takeover = [RootRouteSliceMember(slot: 1, includes: ["198.51.100.0/24"], tunnelAddress: "192.0.2.10"),
                           RootRouteSliceMember(slot: 2, includes: ["198.51.100.0/24"], tunnelAddress: "192.0.2.11")]
    static let protection = [RootRouteSliceMember(slot: 1, includes: ["203.0.113.0/24"], tunnelAddress: "192.0.2.10"),
                             RootRouteSliceMember(slot: 2, includes: ["203.0.113.0/26"], tunnelAddress: "192.0.2.11")]
    /// Both cover 203.0.113.53 under disjoint keys, so B still needs the
    /// protection after A leaves.
    static let protectionRepoint = [RootRouteSliceMember(slot: 1, includes: ["203.0.113.0/26"], tunnelAddress: "192.0.2.10"),
                                    RootRouteSliceMember(slot: 2, includes: ["203.0.113.32/27"], tunnelAddress: "192.0.2.11")]
}

/// Creates two owned feth units, pairs them and brings both up, recording
/// each identity with `resources` first so its cleanup destroys exactly
/// those. Addresses are the caller's. A case that has destroyed a pair names
/// its units in `avoiding`: one unit is recorded once in a run.
func rootRouteSliceFethPair(_ resources: RootResources, caseName: String, avoiding used: [UInt32] = []) throws -> [(unit: UInt32, index: UInt32)] {
    var owned: [(unit: UInt32, index: UInt32)] = []
    for _ in 0..<2 {
        guard let unit = (UInt32(4096)...UInt32(4223)).first(where: { u in
            if_nametoindex("feth\(u)") == 0 && !used.contains(u) && !owned.contains(where: { $0.unit == u })
        }) else { throw RouteSliceCaseFailure.baseline }
        guard zeovpn_lane_feth_clone(unit, 1, 0) == 0 else { throw RouteSliceCaseFailure.unavailable }
        let index = if_nametoindex("feth\(unit)")
        guard index != 0 else { report(caseName, "fail", "feth-index-unverified"); throw RouteSliceCaseFailure.unavailable }
        try resources.recordFeth(unit: unit, index: index)
        owned.append((unit, index))
    }
    let pid = zeovpn_lane_spawn_feth_peer(owned[0].unit, owned[0].index, owned[1].unit, owned[1].index)
    guard pid > 0 else { throw RouteSliceCaseFailure.unavailable }
    let peer = LaneChild(pid: pid)
    try resources.record(peer, uid: nil)
    let peerDeadline = ContinuousClock.now.advanced(by: .seconds(5))
    while try peer.poll() == nil && ContinuousClock.now < peerDeadline { Thread.sleep(forTimeInterval: 0.01) }
    let peered = try peer.stop(grace: .seconds(2))
    guard peered.exitStatus == 0, !peered.forced else { throw RouteSliceCaseFailure.unavailable }
    for feth in owned { guard zeovpn_lane_feth_up(feth.unit, feth.index) == 0 else { throw RouteSliceCaseFailure.unavailable } }
    return owned
}

/// `network-repoint-readback`: the kernel facts live IPv4 re-pointing rests on,
/// on two owned, paired feth interfaces (192.0.2.20/24 and 198.51.100.20/24).
/// The production route table adds the host route 203.0.113.99/32 through
/// 192.0.2.1 on the first feth, exactly as a protection is written, and the
/// production matcher must read it back as matching. A same-kind change to
/// 192.0.2.2 on the same feth, then one to 198.51.100.1 on the second feth
/// (with the interface), must each read back as exactly the target (next
/// hop, interface, the helper's marker and static flags) with the previous
/// identity gone. A sampler dumps the table throughout each change; whether
/// any dump lacked the key is reported as a measurement, never as a pass.
/// The exact route is then deleted, the feths destroyed and the baseline
/// (defaults and marked rows) restored.
func rootRouteSliceRepointReadback(invoking: InvokingIdentity) throws {
    let name = "network-repoint-readback"
    let host = IPPrefix(rawValue: "203.0.113.99/32")!
    let original = try RootRouteSliceEvidence.routes()
    guard !original.contains(where: { $0.prefix == host }) else { throw RouteSliceCaseFailure.baseline }
    let protected = RootRouteSliceEvidence.protected(original)
    let resources = try RootResources()
    let files = try RootLaneFiles(identity: invoking)
    let table = POSIXRouteTable()
    func cleanup() throws {
        try resources.cleanUp(files: files, stopEngines: {}, enginesGone: { true }, sweep: { _ in true })
    }
    var owned: [(unit: UInt32, index: UInt32)] = []
    var installed: RouteRequest?
    do {
        owned = try rootRouteSliceFethPair(resources, caseName: name)
        guard zeovpn_lane_feth_address_id(owned[0].unit, owned[0].index, 0) == 0,
              zeovpn_lane_feth_address_id(owned[1].unit, owned[1].index, 1) == 0 else { throw RouteSliceCaseFailure.unavailable }
        let first = RouteRequest(prefix: host, gateway: .address(IPAddressLiteral(rawValue: "192.0.2.1")!), interfaceIndex: owned[0].index,
                                 scoped: false)
        let sameInterface = RouteRequest(prefix: host, gateway: .address(IPAddressLiteral(rawValue: "192.0.2.2")!),
                                         interfaceIndex: owned[0].index, scoped: false)
        let otherInterface = RouteRequest(prefix: host, gateway: .address(IPAddressLiteral(rawValue: "198.51.100.1")!),
                                          interfaceIndex: owned[1].index, scoped: false)
        func observe(_ request: RouteRequest) throws -> ProtectionRouteObservation {
            ProtectionRouteMatcher.observe(request, in: try RootRouteSliceEvidence.routes())
        }
        // The connected rows settle first, so each next hop is on-link.
        let settle = ContinuousClock.now.advanced(by: .seconds(5))
        while (try? table.add(first)) == nil && ContinuousClock.now < settle { Thread.sleep(forTimeInterval: 0.05) }
        installed = first
        try expect(try observe(first) == .matching, name, "add-readback-not-matching", .routes)
        for (label, previous, target) in [("same-interface", first, sameInterface), ("other-interface", sameInterface, otherInterface)] {
            let sampler = RouteKeySampler(key: host)
            sampler.start()
            let changed: Bool
            do { try table.change(target); changed = true } catch { changed = false }
            sampler.stop()
            report(name + "-" + label + "-window", "measured", sampler.sawAbsent ? "key-absent-in-a-dump" : "key-present-in-every-dump")
            try expect(changed, name, label + "-change-refused", .routes)
            installed = target
            try expect(try observe(target) == .matching, name, label + "-readback-not-target", .routes)
            try expect(try observe(previous) != .matching, name, label + "-previous-still-standing", .routes)
        }
        try table.delete(otherInterface)
        installed = nil
        try expect(!(try RootRouteSliceEvidence.routes()).contains { $0.prefix == host }, name, "route-remained", .routes)
        try cleanup()
        guard owned.allSatisfy({ if_nametoindex("feth\($0.unit)") == 0 }) else { throw RouteSliceCaseFailure.routesRemained }
        let after = try RootRouteSliceEvidence.routes()
        guard !after.contains(where: { $0.prefix == host }), RootRouteSliceEvidence.protected(after) == protected else {
            throw RouteSliceCaseFailure.foreignChanged
        }
        report(name, "pass", "same-kind-change-read-back-exactly-on-same-and-other-interface-route-removed-feths-removed-baseline-restored")
    } catch {
        let failure = error
        // An exact match only; destroying the feths purges anything left.
        if let installed, (try? ProtectionRouteMatcher.observe(installed, in: RootRouteSliceEvidence.routes())) == .matching {
            try? table.delete(installed)
        }
        do { try cleanup() }
        catch { report(name + "-cleanup", "fail", "owned-feth-cleanup-incomplete"); throw error }
        throw failure
    }
}

/// Dumps the IPv4 table in a loop until stopped, recording whether any dump
/// lacked `key`. `start` returns once the first dump completed.
final class RouteKeySampler: @unchecked Sendable {
    private let key: IPPrefix
    private let lock = NSLock()
    private var running = true
    private var absent = false
    private let first = DispatchSemaphore(value: 0)
    private let done = DispatchSemaphore(value: 0)
    init(key: IPPrefix) { self.key = key }
    var sawAbsent: Bool { lock.withLock { absent } }
    func start() {
        Thread { [self] in
            let table = POSIXRouteTable()
            var signalled = false
            while lock.withLock({ running }) {
                if let rows = try? table.routes(of: .ipv4), !rows.contains(where: { $0.prefix == key }) { lock.withLock { absent = true } }
                if !signalled { signalled = true; first.signal() }
            }
            if !signalled { first.signal() }
            done.signal()
        }.start()
        first.wait()
    }
    func stop() {
        lock.withLock { running = false }
        done.wait()
    }
}

/// `network-protection-repoint`: live re-pointing of a shared protection, on
/// connect and on release, over two owned feth interfaces: A at
/// 192.0.2.20/28 (next hop 192.0.2.17; the fixture tunnel hosts .10 and .11
/// stay outside it) and B at 198.51.100.20/24 (next hops .1 and .2). The case
/// owns the underlying route U 203.0.113.0/25, written by the production
/// route table (so marked, yet in no journal). Profile A pushes
/// 203.0.113.0/26 and B 203.0.113.32/27: both cover the documentation
/// resolver 203.0.113.53 under disjoint keys.
///
/// A connects with U via 198.51.100.1 on feth B: one protection row follows
/// U, journaled applied under A. U moves to 198.51.100.2; B connects: the row
/// is re-pointed in place to .2, A keeps holding the record and B shares it.
/// U moves to 192.0.2.17 on feth A; A leaves: the record transfers to B and
/// the row is re-pointed there. At each handoff both tunnel routes (or the
/// remaining one) and the exact applied journal entry are checked. B leaves:
/// the row is gone. U is deleted by exact match, the feths destroyed, and
/// the journal, defaults and marked rows read as before.
///
/// A sampler dumps the table through each re-pointing operation. Any
/// readable dump without exactly one row of an allowed old or new identity
/// fails the case. A window with a read error or without a valid dump on
/// each side of the operation (one completed before it, one begun after it)
/// and no violation is incomplete: the case then ends inconclusive after
/// its cleanup, never as a pass. U is changed or deleted only while it reads
/// back as exactly the identity this case wrote; otherwise it is preserved
/// and the case fails.
func rootRouteSliceProtectionRepoint(_ lane: RootRouteSliceMulti) throws {
    let name = "network-protection-repoint"
    typealias Evidence = RootRouteSliceMultiEvidence
    let host = Evidence.resolverHost
    let baseline = try Evidence.requireBaseline()
    let laneNets = ["192.0.2.16/28", "198.51.100.0/24"].map { IPPrefix(rawValue: $0)! }
    // Fixture keys and the real resolvers: nothing of the case's may already stand or route the machine's DNS.
    let before = try RootRouteSliceEvidence.routes()
    guard !before.contains(where: { row in Evidence.prefixes.contains(row.prefix) || row.prefix == host || laneNets.contains(row.prefix) }),
          let resolvers = SystemNetworkSnapshotReader().systemResolvers(),
          !resolvers.contains(where: { address in
              (laneNets + [Evidence.third]).contains { RoutePrefixArithmetic.contains($0, address: address) }
          })
    else { report(name, "fail", "fixture-key-or-resolver-preflight"); throw RouteSliceMultiFailure.baseline }

    let feths = try rootRouteSliceFethPair(lane.resources, caseName: name)
    let fethA = feths[0], fethB = feths[1]
    guard zeovpn_lane_feth_address_id(fethA.unit, fethA.index, 2) == 0,
          zeovpn_lane_feth_address_id(fethB.unit, fethB.index, 1) == 0 else { throw RouteSliceCaseFailure.unavailable }
    // Both connected subnets stand before anything connects.
    let settle = ContinuousClock.now.advanced(by: .seconds(5))
    func settled() -> Bool {
        guard let rows = try? RootRouteSliceEvidence.routes() else { return false }
        return rows.contains { $0.prefix == laneNets[0] && $0.interfaceIndex == fethA.index && !$0.isScoped }
            && rows.contains { $0.prefix == laneNets[1] && $0.interfaceIndex == fethB.index && !$0.isScoped }
    }
    while !settled() && ContinuousClock.now < settle { Thread.sleep(forTimeInterval: 0.05) }
    try expect(settled(), name, "feth-subnets-not-settled", .setup)

    let table = POSIXRouteTable()
    func via(_ gateway: String, _ index: UInt32, _ prefix: IPPrefix) -> RouteRequest {
        RouteRequest(prefix: prefix, gateway: .address(IPAddressLiteral(rawValue: gateway)!), interfaceIndex: index, scoped: false)
    }
    let first = via("198.51.100.1", fethB.index, Evidence.underlying)
    let second = via("198.51.100.2", fethB.index, Evidence.underlying)
    let third = via("192.0.2.17", fethA.index, Evidence.underlying)
    var underlying: RouteRequest?
    func observeUnderlying(_ request: RouteRequest) throws -> ProtectionRouteObservation {
        ProtectionRouteMatcher.observeTunnelRoute(request, in: try RootRouteSliceEvidence.routes())
    }
    /// U is touched only while it still reads back as exactly the identity
    /// this case last wrote. Anything else is preserved, reported, and the
    /// case fails without changing or deleting it.
    func requireOwned(_ expected: RouteRequest, _ label: String) throws {
        guard underlying == expected, (try? observeUnderlying(expected)) == .matching else {
            underlying = nil
            report(name, "fail", label + "-underlying-not-owned-preserved")
            throw RouteSliceMultiFailure.foreignChanged
        }
    }
    func move(_ previous: RouteRequest, to target: RouteRequest, _ label: String) throws {
        try requireOwned(previous, label)
        let changed: Bool
        do { try table.change(target); changed = true } catch { changed = false }
        try expect(changed, name, label + "-change-refused", .routes)
        underlying = target
        try expect(try observeUnderlying(target) == .matching, name, label + "-readback-not-target", .routes)
        try expect(try observeUnderlying(previous) != .matching, name, label + "-previous-still-standing", .routes)
    }
    /// The protection row and its journal record: one unscoped, marked row
    /// at the key with exactly `identity`, and the applied record with that
    /// next hop under `holder`'s engine alone.
    func requireProtection(_ identity: RouteRequest, holder: String, others: [String], _ label: String) throws {
        try expect(ProtectionRouteMatcher.observe(identity, in: try RootRouteSliceEvidence.routes()) == .matching,
                   name, label + "-row-not-expected-identity", .routes)
        guard case .address(let gateway, _) = identity.gateway else { throw RouteSliceMultiFailure.setup }
        let expected = LeaseJournalSnapshot.ProtectionRoute(
            destination: host.rawValue, gatewayKind: .address, gateway: gateway.rawValue, gatewayIndex: nil, gatewayScope: 0,
            interfaceIndex: identity.interfaceIndex, scoped: false, phase: .applied)
        let (written, snapshot) = try RootRouteSliceEvidence.journal(lane.root)
        let records = snapshot.leases.compactMap(\.engine)
        let byInterface = Dictionary(records.map { ("utun\($0.interfaceUnit)", $0.network?.protectionRoutes ?? []) }) { $1 }
        try expect(written == 5 && records.count == others.count + 1 && byInterface[holder] == [expected]
                   && others.allSatisfy { byInterface[$0] == [] }, name, label + "-journal-entry", .journal)
    }

    do {
        // Owned only once this case's own add succeeded: an exact row that
        // raced in after the preflight is never adopted.
        let addDeadline = ContinuousClock.now.advanced(by: .seconds(5))
        var added = false
        while !added && ContinuousClock.now < addDeadline {
            do { try table.add(first); added = true } catch { Thread.sleep(forTimeInterval: 0.05) }
        }
        try expect(added, name, "underlying-add-refused", .routes)
        underlying = first
        try expect(try observeUnderlying(first) == .matching, name, "underlying-add-not-matching", .routes)

        let a = try lane.connect(0)
        try Evidence.requireTunnelRoute(Evidence.thirdLow, on: a)
        let firstHop = via("198.51.100.1", fethB.index, host)
        try requireProtection(firstHop, holder: a, others: [], "a-connect")
        try expect(lane.report(0) { $0.installedRouteCount == 1 }?.protectionRouteCount == 1, name, "a-protection-count", .report)

        try move(first, to: second, "underlying-same-interface")
        let secondHop = via("198.51.100.2", fethB.index, host)
        let connectWindow = ProtectionRowSampler(allowed: [firstHop, secondHop])
        try connectWindow.start()
        let b: String
        do { b = try lane.connect(1) } catch { connectWindow.stop(); throw error }
        connectWindow.stop()
        try connectWindow.record(name + "-connect-window")
        try Evidence.requireTunnelRoute(Evidence.thirdLow, on: a)
        try Evidence.requireTunnelRoute(Evidence.thirdUpper, on: b)
        try requireProtection(secondHop, holder: a, others: [b], "b-connect")
        let shared = lane.report(1) { $0.installedRouteCount == 1 }
        try expect(shared.map { $0.skipped.isEmpty && $0.failure == nil } == true, name, "b-connect-report", .report)

        try move(second, to: third, "underlying-other-interface")
        let thirdHop = via("192.0.2.17", fethA.index, host)
        let releaseWindow = ProtectionRowSampler(allowed: [secondHop, thirdHop])
        try releaseWindow.start()
        do { try lane.disconnect(0) } catch { releaseWindow.stop(); throw error }
        releaseWindow.stop()
        try releaseWindow.record(name + "-release-window")
        try expect(!(try RootRouteSliceEvidence.routes()).contains { $0.prefix == Evidence.thirdLow }, name, "a-row-remained", .routes)
        try Evidence.requireTunnelRoute(Evidence.thirdUpper, on: b)
        try requireProtection(thirdHop, holder: b, others: [], "a-release")
        try expect(lane.report(1) { $0.retainedProtectionCount == 1 } != nil, name, "b-retained-count", .report)

        try lane.disconnect(1)
        try lane.requireAllGone()
        try expect(!(try RootRouteSliceEvidence.routes()).contains { $0.prefix == host }, name, "protection-row-remained", .routes)
        try requireOwned(third, "underlying-delete")
        try table.delete(third)
        underlying = nil
        for feth in feths where if_nametoindex("feth\(feth.unit)") == feth.index { _ = zeovpn_lane_feth_clone(feth.unit, 0, feth.index) }
        let gone = ContinuousClock.now.advanced(by: .seconds(5))
        while feths.contains(where: { if_nametoindex("feth\($0.unit)") != 0 }) && ContinuousClock.now < gone { Thread.sleep(forTimeInterval: 0.01) }
        try expect(feths.allSatisfy { if_nametoindex("feth\($0.unit)") == 0 }, name, "feth-remained", .routes)
        try Evidence.requireRestored(lane.root, baseline: baseline)
        // A violating window already failed the case; an incomplete one
        // (read errors or an unsampled side, no violation) is not a pass.
        guard connectWindow.held && releaseWindow.held else {
            report(name, "inconclusive", "sampler-window-incomplete-see-window-records-cleanup-and-baseline-restored")
            throw RouteSliceMultiFailure.inconclusive
        }
        report(name, "pass", "connect-and-release-repointed-in-place-holder-kept-then-transferred-journal-exact-row-removed-last-"
               + "every-sampled-dump-held-one-allowed-row-feths-removed-journal-v2-defaults-and-marked-rows-unchanged")
    } catch {
        let failure = error
        // An exact match only; the journey's cleanup destroys the feths, which purges anything left.
        if let underlying, (try? observeUnderlying(underlying)) == .matching { try? table.delete(underlying) }
        throw failure
    }
}

/// Dumps the IPv4 table in a loop through one operation. Each readable dump
/// must hold exactly one unscoped row at the protection key whose identity
/// (next hop, interface, the helper's marker and static flags) is one of
/// `allowed`; `allowed` names only physical interfaces, so a row on a helper
/// utun never matches. Counts readable dumps before the operation (the
/// first completes before `start` returns) and after it (begun after
/// `stop` was called), read errors and violating dumps.
final class ProtectionRowSampler: @unchecked Sendable {
    private let allowed: [RouteRequest]
    private let lock = NSLock()
    private var running = true
    private var ended = false
    private var before = 0, after = 0, readErrors = 0, violations = 0
    private let first = DispatchSemaphore(value: 0)
    private let done = DispatchSemaphore(value: 0)
    init(allowed: [RouteRequest]) { self.allowed = allowed }

    /// Readable throughout, sampled on both sides, and no violating dump.
    var held: Bool { lock.withLock { readErrors == 0 && before > 0 && after > 0 && violations == 0 } }

    /// Returns once one readable dump completed (2 s at most); throws when
    /// none did, so the operation never starts unsampled.
    func start() throws {
        Thread { [self] in
            let table = POSIXRouteTable()
            var signalled = false
            while true {
                let (live, late) = lock.withLock { (running, ended) }
                guard live else { break }
                let rows: [KernelRoute]
                do { rows = try table.routes(of: .ipv4) } catch { lock.withLock { readErrors += 1 }; continue }
                let ok = allowed.contains { ProtectionRouteMatcher.observe($0, in: rows) == .matching }
                lock.withLock {
                    if late { after += 1 } else { before += 1 }
                    if !ok { violations += 1 }
                }
                if !signalled { signalled = true; first.signal() }
                // Stop only once a dump begun after the operation completed.
                if late { lock.withLock { running = false } }
            }
            if !signalled { first.signal() }
            done.signal()
        }.start()
        let started = first.wait(timeout: .now() + 2) == .success && lock.withLock { before > 0 }
        guard started else { stop(); throw RouteSliceMultiFailure.setup }
    }

    /// Marks the operation over and waits (2 s at most) for a dump begun
    /// after it.
    func stop() {
        lock.withLock { ended = true }
        if done.wait(timeout: .now() + 2) == .timedOut {
            lock.withLock { running = false }
            done.wait()
        }
    }

    /// One window record. An observed violation wins over everything else
    /// and throws, so the case fails (after its cleanup); `inconclusive`
    /// means incomplete evidence (a read error or an unsampled side) with no
    /// violation observed.
    func record(_ caseID: String) throws {
        let (b, a, errors, bad) = lock.withLock { (before, after, readErrors, violations) }
        let counts = "-before-\(b)-after-\(a)-read-errors-\(errors)-violating-\(bad)"
        if bad > 0 {
            report(caseID, "fail", "dump-without-one-allowed-row" + counts)
            throw RouteSliceMultiFailure.routes
        } else if errors > 0 || b == 0 || a == 0 {
            report(caseID, "inconclusive", "unreadable-dump-or-unsampled-side" + counts)
        } else {
            report(caseID, "measured", "one-allowed-row-in-every-dump" + counts)
        }
    }
}
#endif

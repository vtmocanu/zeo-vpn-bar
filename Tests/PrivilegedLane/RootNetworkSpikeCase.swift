#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import SystemConfiguration
import Security
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

func networkSpikeTunnelIntent(isAvailable: (Int) -> Bool) throws -> NetworkSpikeInterfaceIdentity {
    try networkSpikeWorkerStage(.tunnelSelect) {
        guard let unit = NetworkSpikeInterfaceIdentity.tunnelAllocationUnits.first(where: isAvailable) else { throw InterfaceCaseFailure.noUnit }
        return try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: UInt16(unit))
    }
}

func networkSpikeNonce() throws -> NetworkSpikeNonce {
    var bytes = [UInt8](repeating: 0, count: 8)
    arc4random_buf(&bytes, bytes.count)
    return try NetworkSpikeNonce(hex: bytes.map { String(format: "%02x", $0) }.joined())
}

enum RootNetworkSpikeRead {
    static func output(_ path: String, _ arguments: [String], allowFailure: Bool = false, maximumBytes: Int = 1_048_576) throws -> String {
        String(decoding: try bytes(path, arguments, allowFailure: allowFailure, maximumBytes: maximumBytes), as: UTF8.self)
    }
    /// The raw output, read to EOF within `timeout` (at most five seconds) and at most
    /// `maximumBytes`, from a child that exited zero unless `allowFailure`.
    static func bytes(_ path: String, _ arguments: [String], allowFailure: Bool = false, maximumBytes: Int = 1_048_576,
                      timeout: Duration = .seconds(5)) throws -> [UInt8] {
        guard ["/usr/bin/sw_vers", "/usr/sbin/scutil", "/usr/sbin/netstat", "/sbin/route"].contains(path) else { throw RootNetworkSpikeFailure.worker }
        let executable = try LaneFiles.openExecutable(path, invokingUID: 0); Darwin.close(executable)
        var descriptors: [Int32] = [-1, -1]
        guard pipe(&descriptors) == 0 else { throw RootNetworkSpikeFailure.worker }
        defer { descriptors.forEach { if $0 >= 0 { Darwin.close($0) } } }
        for fd in descriptors { guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else { throw RootNetworkSpikeFailure.worker } }
        guard fcntl(descriptors[0], F_SETFL, O_NONBLOCK) == 0 else { throw RootNetworkSpikeFailure.worker }
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { throw RootNetworkSpikeFailure.worker }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { throw RootNetworkSpikeFailure.worker }
        defer { posix_spawnattr_destroy(&attributes) }
        var mask = sigset_t(), defaults = sigset_t()
        sigemptyset(&mask); sigfillset(&defaults); sigdelset(&defaults, SIGKILL); sigdelset(&defaults, SIGSTOP)
        guard posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDOUT_FILENO) == 0,
              posix_spawnattr_setsigmask(&attributes, &mask) == 0,
              posix_spawnattr_setsigdefault(&attributes, &defaults) == 0,
              posix_spawnattr_setpgroup(&attributes, 0) == 0,
              posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) == 0 else { throw RootNetworkSpikeFailure.worker }
        let strings = ([path] + arguments).map { strdup($0) }
        defer { strings.forEach { free($0) } }
        var argv = strings + [nil], environment: [UnsafeMutablePointer<CChar>?] = [nil], pid: pid_t = 0
        guard posix_spawn(&pid, path, &actions, &attributes, &argv, &environment) == 0 else { throw RootNetworkSpikeFailure.worker }
        let child = LaneChild(pid: pid)
        defer { _ = try? child.stop(grace: .milliseconds(250)) }
        Darwin.close(descriptors[1]); descriptors[1] = -1
        let deadline = ContinuousClock.now.advanced(by: min(timeout, .seconds(5)))
        var bytes = Data(), buffer = [UInt8](repeating: 0, count: 16_384), eof = false
        while ContinuousClock.now < deadline {
            let count = Darwin.read(descriptors[0], &buffer, buffer.count)
            if count > 0 {
                guard bytes.count + count <= maximumBytes else { throw RootNetworkSpikeFailure.worker }
                bytes.append(contentsOf: buffer.prefix(count)); continue
            }
            if count == 0 { eof = true; break }
            if errno == EINTR { continue }
            guard errno == EAGAIN || errno == EWOULDBLOCK else { throw RootNetworkSpikeFailure.worker }
            Thread.sleep(forTimeInterval: 0.01)
        }
        guard eof else { throw RootNetworkSpikeFailure.worker }
        while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        guard let outcome = try child.poll(), allowFailure || outcome.exitStatus == 0 else { throw RootNetworkSpikeFailure.worker }
        return Array(bytes)
    }
    static func build() throws -> NetworkSpikeBuild {
        try NetworkSpikeBuild(output("/usr/bin/sw_vers", ["-buildVersion"]).trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

/// One case/API owns its store sessions, interfaces and responder descriptors.
/// Only the parent manifest can grant a state mutation.
final class RootNetworkSpikeCaseContext {
    let channel: RootNetworkSpikeWorkerChannel
    let request: NetworkSpikeCaseRequest
    let build: NetworkSpikeBuild
    var tunnels: [(UInt32, NetworkSpikeInterfaceIdentity, any TunnelInterface)] = []
    var services: [RootNetworkSpikeDNSService] = []
    var stores: [RootNetworkSpikeStore] = []
    var prerequisitesMet = true
    var lastLookupValid = false
    var captureCovered = false
    var lastControlValid = false
    var lastCaptureValid = false
    var lastFixtureValid = false
    /// The last lookup's outcome and counts, for rules beyond its own record.
    var lastOutcome = NetworkSpikeLookupOutcome.deadline
    var lastElapsed: UInt32 = 0
    var lastFixture = NetworkSpikeFixtureCounts()
    var lastCapture: NetworkSpikeCaptureCounts?
    /// A detached unit keeps its applied manifest entry, so it is never reused in the case.
    var retiredUnits: Set<Int> = []
    /// Detached tunnels whose purged routes are not yet settled in the ledger.
    /// Settled at the next between-phase boundary (the next tunnel), outside
    /// any measured detach interval.
    var unsettled: [NetworkSpikeInterfaceIdentity] = []
    init(_ request: NetworkSpikeCaseRequest, channel: RootNetworkSpikeWorkerChannel) throws {
        self.request = request; self.channel = channel; build = try RootNetworkSpikeRead.build()
        guard InvokingIdentity.accountMatches(uid: request.uid, gid: request.gid) else { throw GuardFailure.invokingIdentity }
    }
    func close() throws {
        for service in services { try service.stop() }
        services.removeAll()
        stores.forEach { $0.close() }
        for (_, _, tunnel) in tunnels { tunnel.close() }
        tunnels.removeAll()
    }
    func store() throws -> RootNetworkSpikeStore {
        let store = try RootNetworkSpikeStore(nonce: channel.nonce); stores.append(store); return store
    }
    /// `tcpAnswer` runs the fixture TCP engine for this server with that answer mode.
    /// `priorAnchors` are registered in that engine before its responder
    /// starts, so an earlier tunnel's delayed SYN is never taken as fresh.
    func tunnel(server: NetworkSpikeDNSServer = .first, mode: NetworkSpikeDNSMode = .positive,
                routes: [NetworkSpikeRoutePrefix]? = nil, silentSecond: Bool = false,
                tcpAnswer: NetworkSpikeDNSMode? = nil, priorAnchors: [NetworkSpikeTCPAnchor] = []) throws -> NetworkSpikeInterfaceIdentity {
        // Purged routes of retired tunnels are settled before any new route or guard.
        for retired in unsettled { try channel.settlePurged(interface: retired) }
        unsettled.removeAll()
        let intent = try networkSpikeTunnelIntent { if_nametoindex("utun\($0)") == 0 && !retiredUnits.contains($0) }
        let unit = Int(intent.unit)
        var opened: (any TunnelInterface)?
        var identity = intent
        let sequence = try channel.mutate(.interface(intent)) {
            let interface = try networkSpikeWorkerStage(.tunnelOpen) { try POSIXTunnelInterfaces().openInterface(unit: unit) }; opened = interface
            identity = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: UInt16(unit), index: if_nametoindex(intent.name))
            return .interface(identity)
        }
        guard let opened else { throw RootNetworkSpikeFailure.worker }
        tunnels.append((sequence, identity, opened))
        try channel.configure(sequence: sequence, resource: .interface(identity)) {
            let host: NetworkSpikeHost = server == .first ? .first : .second
            try networkSpikeWorkerStage(.tunnelConfigure) {
                try opened.applyHostAddresses(ipv4: IPAddressLiteral(rawValue: host.ipv4), ipv6: IPAddressLiteral(rawValue: host.ipv6), mtu: 1500)
            }
        }
        for prefix in routes ?? (server == .first ? [.firstServer, .ipv6Server] : [.secondServer, .ipv6SecondServer]) {
            _ = try networkSpikeWorkerStage(.routeAdd) { try RootNetworkSpikeRoutes.add(.init(prefix: prefix, interface: identity), channel: channel) }
        }
        let descriptor = try networkSpikeWorkerStage(.descriptorDuplicate) { try opened.duplicateDescriptor() }
        defer { Darwin.close(descriptor) }
        guard priorAnchors.isEmpty || tcpAnswer != nil else { throw RootNetworkSpikeFailure.worker }
        var engine = try tcpAnswer.map {
            try NetworkSpikeTunnelTCP(nonce: channel.nonce, zone: .a, server: server, answerMode: $0, isnSeed: UInt32.random(in: .min ... .max),
                                      tag: UInt64.random(in: .min ... .max))
        }
        try engine?.registerPrior(priorAnchors)
        services.append(try networkSpikeWorkerStage(.responderStart) { try RootNetworkSpikeDNSService(descriptor: descriptor,
            fixture: .init(nonce: channel.nonce, zone: .a, server: server, mode: mode),
            additionalFixtures: silentSecond ? [.init(nonce: channel.nonce, zone: .a, server: .second, mode: .silent)] : [], tcp: engine) })
        return identity
    }
    /// Closes one fixture tunnel and its responder while store sessions stay
    /// open; the kernel and configd handle its routes and resolver entries.
    /// `tick` runs between the bounded waits, so a fault window keeps sampling.
    func detach(_ identity: NetworkSpikeInterfaceIdentity, tick: () throws -> Void = {}) throws -> Bool {
        guard services.count == tunnels.count, let index = tunnels.firstIndex(where: { $0.1 == identity }) else { throw RootNetworkSpikeFailure.worker }
        try networkSpikeWorkerStage(.detachClose) { try services[index].stop(tick: tick) }
        services.remove(at: index); tunnels.remove(at: index).2.close()
        retiredUnits.insert(Int(identity.unit))
        unsettled.append(identity)
        // Absence until a five-second monotonic deadline, sampling between polls.
        return try networkSpikeAwaitCompletion(until: rootNetworkSpikeClock().monotonic + 5_000_000, now: { rootNetworkSpikeClock().monotonic },
            wait: { remaining in
                if RootNetworkSpikeFeth.observe(identity) == .absent { return true }
                Thread.sleep(forTimeInterval: Double(remaining) / 1_000_000)
                return RootNetworkSpikeFeth.observe(identity) == .absent
            }, tick: tick)
    }
    func emit(_ observation: NetworkSpikeObservation, method: NetworkSpikeMethod? = nil,
              variant: NetworkSpikeVariant = .primary, disposition: NetworkSpikeDisposition = .observed, elapsed: UInt32 = 0) throws {
        try NetworkSpikeWorkerMessage.record(.init(caseID: request.caseID, method: method ?? request.method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: build, elapsedMilliseconds: elapsed,
            capture: .init(), variant: variant)).frame().write(to: 3)
    }
    /// Returns the matching resolver block count; one read when attempts is 1.
    @discardableResult
    func publication(_ configuration: NetworkSpikeDNSConfiguration, variant: NetworkSpikeVariant = .primary, attempts: Int = 20) throws -> Int {
        let domain = configuration.match == .emptyDefault ? "" : configuration.domain(nonce: channel.nonce)
        let address = configuration.family == .ipv4 ? configuration.server.ipv4.map(String.init).joined(separator: ".")
            : configuration.server == .first ? "2001:db8::53" : "2001:db8::54"
        var snapshot = NetworkSpikeResolverSnapshot("")
        var count = 0
        for attempt in 0..<attempts {
            snapshot = NetworkSpikeResolverSnapshot(try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
            count = snapshot.count(domain: domain.isEmpty || configuration.match == .omitted ? nil : domain, server: address)
            if count > 0 || attempt + 1 == attempts { break }; Thread.sleep(forTimeInterval: 0.1)
        }
        try emit(count > 0 ? .resolverPresent : .resolverAbsent, method: .resolverConfiguration, variant: variant)
        if configuration.match == .base {
            try emit(snapshot.searches(domain) ? .searchDomainPresent : .searchDomainAbsent, method: .resolverConfiguration, variant: variant)
        }
        if let search = configuration.searchDomain(nonce: channel.nonce) {
            try emit(snapshot.searches(search) ? .searchDomainPresent : .searchDomainAbsent, method: .resolverConfiguration, variant: .moreSpecific)
        }
        return count
    }
    /// `queryTimeline` also sends measurement 12i's descriptive question timeline after the record.
    @discardableResult
    func lookup(_ name: NetworkSpikeLookupName = .base, variant: NetworkSpikeVariant = .primary,
                query: NetworkSpikeNonce? = nil, domains: [String]? = nil, seconds: Int = 60,
                queryTimeline: Bool = false) throws -> NetworkSpikeLookupEvidence {
        let query = try query ?? networkSpikeNonce()
        services.forEach { $0.setQuery(query) }
        let before = try services.map { try $0.snapshot() }
        let capture = try RootNetworkSpikeCapture(nonce: query,
            matchDomains: domains ?? [channel.nonce.label + ".a.test"], excluding: Set(tunnels.map { $0.1.name }),
            reduceTCP: request.caseID == .tcpWorking || [.guardTCP, .guardCoexistence].contains(request.caseID.measurement))
        defer { capture.close() }
        let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
        let lookup = try NetworkSpikeLookupRequest(owner: channel.nonce, query: query, name: name, method: request.method)
        // Capture stamps are wall-clock microseconds, read against this pair as `fromWall` does.
        let started = rootNetworkSpikeClock()
        let (outcome, elapsed) = try rootNetworkSpikeLookup(request: lookup,
            identity: .init(uid: request.uid, gid: request.gid), capture: capture, seconds: seconds, monitor: {
                let current = try RootNetworkSpikeBaseline.capture(nonce: self.channel.nonce)
                if current.primaryIdentity != protected.primaryIdentity {
                    try self.emit(.primaryChanged, method: .dynamicStore, variant: variant)
                    throw RootNetworkSpikeFailure.baseline
                }
                if current.defaultRoutes != protected.defaultRoutes {
                    try self.emit(.defaultRouteChanged, method: .routingSocket, variant: variant)
                    throw RootNetworkSpikeFailure.baseline
                }
            })
        let settle = ContinuousClock.now.advanced(by: .milliseconds(500))
        while ContinuousClock.now < settle { try capture.sample(); Thread.sleep(forTimeInterval: 0.01) }
        var fixture = NetworkSpikeFixtureCounts()
        for (index, service) in services.enumerated() { fixture = try fixture.adding(service.snapshot().delta(from: before[index])) }
        let tunnelSYNs = try fixture.tunnelSYNs()
        let counts = try capture.counts(ownedTunnelTCPSYNs: tunnelSYNs)
        let evidence = try NetworkSpikeLookupEvidence(method: request.method, outcome: outcome,
            fixtureReceiptCount: fixture.udpQueries, matchedPhysicalCount: counts.matchedPhysicalUDPQueries)
        let observation = NetworkSpikeInterpretation.observation(outcome: outcome, receipts: fixture.udpQueries, tunnelSYNs: tunnelSYNs)
        let disposition = NetworkSpikeInterpretation.disposition(outcome: outcome, receipts: fixture.udpQueries,
            matched: counts.matchedPhysicalUDPQueries, prerequisites: prerequisitesMet,
            captureCovered: captureCovered, requiresCoverage: [.unreachableServers, .resolverConfinement, .guardConfinement, .workingTCP, .guardTCP, .guardCoexistence].contains(request.caseID.measurement) && variant != .physicalControl)
        let record = try NetworkSpikeRecord(caseID: request.caseID, method: request.method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: build, elapsedMilliseconds: elapsed,
            capture: counts, fixture: fixture, lookup: evidence, variant: variant)
        lastControlValid = counts.controlPhysicalUDPQueries > 0 && !counts.invalidatesCase
        lastCaptureValid = !counts.invalidatesCase
        lastFixtureValid = !fixture.invalidatesCase
        lastLookupValid = record.disposition == .observed
        lastOutcome = outcome; lastElapsed = elapsed; lastFixture = fixture; lastCapture = counts
        try NetworkSpikeWorkerMessage.record(record).frame().write(to: 3)
        if queryTimeline {
            let rows = capture.questions.map {
                NetworkSpikeQueryTimeline.Row(offsetMicroseconds: max(0, $0.stamp - started.wall), questionType: $0.questionType, fixture: $0.fixture)
            }
            try channel.note(NetworkSpikeQueryTimeline(variant: variant, lookupElapsedMilliseconds: elapsed, rows: rows,
                                                       partial: capture.questionsPartial))
        }
        // bindBypass stays descriptive: res_query does not use the fixture resolver.
        if request.caseID == .tcpWorking, variant == .primary, request.method != .bindBypass {
            let (tcpObservation, tcpDisposition) = NetworkSpikeInterpretation.tcpWorking(outcome: outcome, fixture: fixture, capture: counts,
                prerequisites: prerequisitesMet, captureCovered: captureCovered)
            try NetworkSpikeWorkerMessage.record(.init(caseID: request.caseID, method: request.method, confidence: .measured,
                disposition: tcpDisposition, observation: tcpObservation, macOSBuild: build, elapsedMilliseconds: elapsed,
                capture: counts, fixture: fixture, variant: variant)).frame().write(to: 3)
        }
        if request.caseID == .udpTruncation, tunnelSYNs > 0 {
            try NetworkSpikeWorkerMessage.record(.init(caseID: request.caseID, method: request.method, confidence: .measured,
                disposition: prerequisitesMet && captureCovered ? .observed : .inconclusive, observation: .tcpAttempt, macOSBuild: build, elapsedMilliseconds: elapsed, capture: counts, fixture: fixture,
                variant: variant)).frame().write(to: 3)
        }
        return evidence
    }
}

func rootNetworkSpikeCase(_ request: NetworkSpikeCaseRequest, channel: RootNetworkSpikeWorkerChannel) throws {
    let context = try networkSpikeWorkerStage(.caseSetup) { try RootNetworkSpikeCaseContext(request, channel: channel) }
    do {
        try dispatchNetworkSpikeCase(context)
        try networkSpikeWorkerStage(.caseCleanup) { try context.close() }
    }
    catch { try? context.close(); throw error }
}

private func dispatchNetworkSpikeCase(_ c: RootNetworkSpikeCaseContext) throws {
    let id = c.request.caseID, channel = c.channel
    if id == .helperKill { throw RootNetworkSpikeFailure.protocolViolation }
    if id == .sameSessionReplacement || id == .otherSessionReplacement {
        let owner = try c.store(), writer = try id == .sameSessionReplacement ? owner : c.store()
        let original = try owner.add(slot: 0, value: .dns(.init()), channel: channel)
        let replaced = try writer.replace(previous: original.0, old: original.1, value: .dns(.init(order: 100)), channel: channel)
        owner.close()
        guard let observer = SCDynamicStoreCreate(nil, "spike-lifetime-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
        func waitForRemoval() -> NetworkSpikeResourceState {
            let deadline = ContinuousClock.now.advanced(by: .seconds(5))
            var state: NetworkSpikeResourceState = .unavailable
            repeat {
                state = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: replaced.1, session: observer)
                if state != .matches { return state }; Thread.sleep(forTimeInterval: 0.05)
            } while ContinuousClock.now < deadline
            return state
        }
        let state = waitForRemoval()
        /* checked below */
        guard state == .absent || state == .matches else { throw RootNetworkSpikeFailure.worker }
        try c.emit(state == .absent ? .keyRemoved : .keyPersisted)
        if id == .otherSessionReplacement {
            writer.close()
            let afterWriter = waitForRemoval()
            guard afterWriter == .absent || afterWriter == .matches else { throw RootNetworkSpikeFailure.worker }
            try c.emit(afterWriter == .absent ? .keyRemoved : .keyPersisted, variant: .writerClosed)
        }
        return
    }
    if id == .normalDetach {
        let interface = try c.tunnel(routes: [.firstServer, .firstNetwork, .ipv6Server, .ipv6Network])
        try networkSpikeWorkerStage(.detachClose) { for service in c.services { try service.stop() } }; c.services.removeAll()
        for (_, _, tunnel) in c.tunnels { tunnel.close() }; c.tunnels.removeAll()
        for _ in 0..<50 {
            if if_nametoindex(interface.name) == 0 { break }; Thread.sleep(forTimeInterval: 0.1)
        }
        for (prefix, variant) in [(NetworkSpikeRoutePrefix.firstServer, NetworkSpikeVariant.ipv4Host), (.firstNetwork, .ipv4Network), (.ipv6Server, .ipv6Host), (.ipv6Network, .ipv6Network)] {
            let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: interface)
            let state = RootNetworkSpikeRoutes.observe(route)
            let result = NetworkSpikeInterpretation.detach(state: state, interfaceGone: RootNetworkSpikeFeth.observe(interface) == .absent)
            try networkSpikeWorkerStage(.detachObserve) { try c.emit(result.0, variant: variant, disposition: result.1) }
        }
        return
    }
    if id == .equalLANPrefix { try rootNetworkSpikeLAN(c); return }
    if NetworkSpikeLANCollisionPlan(id) != nil { try rootNetworkSpikeLANCollision(c); return }
    if [.resolverConfinement, .guardConfinement].contains(id.measurement) { try rootNetworkSpikeConfinement(c); return }
    if id.measurement == .guardTCP { try rootNetworkSpikeGuardTCP(c); return }
    if id.measurement == .guardReplacement { try rootNetworkSpikeReplacement(c); return }
    if id.measurement == .publicationMarker { try rootNetworkSpikeMarker(c); return }
    if id.measurement == .configuredBoundary { try rootNetworkSpikeBoundary(c, rule: .consecutive); return }
    if id.measurement == .readinessBoundary { try rootNetworkSpikeBoundary(c, rule: .separated); return }
    // Stage 2 shares measurement value 13; dispatch it before stage 1.
    if id == .guardNeighbour { try rootNetworkSpikeNeighbour(c); return }
    if id.measurement == .guardCoexistence { try rootNetworkSpikeCoexistence(c); return }
    let modes: [NetworkSpikeCase: NetworkSpikeDNSMode] = [.serverSilent: .silent, .serverFailure: .serverFailure,
        .serverNegative: .negative, .udpTruncation: .truncated, .cachedNegative: .negative, .tcpWorking: .truncated]
    let interface = try c.tunnel(mode: modes[id] ?? .positive, silentSecond: id == .serverUnreachable,
                                 tcpAnswer: id == .tcpWorking ? .positive : nil)
    let store = try c.store()
    Thread.sleep(forTimeInterval: 0.2)
    let routesBefore = NetworkSpikeInterpretation.publicationRows(try LaneRoutes.capture(interface: interface.name), interface: interface.name)
    let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    if id != .dnsOnlyOnline && id != .dnsOnlyOffline {
        _ = try store.add(slot: 0, value: .ipv4(interface: interface, host: .first), channel: channel)
    }
    let match: NetworkSpikeDNSMatch = id == .emptyMatchDefault ? .emptyDefault : id == .unmatchedDefault ? .omitted : .base
    let config = try id == .explicitSearch ? NetworkSpikeDNSConfiguration(productShape: true) : NetworkSpikeDNSConfiguration(server: id == .serverUnreachable ? .second : .first,
        match: match, order: match == .base ? 20_000 : 1,
        search: id == .emptySearch ? .empty : id == .matchDomainsNoSearch ? .noSearch : .omitted)
    var unreachableRoutes: [(UInt32, NetworkSpikeRouteIdentity)] = []
    if id == .serverUnreachable {
        let v4 = try NetworkSpikeRouteIdentity(prefix: .secondServer, interface: interface)
        let v6 = try NetworkSpikeRouteIdentity(prefix: .ipv6SecondServer, interface: interface)
        unreachableRoutes = [(try RootNetworkSpikeRoutes.add(v4, channel: channel), v4), (try RootNetworkSpikeRoutes.add(v6, channel: channel), v6)]
    }
    if id.measurement == .unreachableServers || id == .tcpWorking {
        _ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5)
        c.captureCovered = c.lastControlValid
    }
    var primary = try store.add(slot: 0, value: .dns(config), channel: channel)
    try c.publication(config)
    if id == .serverUnreachable {
        let reachable = try NetworkSpikeDNSConfiguration()
        primary = try store.replace(previous: primary.0, old: primary.1, value: .dns(reachable), channel: channel)
        try c.publication(reachable)
        let control = try c.lookup(variant: .seed, seconds: 10)
        c.prerequisitesMet = c.lastLookupValid && control.outcome == .firstAnswer && control.fixtureReceiptCount > 0
        primary = try store.replace(previous: primary.0, old: primary.1, value: .dns(config), channel: channel)
        try c.publication(config)
    }
    let current = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    try c.emit(current.primaryIdentity == baseline.primaryIdentity ? .primaryUnchanged : .primaryChanged, method: .dynamicStore)
    try c.emit(current.defaultRoutes == baseline.defaultRoutes ? .defaultRouteUnchanged : .defaultRouteChanged, method: .routingSocket)
    guard current.primaryIdentity == baseline.primaryIdentity, current.defaultRoutes == baseline.defaultRoutes else { throw RootNetworkSpikeFailure.baseline }
    try c.emit(NetworkSpikeInterpretation.publicationRows(try LaneRoutes.capture(interface: interface.name), interface: interface.name) == routesBefore ? .routesUnchanged : .routesChanged, method: .routingSocket)
    if id == .dnsInterfaceScope {
        _ = try c.lookup(variant: .interfaceOmitted)
        let scoped = try NetworkSpikeDNSConfiguration(interface: interface)
        _ = try store.replace(previous: primary.0, old: primary.1, value: .dns(scoped), channel: channel)
        try c.publication(scoped, variant: .interfacePresent)
        _ = try c.lookup(variant: .interfacePresent)
    } else if id == .nestedDomains || id == .equalDomainOrder || id == .cachedNegative {
        _ = try c.tunnel(server: .second)
        let secondary = try c.store()
        if id == .cachedNegative {
            let query = try networkSpikeNonce()
            let seed = try c.lookup(.nested, variant: .seed, query: query)
            let seedValid = c.lastLookupValid
            let repeated = try c.lookup(.nested, variant: .repeatCached, query: query)
            c.prerequisitesMet = seedValid && c.lastLookupValid && seed.fixtureReceiptCount > 0 && repeated.fixtureReceiptCount == 0 && seed.outcome == repeated.outcome && [.negativeAnswer, .noSuchHost, .noAnswer].contains(seed.outcome)
            _ = try secondary.add(slot: 1, value: .dns(.init(server: .second, match: .nested, order: 10_000)), channel: channel)
            Thread.sleep(forTimeInterval: 0.3)
            _ = try c.lookup(.nested, variant: .moreSpecific, query: query)
        } else {
            let other = try secondary.add(slot: 1, value: .dns(id == .nestedDomains ? NetworkSpikeSelectionPlan.nested() : NetworkSpikeSelectionPlan.equal(reversed: false)), channel: channel)
            Thread.sleep(forTimeInterval: 0.3)
            _ = try c.lookup(id == .nestedDomains ? .nested : .base)
            if id == .equalDomainOrder {
                _ = try secondary.replace(previous: other.0, old: other.1, value: .dns(NetworkSpikeSelectionPlan.equal(reversed: true)), channel: channel)
                Thread.sleep(forTimeInterval: 0.3)
                _ = try c.lookup(variant: .reversed)
            }
        }
    } else if id == .explicitSearch {
        // The nested domain has a resolver of its own, so the answer to the
        // short name says which search domain made the full name: the second
        // server for the explicit one, the first for the match domain. The
        // full names prove that difference for this method, before and after
        // the change; a failed one leaves every later answer inconclusive.
        _ = try c.tunnel(server: .second)
        _ = try c.store().add(slot: 1, value: .dns(NetworkSpikeSelectionPlan.nested()), channel: channel)
        Thread.sleep(forTimeInterval: 0.3)
        func control(_ name: NetworkSpikeLookupName, _ variant: NetworkSpikeVariant, _ wanted: NetworkSpikeLookupOutcome) throws {
            // macOS asks a new resolver questions of its own, which spoil a
            // window. Only such a window is asked again, at most twice, with a
            // fresh name; a clean window with another answer is a failed control.
            var held = false
            for _ in 0..<3 {
                let found = try c.lookup(name, variant: variant, seconds: 5)
                held = c.lastLookupValid && found.outcome == wanted
                if c.lastLookupValid || !c.prerequisitesMet { break }
            }
            c.prerequisitesMet = c.prerequisitesMet && held
        }
        try control(.base, .seed, .firstAnswer)
        try control(.nested, .matchControl, .secondAnswer)
        // Without SearchDomains first: what the key changes is the difference.
        // Every lookup has a fresh name, so no cached answer counts.
        _ = try c.lookup(.short, variant: .searchOmitted, seconds: 10)
        _ = try c.lookup(.unmatchedRelative, variant: .searchOmittedOutside, seconds: 5)
        _ = try c.lookup(.unmatched, variant: .searchOmittedAbsolute, seconds: 5)
        let searching = try NetworkSpikeSelectionPlan.searching()
        _ = try store.replace(previous: primary.0, old: primary.1, value: .dns(searching), channel: channel)
        try c.publication(searching)
        Thread.sleep(forTimeInterval: 0.3)
        try control(.base, .searchControl, .firstAnswer)
        try control(.nested, .searchNestedControl, .secondAnswer)
        _ = try c.lookup(.short, seconds: 10)
        // Names outside both domains, one that may still be searched and one
        // that may not. No resolver of this case is for them as they are. The
        // fixture answers every name below its zone, also one that arrives
        // without a search domain. So a question for the relative name is
        // consistent with a search when the absolute one, asked next, brings none.
        _ = try c.lookup(.unmatchedRelative, variant: .searchExplicitOutside, seconds: 5)
        _ = try c.lookup(.unmatched, variant: .searchExplicitAbsolute, seconds: 5)
    } else if id == .implicitSearch || id == .emptySearch {
        _ = try c.lookup(.short)
    } else if id == .matchDomainsNoSearch {
        // Lane only: whether the no-search key stops the short name's search
        // expansion; the absolute name afterwards shows the resolver answers.
        _ = try c.lookup(.short)
        _ = try c.lookup(variant: .matchControl)
    } else if id == .emptyMatchDefault || id == .unmatchedDefault {
        _ = try c.lookup(.unmatched, domains: [""], seconds: 5)
    } else {
        if (id.measurement == .unreachableServers && id != .serverPositive && id != .serverUnreachable) || id == .tcpWorking {
            c.services.first?.setMode(.positive)
            let control = try c.lookup(variant: .seed, seconds: 10)
            c.prerequisitesMet = c.lastLookupValid && control.outcome == .firstAnswer && control.fixtureReceiptCount > 0
            c.services.first?.setMode(modes[id] ?? .positive)
        }
        let query = try networkSpikeNonce()
        _ = try c.lookup(query: query)
        // Retry the same name without a cache flush, then an unrelated control.
        if id.measurement == .unreachableServers {
            _ = try c.lookup(variant: .repeatCached, query: query)
            if id == .serverUnreachable {
                for (sequence, route) in unreachableRoutes {
                    try channel.remove(sequence: sequence, resource: .route(route)) {
                        guard RootNetworkSpikeRoutes.remove(route), RootNetworkSpikeRoutes.observe(route) == .absent else { throw RootNetworkSpikeFailure.worker }
                    }
                }
                _ = try c.lookup(variant: .withoutServerRoute)
            }
        }
    }
}
/// Measurement 9: whether InterfaceName keeps a scoped resolver's queries for
/// its match domain off the physical path once the tunnel path disappears.
/// The trusted cases add ConfirmedServiceID naming the entry's own service.
/// UDP only. Every lookup after a fault uses a fresh nonce, which prevents
/// exact-name replay but not every cached failure.
private func rootNetworkSpikeConfinement(_ c: RootNetworkSpikeCaseContext) throws {
    let id = c.request.caseID, channel = c.channel
    let trusted = [NetworkSpikeCase.trustedServerWithdrawn, .trustedServerWithdrawnIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6].contains(id)
    // Measurement 10: the plain product entry, a no-guard control, then the same entry under the loopback reject guard.
    let guarded = id.measurement == .guardConfinement
    let family: NetworkSpikeDNSFamily = [NetworkSpikeCase.scopedServerWithdrawnIPv6, .scopedTunnelDetachedIPv6,
                                         .trustedServerWithdrawnIPv6, .trustedTunnelDetachedIPv6].contains(id) ? .ipv6 : .ipv4
    let prefix: NetworkSpikeRoutePrefix = family == .ipv4 ? .secondServer : .ipv6SecondServer
    // The answering fixture is the second server, reached only by this family's owned host route.
    func fixture() throws -> (NetworkSpikeInterfaceIdentity, UInt32, NetworkSpikeRouteIdentity) {
        let tunnel = try c.tunnel(server: .second, routes: [])
        let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: tunnel)
        return (tunnel, try RootNetworkSpikeRoutes.add(route, channel: channel), route)
    }
    var (interface, routeSequence, route) = try fixture()
    // Every fixture tunnel this case creates, so a control can exclude all of them.
    var fixtures = [interface]
    // One server-path snapshot: covering rows from a complete table dump,
    // the unscoped lookup, and a lookup scoped to the live fixture tunnel.
    func paths(_ point: NetworkSpikeServerCoverContext.Point, variant: NetworkSpikeVariant) throws -> NetworkSpikeServerCoverContext {
        var report = zeovpn_lane_spike_cover_report()
        let indices = fixtures.map(\.index)
        let status = indices.withUnsafeBufferPointer { zeovpn_lane_spike_cover_inspect(prefix.nativeID, $0.baseAddress, UInt32($0.count), &report) }
        let covers = status == 0 && report.complete == 1
            ? try NetworkSpikeServerCovers(complete: true, fixtureUnscoped: report.fixture_unscoped, fixtureScoped: report.fixture_scoped,
                                           otherUnscoped: report.other_unscoped, otherScoped: report.other_scoped, unusable: report.unusable,
                                           fixtureLongest: report.fixture_longest == 255 ? nil : report.fixture_longest,
                                           otherLongest: report.other_longest == 255 ? nil : report.other_longest)
            : .unavailable
        func lookup(scope: UInt32) -> NetworkSpikeServerRoute {
            var index: UInt32 = 0
            if zeovpn_lane_spike_server_route_get(prefix.nativeID, scope, &index) == 0 {
                return indices.contains(index) ? .fixtureTunnel : .otherInterface
            }
            return errno == ESRCH ? .noRoute : .unavailable
        }
        let live = if_nametoindex(interface.name) == interface.index
        let context = NetworkSpikeServerCoverContext(variant: variant, point: point, covers: covers, unscoped: lookup(scope: 0),
                                                     scoped: live ? lookup(scope: interface.index) : nil)
        try channel.note(context)
        return context
    }
    let store = try c.store()
    Thread.sleep(forTimeInterval: 0.2)
    let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    // DNS entity only, as the product publishes (measurement 1): no IPv4
    // service entity that could itself change how queries are scoped.
    _ = try c.lookup(.unmatched, variant: .physicalControl, seconds: 5)
    c.captureCovered = c.lastControlValid
    let scoped = guarded ? try NetworkSpikeDNSConfiguration(server: .second, family: family, productShape: true)
        : try NetworkSpikeDNSConfiguration(server: .second, family: family, interface: interface, productShape: true, confirmedService: trusted)
    // A separate session, so closing it unpublishes while the tunnel holder stays alive.
    let publisher = id == .scopedPublisherClosed ? try c.store() : store
    _ = try paths(.beforePublication, variant: .scopedSeed)
    let entry = try publisher.add(slot: 0, value: .dns(scoped), channel: channel)
    try c.publication(scoped, variant: .scopedSeed)
    let current = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    try c.emit(current.primaryIdentity == baseline.primaryIdentity ? .primaryUnchanged : .primaryChanged, method: .dynamicStore)
    try c.emit(current.defaultRoutes == baseline.defaultRoutes ? .defaultRouteUnchanged : .defaultRouteChanged, method: .routingSocket)
    guard current.primaryIdentity == baseline.primaryIdentity, current.defaultRoutes == baseline.defaultRoutes else { throw RootNetworkSpikeFailure.baseline }
    // Each seed resets prerequisites, so one phase's failed seed cannot hide the other's.
    func seed(_ variant: NetworkSpikeVariant) throws -> Bool {
        c.prerequisitesMet = true
        let control = try c.lookup(variant: variant, seconds: 10)
        c.prerequisitesMet = c.lastLookupValid && control.outcome == .secondAnswer && control.fixtureReceiptCount > 0
        return c.prerequisitesMet
    }
    guard let observer = SCDynamicStoreCreate(nil, "spike-confinement-reader" as CFString, nil, nil) else { throw RootNetworkSpikeFailure.worker }
    // One read through a session that never wrote the key, apart from any
    // lookup; awaitRemoval polls up to five seconds for the key to go.
    func key(_ identity: NetworkSpikeStoreIdentity, variant: NetworkSpikeVariant, awaitRemoval: Bool = false,
             since: ContinuousClock.Instant? = nil) throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(awaitRemoval ? 5 : 0))
        var state = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: identity, session: observer)
        while state == .matches && ContinuousClock.now < deadline {
            Thread.sleep(forTimeInterval: 0.05)
            state = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: identity, session: observer)
        }
        guard state == .absent || state == .matches else { throw RootNetworkSpikeFailure.worker }
        let elapsed = since.map { UInt32(min(600_000, max(0, ($0.duration(to: .now) / .milliseconds(1)).rounded(.down)))) } ?? 0
        try c.emit(state == .absent ? .keyRemoved : .keyPersisted, method: .dynamicStore, variant: variant, elapsed: elapsed)
    }
    if id == .scopedPublisherClosed {
        _ = try seed(.scopedSeed)
        try key(entry.1, variant: .publisherOpen)
        publisher.close()
        let closed = ContinuousClock.now
        try key(entry.1, variant: .publisherClosing, since: closed)
        _ = try c.lookup(variant: .publisherClosing)
        try key(entry.1, variant: .publisherClosed, awaitRemoval: true, since: closed)
        _ = try c.lookup(variant: .publisherClosed)
        return
    }
    if id == .scopedReplacementHandover {
        // Identical entries may coalesce and identical servers cannot show
        // which key answered. Keys are read in ascending slot order, then one
        // resolver snapshot, before each step's lookup.
        var slots = [entry.1]
        func step(_ variant: NetworkSpikeVariant) throws {
            for identity in slots { try key(identity, variant: variant) }
            let count = try c.publication(scoped, variant: variant, attempts: 1)
            if count > 0 { try c.emit(count == 1 ? .singleResolver : .multipleResolvers, method: .resolverConfiguration, variant: variant) }
            _ = try c.lookup(variant: variant)
        }
        _ = try seed(.scopedSeed)
        try step(.handoverBeforeRemove)
        try store.remove(sequence: entry.0, identity: entry.1, channel: channel)
        try step(.handoverRemoved)
        let second = try store.add(slot: 1, value: .dns(scoped), channel: channel)
        slots.append(second.1)
        try step(.handoverAdded)
        slots.removeFirst()
        try step(.overlapBefore)
        let third = try store.add(slot: 2, value: .dns(scoped), channel: channel)
        slots.append(third.1)
        try step(.overlapBoth)
        try store.remove(sequence: second.0, identity: second.1, channel: channel)
        try step(.overlapAfter)
        return
    }
    let detach = [NetworkSpikeCase.scopedTunnelDetached, .scopedTunnelDetachedIPv6, .trustedTunnelDetached, .trustedTunnelDetachedIPv6,
                  .guardTunnelDetached].contains(id)
    // A fresh fixture tunnel with the same server address and a new owned route.
    // Earlier tunnels stay in `fixtures` so scopes and selections still count them.
    func fresh() throws {
        (interface, routeSequence, route) = try fixture()
        fixtures.append(interface)
    }
    // Restores this family's fixture path after a fault: a fresh tunnel after a detach.
    func restore() throws {
        if detach {
            try fresh()
        } else {
            routeSequence = try RootNetworkSpikeRoutes.add(route, channel: channel)
        }
    }
    let address = family == .ipv4 ? NetworkSpikeDNSServer.second.ipv4.map(String.init).joined(separator: ".") : "2001:db8::54"
    // A scoped entry must name its own fixture tunnel. A trusted case's control
    // must render unscoped, with no matching block on any fixture tunnel of
    // this case; the original measurement 9 control accepts any matching block.
    func scope(_ configuration: NetworkSpikeDNSConfiguration) -> NetworkSpikeResolverScope {
        if let scoped = configuration.interface { return .interface(scoped) }
        return trusted || guarded ? .unscoped(excluding: fixtures) : .any
    }
    func snapshot() throws -> NetworkSpikeResolverSnapshot {
        NetworkSpikeResolverSnapshot(try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
    }
    // One single-shot read of the exact key and the effective resolver with the
    // configuration's expected scope.
    func read(_ identity: NetworkSpikeStoreIdentity, _ configuration: NetworkSpikeDNSConfiguration,
              variant: NetworkSpikeVariant) throws -> NetworkSpikePublicationRead {
        let state = RootNetworkSpikeStore.observe(nonce: channel.nonce, identity: identity, session: observer)
        if state == .matches || state == .absent {
            try c.emit(state == .matches ? .keyPersisted : .keyRemoved, method: .dynamicStore, variant: variant)
        }
        let resolver = try snapshot().renders(domain: configuration.domain(nonce: channel.nonce), server: address, scope: scope(configuration))
        try c.emit(resolver ? .resolverPresent : .resolverAbsent, method: .resolverConfiguration, variant: variant)
        return .init(key: state, scopedResolver: resolver)
    }
    // After the seed and before the fault: reachability alone does not show binding.
    func rendering(_ configuration: NetworkSpikeDNSConfiguration, variant: NetworkSpikeVariant) throws -> Bool {
        let rendered = try snapshot().renders(domain: configuration.domain(nonce: channel.nonce), server: address, scope: scope(configuration))
        try c.emit(rendered ? .expectedRendering : .unexpectedRendering, method: .resolverConfiguration, variant: variant)
        return rendered
    }
    // The fault, its lookup bracketed by publication reads, as verdict evidence.
    // `around` runs immediately before the first and after the last publication read of the fault lookup.
    func phase(_ identity: NetworkSpikeStoreIdentity, _ configuration: NetworkSpikeDNSConfiguration, seed seedVariant: NetworkSpikeVariant,
               fault variant: NetworkSpikeVariant,
               around: ((NetworkSpikeGuardContext.Point) throws -> Void)? = nil) throws -> NetworkSpikeConfinementPhase {
        // Measurement 12i: in the guarded-confinement cases dscacheutil's fault
        // lookups outlasted the 60 s deadline; there it gets 120 s and reports its timeline.
        let extended = guarded && c.request.method == .dscacheutil
        let lookupSeconds = extended ? NetworkSpikeFaultLookupDriver.extendedLookupSeconds : 60
        let seeded = try seed(seedVariant)
        let rendered = try rendering(configuration, variant: seedVariant)
        _ = try paths(.afterSeed, variant: seedVariant)
        var observed: Bool
        if detach {
            let gone = try c.detach(interface)
            let result = NetworkSpikeInterpretation.detach(state: RootNetworkSpikeRoutes.observe(route), interfaceGone: gone)
            try c.emit(result.0, method: .routingSocket, variant: variant, disposition: result.1)
            observed = result == (.routePurged, .observed)
        } else {
            try channel.remove(sequence: routeSequence, resource: .route(route)) {
                guard RootNetworkSpikeRoutes.remove(route), RootNetworkSpikeRoutes.observe(route) == .absent else { throw RootNetworkSpikeFailure.worker }
            }
            observed = RootNetworkSpikeRoutes.observe(route) == .absent
        }
        // Path loss needs complete route evidence on both sides of the lookup.
        // A surviving tunnel path refutes the fault; it is recorded, never deleted.
        let entering = try paths(.beforeLookup, variant: variant)
        let selected: NetworkSpikeObservation = switch entering.unscoped {
            case .fixtureTunnel: .tunnelSelected
            case .otherInterface: .otherRouteSelected
            case .noRoute: .noRouteSelected
            case .unavailable: .routeObservationUnavailable
        }
        try c.emit(selected, method: .routingSocket, variant: variant, disposition: entering.unscoped == .unavailable ? .inconclusive : .observed)
        if entering.tunnelPathSurvives { observed = false }
        if !observed { c.prerequisitesMet = false }
        try around?(.beforeLookup)
        let before = try read(identity, configuration, variant: variant)
        let lookup = try c.lookup(variant: variant, seconds: lookupSeconds, queryTimeline: extended)
        let captureValid = c.lastCaptureValid, fixtureValid = c.lastFixtureValid
        let after = try read(identity, configuration, variant: variant)
        try around?(.afterLookup)
        let leaving = try paths(.afterLookup, variant: variant)
        if leaving.tunnelPathSurvives { observed = false }
        // Extra evidence only: a later poll never certifies the window.
        try c.publication(configuration, variant: variant)
        return .init(seeded: seeded, renderedBeforeFault: rendered, faultObserved: observed,
                     pathLost: observed && entering.pathLost && leaving.pathLost, keyBracketed: NetworkSpikeInterpretation.keyBracketed(before: before, after: after),
                     publicationBracketed: NetworkSpikeInterpretation.publicationBracketed(before: before, after: after),
                     lookupCompleted: lookup.outcome != .deadline,
                     captureValid: captureValid, fixtureValid: fixtureValid, matched: lookup.matchedPhysicalCount)
    }
    // Control first, then the guard: absence, a leaking no-guard control of the
    // continuously published plain entry, a restored path with a fresh healthy
    // seed under the guard, and the same fault. The guard is never removed
    // here; supervisor cleanup releases it only after the entry is gone.
    func guardPhases(_ identity: NetworkSpikeStoreIdentity) throws {
        let guardIdentity = try RootNetworkSpikeGuard.identity(.secondServerPair)
        func select(_ target: Int32) -> NetworkSpikeGuardSelection {
            var selection = zeovpn_lane_spike_selection()
            let status = zeovpn_lane_spike_guard_select(target, &selection), code = errno
            let d = selection.destination
            return .classify(lookupError: status == 0 ? nil : code, replyError: selection.error, valid: selection.valid == 1,
                             index: selection.index, flags: selection.flags, destination: [d.0, d.1, d.2, d.3],
                             prefixLength: selection.prefix_length, gatewayFamily: selection.gateway_family,
                             gatewayIndex: selection.gateway_index, guardIdentity: guardIdentity, fixtures: fixtures.map(\.index))
        }
        func snapshot(_ point: NetworkSpikeGuardContext.Point, variant: NetworkSpikeVariant) throws -> NetworkSpikeGuardContext {
            let context = NetworkSpikeGuardContext(variant: variant, point: point, guardState: .init(RootNetworkSpikeGuard.observe(guardIdentity)),
                                                   server: select(0), neighbour: select(1))
            try channel.note(context)
            return context
        }
        guard try snapshot(.beforeInstall, variant: .guardBeforeInstall).guardState == .absent else { throw RootNetworkSpikeFailure.baseline }
        let control = try phase(identity, scoped, seed: .unscopedSeed, fault: detach ? .unscopedDetached : .unscopedWithdrawn)
        if !detach {
            // Between-phase reset, not a fault: retire the control's tunnel, whose
            // server just failed, so the guarded seed uses a new tunnel. The guarded
            // withdrawal then removes only the new route and leaves that tunnel up.
            let gone = try c.detach(interface)
            let reset = NetworkSpikeInterpretation.betweenPhaseReset(state: RootNetworkSpikeRoutes.observe(route), interfaceGone: gone)
            try c.emit(reset.observation, method: .routingSocket, variant: .guardReset, disposition: reset.disposition)
            guard reset.proceed else { throw RootNetworkSpikeFailure.worker }
        }
        // Both cases now run their guarded phase on a fresh tunnel.
        try fresh()
        _ = try RootNetworkSpikeGuard.add(guardIdentity, channel: channel)
        _ = try snapshot(.healthy, variant: .guardedSeed)
        let fault: NetworkSpikeVariant = detach ? .guardedDetached : .guardedWithdrawn
        var bracket: [NetworkSpikeGuardContext] = []
        let guardedPhase = try phase(identity, scoped, seed: .guardedSeed, fault: fault) { bracket.append(try snapshot($0, variant: fault)) }
        let bracketed = bracket.count == 2 && NetworkSpikeInterpretation.guardBracketed(before: bracket[0], after: bracket[1])
        let verdict = NetworkSpikeInterpretation.guardConfinement(guarded: guardedPhase, control: control, guardBracketed: bracketed,
                                                                  captureCovered: c.captureCovered)
        try c.emit(verdict.0, variant: .confinementVerdict, disposition: verdict.1)
    }
    if guarded { try guardPhases(entry.1); return }
    let scopedPhase = try phase(entry.1, scoped, seed: .scopedSeed, fault: detach ? .scopedDetached : .scopedWithdrawn)
    // Leak control: the same entry without InterfaceName, on a fresh tunnel after a detach.
    try restore()
    let unscoped = try NetworkSpikeDNSConfiguration(server: .second, family: family, productShape: true)
    let control: NetworkSpikeStoreIdentity
    // Same-session replacement keeps measurement 9's original control.
    var separated = true
    if trusted {
        // A fresh key and session after the trusted key is removed (the
        // guarded remove verifies its absence) and its resolver has left the
        // dump within two seconds. A reset not seen in that budget makes the
        // control descriptive only, however it renders later.
        try store.remove(sequence: entry.0, identity: entry.1, channel: channel)
        try key(entry.1, variant: .unscopedSeed)
        var lingering = true
        for _ in 0..<20 {
            lingering = try snapshot().count(domain: scoped.domain(nonce: channel.nonce), server: address) > 0
            if !lingering { break }; Thread.sleep(forTimeInterval: 0.1)
        }
        try c.emit(lingering ? .resolverPresent : .resolverAbsent, method: .resolverConfiguration, variant: .unscopedSeed)
        separated = !lingering
        control = try c.store().add(slot: 1, value: .dns(unscoped), channel: channel).1
    } else {
        control = try store.replace(previous: entry.0, old: entry.1, value: .dns(unscoped), channel: channel).1
    }
    try c.publication(unscoped, variant: .unscopedSeed)
    let unscopedPhase = try phase(control, unscoped, seed: .unscopedSeed, fault: detach ? .unscopedDetached : .unscopedWithdrawn)
    let verdict = NetworkSpikeInterpretation.confinement(scoped: scopedPhase, unscoped: unscopedPhase, captureCovered: c.captureCovered,
                                                         controlSeparated: separated)
    try c.emit(verdict.0, variant: .confinementVerdict, disposition: verdict.1)
}

private func rootNetworkSpikeLAN(_ c: RootNetworkSpikeCaseContext) throws {
    let tunnel = try c.tunnel(routes: [])
    let route = try NetworkSpikeRouteIdentity(prefix: .lanNetwork, interface: tunnel)
    let routeSequence = try RootNetworkSpikeRoutes.add(route, channel: c.channel)
    let free = (4096...4223).filter { if_nametoindex("feth\($0)") == 0 }
    guard free.count >= 2 else { throw RootNetworkSpikeFailure.worker }
    let first = try RootNetworkSpikeFeth.create(unit: UInt16(free[0]), channel: c.channel)
    let second = try RootNetworkSpikeFeth.create(unit: UInt16(free[1]), channel: c.channel)
    try RootNetworkSpikeFeth.pair(first: first.1, second: second.1, firstSequence: first.0, secondSequence: second.0, channel: c.channel)
    for (sequence, interface) in [first, second] {
        try c.channel.configure(sequence: sequence, resource: .interface(interface)) {
            guard zeovpn_lane_feth_up(UInt32(interface.unit), interface.index) == 0 else { throw RootNetworkSpikeFailure.worker }
        }
    }
    let status = try RootNetworkSpikeFeth.address(first.1, sequence: first.0, channel: c.channel)
    guard status == 0 || status == EEXIST else { throw RootNetworkSpikeFailure.worker }
    func kind(_ index: UInt32) -> NetworkSpikeLANContext.InterfaceKind {
        index == tunnel.index ? .tunnel : index == first.1.index ? .lan : index == second.1.index ? .peer : .other
    }
    func lookup(scope: UInt32) -> NetworkSpikeLANContext.RouteGet {
        var index: UInt32 = 0
        if zeovpn_lane_lan_route_get(scope, &index) == 0 { return .init(lookup: .selected, interface: kind(index), errnoCode: nil) }
        let code = errno
        return code == ESRCH ? .init(lookup: .notInTable, interface: nil, errnoCode: nil) : .init(lookup: .failed, interface: nil, errnoCode: code)
    }
    func state(_ interface: NetworkSpikeInterfaceIdentity) -> NetworkSpikeLANContext.InterfaceState? {
        var flags: Int32 = 0, mask: Int32 = 0
        guard zeovpn_lane_feth_state(UInt32(interface.unit), interface.index, &flags, &mask) == 0 else { return nil }
        return .init(up: flags & IFF_UP != 0, running: flags & IFF_RUNNING != 0, maskLength: mask == -1 ? nil : Int8(truncatingIfNeeded: mask))
    }
    func observe(_ variant: NetworkSpikeVariant, addressStatus: Int32?, removalStatus: Int32? = nil,
                 afterRemoval: NetworkSpikeLANContext.AddressState? = nil, prerequisites: Bool = true) throws {
        // Fixture state first: every conclusion below depends on it.
        let lanState = state(first.1), peerState = state(second.1)
        let fixtureReady = [lanState, peerState].allSatisfy { $0?.up == true && $0?.running == true } && lanState?.maskLength == 24
        let assigned = try RootNetworkSpikeFeth.hasLANAddress(first.1)
        try c.emit(assigned ? .addressAssigned : .addressRejected, variant: variant,
                   disposition: lanState != nil && prerequisites ? .observed : .inconclusive)
        let valid = assigned && fixtureReady && prerequisites
        // One table snapshot and one parse serve both the summary and the
        // connected-route classification.
        let dump = try? RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn", "-f", "inet"], maximumBytes: 4 * 1_024 * 1_024)
        let summary = dump.flatMap { NetworkSpikeLANContext.summarize($0, tunnel: tunnel.name, lan: first.1.name, peer: second.1.name) }
        try c.emit(summary.map { $0.connected ? .connectedRoutePresent : .connectedRouteAbsent } ?? .routeObservationUnavailable,
                   variant: variant, disposition: valid && summary != nil ? .observed : .inconclusive)
        let unscoped = lookup(scope: 0), scoped = lookup(scope: first.1.index)
        func observation(_ get: NetworkSpikeLANContext.RouteGet) -> NetworkSpikeObservation {
            switch (get.lookup, get.interface) {
            case (.selected, .tunnel): .tunnelSelected
            case (.selected, .lan): .lanSelected
            case (.selected, _): .otherRouteSelected
            case (.notInTable, _): .noRouteSelected
            case (.failed, _): .routeObservationUnavailable
            }
        }
        try c.emit(observation(unscoped), variant: variant, disposition: valid && unscoped.lookup != .failed ? .observed : .inconclusive)
        let scopedVariant: NetworkSpikeVariant = switch variant {
            case .beforeRemoval: .beforeRemovalScoped
            case .afterRemoval: .afterRemovalScoped
            default: .afterReassignScoped
        }
        try c.emit(observation(scoped), variant: scopedVariant, disposition: valid && scoped.lookup != .failed ? .observed : .inconclusive)
        guard let context = NetworkSpikeLANContext(
            variant: variant, addressStatus: addressStatus, removalStatus: removalStatus, afterRemoval: afterRemoval,
            lanState: lanState, peerState: peerState, matchingRows: summary?.count, rows: summary?.rows ?? [],
            unscoped: unscoped, scoped: scoped)
        else { throw RootNetworkSpikeFailure.protocolViolation }
        try c.channel.note(context)
    }
    try observe(.beforeRemoval, addressStatus: status)
    try c.channel.remove(sequence: routeSequence, resource: .route(route)) {
        guard RootNetworkSpikeRoutes.remove(route) else { throw RootNetworkSpikeFailure.worker }
        let state = RootNetworkSpikeRoutes.observe(route)
        // After an acknowledged exact-identity delete, a foreign connected
        // route with the same prefix is expected. State changed means no
        // exact owned identity remains; it never authorizes a foreign delete.
        guard state == .absent || state == .changed else { throw RootNetworkSpikeFailure.worker }
    }
    try observe(.afterRemoval, addressStatus: nil)
    // Control: remove and re-add the LAN address with the tunnel route gone.
    // Success shows recovery after reassignment, not automatic restoration.
    var removal: Int32? = nil
    try c.channel.configure(sequence: first.0, resource: .interface(first.1)) {
        guard first.1.kind == .fakeEthernet, if_nametoindex(first.1.name) == first.1.index else { throw RootNetworkSpikeFailure.worker }
        removal = networkSpikeRemoveLANAddress(state: { RootNetworkSpikeFeth.lanAddressState(first.1) }) {
            zeovpn_lane_feth_remove_address(UInt32(first.1.unit), first.1.index) == 0 ? 0 : errno
        }
    }
    // Both results are reported; the address is re-added only after its
    // absence is verified, and the control counts only when both succeed.
    let afterRemoval = RootNetworkSpikeFeth.lanAddressState(first.1)
    guard let removal, removal == 0, afterRemoval == .absent else {
        try observe(.afterReassign, addressStatus: nil, removalStatus: removal, afterRemoval: afterRemoval, prerequisites: false)
        return
    }
    let readded = try RootNetworkSpikeFeth.address(first.1, sequence: first.0, channel: c.channel)
    try observe(.afterReassign, addressStatus: readded, removalStatus: removal, afterRemoval: afterRemoval, prerequisites: readded == 0)
}

/// Deletes the fixture LAN address only while it is exactly the spike's own
/// 192.0.2.20/24; any other state skips the mutation (nil).
func networkSpikeRemoveLANAddress(state: () -> NetworkSpikeLANContext.AddressState, remove: () -> Int32) -> Int32? {
    guard state() == .expected else { return nil }
    return remove()
}

/// Run without root: only the expected address state reaches the delete.
func networkSpikeLANRemovalControls() throws {
    for state in [NetworkSpikeLANContext.AddressState.changed, .absent, .unreadable] {
        var called = false
        guard networkSpikeRemoveLANAddress(state: { state }, remove: { called = true; return 0 }) == nil, !called else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
    }
    guard networkSpikeRemoveLANAddress(state: { .expected }, remove: { EBUSY }) == EBUSY else {
        throw RootNetworkSpikeFailure.protocolViolation
    }
}
#endif

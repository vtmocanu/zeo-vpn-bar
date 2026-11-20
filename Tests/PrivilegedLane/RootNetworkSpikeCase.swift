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
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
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
        return String(decoding: bytes, as: UTF8.self)
    }
    static func build() throws -> NetworkSpikeBuild {
        try NetworkSpikeBuild(output("/usr/bin/sw_vers", ["-buildVersion"]).trimmingCharacters(in: .whitespacesAndNewlines))
    }
}

/// One case/API owns its store sessions, interfaces and responder descriptors.
/// Only the parent manifest can grant a state mutation.
private final class RootNetworkSpikeCaseContext {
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
    func tunnel(server: NetworkSpikeDNSServer = .first, mode: NetworkSpikeDNSMode = .positive,
                routes: [NetworkSpikeRoutePrefix]? = nil, silentSecond: Bool = false) throws -> NetworkSpikeInterfaceIdentity {
        let intent = try networkSpikeTunnelIntent { if_nametoindex("utun\($0)") == 0 }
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
        services.append(try networkSpikeWorkerStage(.responderStart) { try RootNetworkSpikeDNSService(descriptor: descriptor,
            fixture: .init(nonce: channel.nonce, zone: .a, server: server, mode: mode),
            additionalFixtures: silentSecond ? [.init(nonce: channel.nonce, zone: .a, server: .second, mode: .silent)] : []) })
        return identity
    }
    func emit(_ observation: NetworkSpikeObservation, method: NetworkSpikeMethod? = nil,
              variant: NetworkSpikeVariant = .primary, disposition: NetworkSpikeDisposition = .observed) throws {
        try NetworkSpikeWorkerMessage.record(.init(caseID: request.caseID, method: method ?? request.method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: build, elapsedMilliseconds: 0,
            capture: .init(), variant: variant)).frame().write(to: 3)
    }
    func publication(_ configuration: NetworkSpikeDNSConfiguration, variant: NetworkSpikeVariant = .primary) throws {
        let domain = configuration.match == .emptyDefault ? "" : configuration.domain(nonce: channel.nonce)
        let address = configuration.family == .ipv4 ? configuration.server.ipv4.map(String.init).joined(separator: ".")
            : configuration.server == .first ? "2001:db8::53" : "2001:db8::54"
        var snapshot = NetworkSpikeResolverSnapshot("")
        var present = false
        for _ in 0..<20 {
            snapshot = NetworkSpikeResolverSnapshot(try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"]))
            present = snapshot.contains(domain: domain.isEmpty || configuration.match == .omitted ? nil : domain, server: address)
            if present { break }; Thread.sleep(forTimeInterval: 0.1)
        }
        try emit(present ? .resolverPresent : .resolverAbsent, method: .resolverConfiguration, variant: variant)
        if configuration.match == .base {
            try emit(snapshot.searches(domain) ? .searchDomainPresent : .searchDomainAbsent, method: .resolverConfiguration, variant: variant)
        }
    }
    @discardableResult
    func lookup(_ name: NetworkSpikeLookupName = .base, variant: NetworkSpikeVariant = .primary,
                query: NetworkSpikeNonce? = nil, domains: [String]? = nil, seconds: Int = 60) throws -> NetworkSpikeLookupEvidence {
        let query = try query ?? networkSpikeNonce()
        services.forEach { $0.setQuery(query) }
        let before = try services.map { try $0.snapshot() }
        let capture = try RootNetworkSpikeCapture(nonce: query,
            matchDomains: domains ?? [channel.nonce.label + ".a.test"], excluding: Set(tunnels.map { $0.1.name }))
        defer { capture.close() }
        let protected = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
        let lookup = try NetworkSpikeLookupRequest(owner: channel.nonce, query: query, name: name, method: request.method)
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
        let counts = try capture.counts(ownedTunnelTCPSYNs: fixture.tcpSYNs)
        let evidence = try NetworkSpikeLookupEvidence(method: request.method, outcome: outcome,
            fixtureReceiptCount: fixture.udpQueries, matchedPhysicalCount: counts.matchedPhysicalUDPQueries)
        let observation = NetworkSpikeInterpretation.observation(outcome: outcome, receipts: fixture.udpQueries, tunnelSYNs: fixture.tcpSYNs)
        let disposition = NetworkSpikeInterpretation.disposition(outcome: outcome, receipts: fixture.udpQueries,
            matched: counts.matchedPhysicalUDPQueries, prerequisites: prerequisitesMet,
            captureCovered: captureCovered, requiresCoverage: request.caseID.measurement == .unreachableServers && variant != .physicalControl)
        let record = try NetworkSpikeRecord(caseID: request.caseID, method: request.method, confidence: .measured,
            disposition: disposition, observation: observation, macOSBuild: build, elapsedMilliseconds: elapsed,
            capture: counts, fixture: fixture, lookup: evidence, variant: variant)
        lastControlValid = counts.controlPhysicalUDPQueries > 0 && !counts.invalidatesCase
        lastLookupValid = record.disposition == .observed
        try NetworkSpikeWorkerMessage.record(record).frame().write(to: 3)
        if request.caseID == .udpTruncation, fixture.tcpSYNs > 0 {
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
    let modes: [NetworkSpikeCase: NetworkSpikeDNSMode] = [.serverSilent: .silent, .serverFailure: .serverFailure,
        .serverNegative: .negative, .udpTruncation: .truncated, .cachedNegative: .negative]
    let interface = try c.tunnel(mode: modes[id] ?? .positive, silentSecond: id == .serverUnreachable)
    let store = try c.store()
    Thread.sleep(forTimeInterval: 0.2)
    let routesBefore = NetworkSpikeInterpretation.publicationRows(try LaneRoutes.capture(interface: interface.name), interface: interface.name)
    let baseline = try RootNetworkSpikeBaseline.capture(nonce: channel.nonce)
    if id != .dnsOnlyOnline && id != .dnsOnlyOffline {
        _ = try store.add(slot: 0, value: .ipv4(interface: interface, host: .first), channel: channel)
    }
    let match: NetworkSpikeDNSMatch = id == .emptyMatchDefault ? .emptyDefault : id == .unmatchedDefault ? .omitted : .base
    let config = try NetworkSpikeDNSConfiguration(server: id == .serverUnreachable ? .second : .first,
        match: match, order: match == .base ? 20_000 : 1, search: id == .emptySearch ? .empty : .omitted)
    var unreachableRoutes: [(UInt32, NetworkSpikeRouteIdentity)] = []
    if id == .serverUnreachable {
        let v4 = try NetworkSpikeRouteIdentity(prefix: .secondServer, interface: interface)
        let v6 = try NetworkSpikeRouteIdentity(prefix: .ipv6SecondServer, interface: interface)
        unreachableRoutes = [(try RootNetworkSpikeRoutes.add(v4, channel: channel), v4), (try RootNetworkSpikeRoutes.add(v6, channel: channel), v6)]
    }
    if id.measurement == .unreachableServers {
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
    } else if id == .implicitSearch || id == .emptySearch {
        _ = try c.lookup(.short)
    } else if id == .emptyMatchDefault || id == .unmatchedDefault {
        _ = try c.lookup(.unmatched, domains: [""], seconds: 5)
    } else {
        if id.measurement == .unreachableServers && id != .serverPositive && id != .serverUnreachable {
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

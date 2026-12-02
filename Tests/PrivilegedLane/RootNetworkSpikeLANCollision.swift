#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 7b: measurement 7's fixture (a fixture tunnel, and a paired
/// fake-Ethernet LAN holding 192.0.2.20) with the order and the overlap from
/// the case's plan. Each window records the LAN address, the connected route,
/// an unscoped and a LAN-scoped lookup of 192.0.2.30, and in its context the
/// same lookups of 192.0.2.130 and each host's UDP source selection. The
/// settle windows sample at every scheduled offset. Records are observations;
/// only fixture health makes one inconclusive. Measurement 7c's cases also
/// send one UDP delivery probe per host in every sample (see
/// `RootNetworkSpikeLANProbe`); a probe's nonce on a non-fixture interface
/// fails the case after its records are written.
func rootNetworkSpikeLANCollision(_ c: RootNetworkSpikeCaseContext) throws {
    guard let plan = NetworkSpikeLANCollisionPlan(c.request.caseID),
          NetworkSpikeLANCollisionPlan.validSchedule(NetworkSpikeLANCollisionPlan.settleMilliseconds) else {
        throw RootNetworkSpikeFailure.protocolViolation
    }
    let tunnel = try c.tunnel(routes: [])
    let routes = try plan.tunnelPrefixes.map { try NetworkSpikeRouteIdentity(prefix: $0, interface: tunnel) }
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
    let tunnelAddress = NetworkSpikeHost.first.ipv4.split(separator: ".").compactMap { UInt8($0) }
    // Measurement 7c: tunnel receipts on the fixture responder, the peer and egress captures.
    var probe: RootNetworkSpikeLANProbe?
    if plan.probes {
        guard c.services.count == 1 else { throw RootNetworkSpikeFailure.worker }
        c.services[0].enableLANProbe()
        probe = try RootNetworkSpikeLANProbe(service: c.services[0], tunnel: tunnel, lan: first.1, peer: second.1)
    }
    defer { probe?.close() }
    var leaked = false
    /// The case's sample count: each sample probes the next fresh address in each half.
    var probeSample = 0
    /// Receipts held until the closing window, which grades them.
    var ledger = NetworkSpikeLANProbeLedger()
    /// A leak ends the case before its close: every held receipt is written as inconclusive.
    func abandonReceipts() throws {
        for entry in ledger.abandoned() {
            try c.emit(entry.receipt, method: entry.host.method, variant: entry.variant, disposition: .inconclusive, elapsed: entry.elapsed)
        }
    }
    var lastWindow = NetworkSpikeVariant.beforeCollision
    func kind(_ index: UInt32) -> NetworkSpikeLANContext.InterfaceKind {
        index == tunnel.index ? .tunnel : index == first.1.index ? .lan : index == second.1.index ? .peer : .other
    }
    func lookup(host: Int32, scope: UInt32) -> NetworkSpikeLANContext.RouteGet {
        var index: UInt32 = 0
        if zeovpn_lane_lan_host_route_get(host, scope, &index) == 0 { return .init(lookup: .selected, interface: kind(index), errnoCode: nil) }
        let code = errno
        return code == ESRCH ? .init(lookup: .notInTable, interface: nil, errnoCode: nil) : .init(lookup: .failed, interface: nil, errnoCode: code)
    }
    func state(_ interface: NetworkSpikeInterfaceIdentity) -> NetworkSpikeLANContext.InterfaceState? {
        var flags: Int32 = 0, mask: Int32 = 0
        guard zeovpn_lane_feth_state(UInt32(interface.unit), interface.index, &flags, &mask) == 0 else { return nil }
        return .init(up: flags & IFF_UP != 0, running: flags & IFF_RUNNING != 0, maskLength: mask == -1 ? nil : Int8(truncatingIfNeeded: mask))
    }
    func observation(_ get: NetworkSpikeLANContext.RouteGet) -> NetworkSpikeObservation {
        switch (get.lookup, get.interface) {
        case (.selected, .tunnel): .tunnelSelected
        case (.selected, .lan): .lanSelected
        case (.selected, _): .otherRouteSelected
        case (.notInTable, _): .noRouteSelected
        case (.failed, _): .routeObservationUnavailable
        }
    }
    let clock = ContinuousClock()
    func milliseconds(_ duration: Duration) -> UInt32 {
        let (seconds, attoseconds) = duration.components
        return UInt32(clamping: max(0, seconds) * 1_000 + attoseconds / 1_000_000_000_000_000)
    }
    /// One sample of `window`, `scheduled` milliseconds after its transition at `start`.
    func sample(_ window: NetworkSpikeVariant, start: ContinuousClock.Instant, scheduled: UInt32, routeStatus: Int32?,
                addressStatus: Int32?, removalStatus: Int32? = nil, afterRemoval: NetworkSpikeLANContext.AddressState? = nil,
                prerequisites: Bool = true, upperRouteStatus: Int32? = nil) throws {
        let target = start.advanced(by: .milliseconds(Int(scheduled)))
        while clock.now < target { Thread.sleep(forTimeInterval: min(0.05, Double(milliseconds(target - clock.now)) / 1_000 + 0.001)) }
        let measured = milliseconds(clock.now - start)
        lastWindow = window
        // Fixture state first: every conclusion below depends on it.
        let lanState = state(first.1), peerState = state(second.1)
        let expected = plan.addressExpected(window)
        let ready = [lanState, peerState].allSatisfy { $0?.up == true && $0?.running == true }
            && (expected ? lanState?.maskLength == Int8(plan.lanPrefixLength) : lanState?.maskLength == nil)
        let assigned = try RootNetworkSpikeFeth.hasLANAddress(first.1, prefixLength: plan.lanPrefixLength)
        if expected {
            try c.emit(assigned ? .addressAssigned : .addressRejected, variant: window,
                       disposition: lanState != nil && prerequisites ? .observed : .inconclusive, elapsed: measured)
        }
        let valid = (assigned == expected) && ready && prerequisites
        let dump = try? RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn", "-f", "inet"], maximumBytes: 4 * 1_024 * 1_024)
        let summary = dump.flatMap {
            NetworkSpikeLANContext.summarize($0, tunnel: tunnel.name, lan: first.1.name, peer: second.1.name, lanPrefixLength: plan.lanPrefixLength)
        }
        try c.emit(summary.map { $0.connected ? .connectedRoutePresent : .connectedRouteAbsent } ?? .routeObservationUnavailable,
                   variant: window, disposition: valid && summary != nil ? .observed : .inconclusive, elapsed: measured)
        let unscoped = lookup(host: 0, scope: 0), scoped = lookup(host: 0, scope: first.1.index)
        let outsideUnscoped = lookup(host: 1, scope: 0), outsideScoped = lookup(host: 1, scope: first.1.index)
        // Measurement 7c: a host entry for a fixed host (a clone from an
        // earlier lookup or connect) makes its selection warm-path evidence,
        // never the cold comparison; the fresh probe addresses carry that.
        let fixedHostRows: [NetworkSpikeLANProbe.Host]? = plan.probes
            ? summary.map { rows in NetworkSpikeLANProbe.Host.allCases.filter { rows.hostOctets.contains($0.address[3]) } } : nil
        let cold = !plan.probes || fixedHostRows.map { !$0.contains(.inside) } == true
        try c.emit(observation(unscoped), variant: window,
                   disposition: valid && cold && unscoped.lookup != .failed ? .observed : .inconclusive, elapsed: measured)
        guard let scopedVariant = NetworkSpikeLANCollisionPlan.scoped(window) else { throw RootNetworkSpikeFailure.protocolViolation }
        try c.emit(observation(scoped), variant: scopedVariant,
                   disposition: valid && cold && scoped.lookup != .failed ? .observed : .inconclusive, elapsed: measured)
        guard let source = networkSpikeLANSource(host: [192, 0, 2, 30], tunnel: tunnelAddress),
              let outsideSource = networkSpikeLANSource(host: [192, 0, 2, 130], tunnel: tunnelAddress) else {
            throw RootNetworkSpikeFailure.protocolViolation
        }
        // Measurement 7c: one probe per host, after the window's lookups. Send
        // and leak records are written now; receipts are held for the close.
        var probes: [NetworkSpikeLANContext.Probe]?
        if let probe {
            probes = []
            func fresh(_ host: NetworkSpikeLANProbe.Host) throws -> NetworkSpikeLANProbe.Target {
                // A fresh address per sample and half: never sent to, looked up or connected to before.
                guard let target = NetworkSpikeLANProbe.target(host, sample: probeSample) else { throw RootNetworkSpikeFailure.protocolViolation }
                return target
            }
            let ran = try NetworkSpikeLANProbe.window({ host in
                try probe.run(fresh(host), kind: kind, hostRows: {
                    (try? RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn", "-f", "inet"], maximumBytes: 4 * 1_024 * 1_024)).flatMap {
                        NetworkSpikeLANContext.summarize($0, tunnel: tunnel.name, lan: first.1.name, peer: second.1.name,
                                                         lanPrefixLength: plan.lanPrefixLength)?.hostOctets
                    }
                })
            }, leaked: { ($0.evidence?.leaks ?? 0) > 0 })
            for (host, result) in ran.ran {
                // An unhealthy fixture makes the probe's records inconclusive; a leak stays observed.
                // Control gating happens at the close, so none is applied here.
                let records = NetworkSpikeLANProbe.records(send: result.send, receipts: result.receipts, evidence: result.evidence,
                                                           controls: [:], isControl: true)
                    .map { ($0.0, valid || $0.0 == .probeEgressLeak ? $0.1 : NetworkSpikeDisposition.inconclusive) }
                let receipt = records.count > 1 && NetworkSpikeLANProbe.isReceipt(records[1].0) ? records[1] : nil
                for (observation, disposition) in records where !NetworkSpikeLANProbe.isReceipt(observation) {
                    try c.emit(observation, method: host.method, variant: window, disposition: disposition, elapsed: measured)
                }
                if let receipt {
                    guard let nonce = result.nonce else { throw RootNetworkSpikeFailure.protocolViolation }
                    ledger.add(.init(host: host, variant: window, elapsed: measured, nonce: nonce, receipt: receipt.0,
                                     provisional: receipt.1, sendObserved: records[0] == (.probeSent, .observed)))
                }
                if (result.evidence?.leaks ?? 0) > 0 { leaked = true }
                let sendErrno: Int32? = if case .failed(let code) = result.send { code } else { nil }
                guard let fact = NetworkSpikeLANContext.Probe(
                    host: host, target: result.target, preSend: result.preSend, warm: result.warm, send: records[0].0, receipt: receipt?.0,
                    receiptDisposition: receipt?.1, tunnelReceipt: result.receipts?.tunnel, arpRequest: result.receipts?.arp,
                    lanDatagram: result.receipts?.lanDatagram, lateARP: result.lateARP, lateReceipts: result.lateReceipts, sendErrno: sendErrno,
                    watchedInterfaces: UInt16(clamping: result.watched), inventoryStable: result.evidence?.inventoryStable,
                    capturesIntact: result.evidence?.capturesIntact, leaks: result.evidence?.leaks ?? 0)
                else { throw RootNetworkSpikeFailure.protocolViolation }
                probes?.append(fact)
            }
            // After a leak: an explicit record for each half not probed, and no send.
            for host in ran.skipped {
                try c.emit(.probeSkippedAfterLeak, method: host.method, variant: window, elapsed: measured)
                guard let fact = NetworkSpikeLANContext.Probe(
                    host: host, target: try fresh(host), preSend: nil, warm: nil, send: .probeSkippedAfterLeak, receipt: nil,
                    receiptDisposition: nil, sendErrno: nil, watchedInterfaces: UInt16(clamping: probe.watchedCount),
                    inventoryStable: nil, capturesIntact: nil, leaks: 0)
                else { throw RootNetworkSpikeFailure.protocolViolation }
                probes?.append(fact)
            }
            probeSample += 1
        }
        guard let collision = NetworkSpikeLANContext.Collision(
                  scheduledMilliseconds: scheduled, measuredMilliseconds: measured, routeStatus: routeStatus,
                  outsideUnscoped: outsideUnscoped, outsideScoped: outsideScoped, source: source, outsideSource: outsideSource,
                  probes: probes, upperRouteStatus: upperRouteStatus, fixedHostRows: fixedHostRows),
              let context = NetworkSpikeLANContext(
                  variant: window, addressStatus: addressStatus, removalStatus: removalStatus, afterRemoval: afterRemoval,
                  lanState: lanState, peerState: peerState, matchingRows: summary?.count, rows: summary?.rows ?? [],
                  unscoped: unscoped, scoped: scoped, collision: collision)
        else { throw RootNetworkSpikeFailure.protocolViolation }
        try c.channel.note(context)
        // A leak fails the case once the window's records and context are written.
        if leaked { try abandonReceipts(); throw RootNetworkSpikeFailure.protocolViolation }
    }
    var routeSequences: [NetworkSpikeRoutePrefix: UInt32] = [:]
    var routeStatuses: [Int32] = []
    var addressStatus: Int32?
    func assign() throws -> Int32 {
        let status = try RootNetworkSpikeFeth.address(first.1, sequence: first.0, channel: c.channel, prefixLength: plan.lanPrefixLength)
        // The exact-child case's address may be refused under two owned halves: recorded, not fatal.
        guard status == 0 || status == EEXIST || plan.overlap == .exactChild else { throw RootNetworkSpikeFailure.worker }
        return status
    }
    func addRoutes() throws {
        // Every prefix is attempted; a refused half does not stop the other.
        routeStatuses = []
        for route in routes {
            let (sequence, status) = try RootNetworkSpikeRoutes.addCollision(route, lan: first.1, caseID: c.request.caseID, channel: c.channel)
            if let sequence { routeSequences[route.prefix] = sequence }
            routeStatuses.append(status)
            try c.emit(sequence == nil ? .tunnelRouteRefused : .tunnelRouteInstalled, method: .routingSocket,
                       variant: plan.order == .assignFirst ? .afterCollision : .beforeCollision)
        }
    }
    var routeStatus: Int32? { routeStatuses.first }
    var upperRouteStatus: Int32? { routeStatuses.count == 2 ? routeStatuses[1] : nil }
    var reassignRemoval: Int32?
    var reassignAfterRemoval: NetworkSpikeLANContext.AddressState?
    var reassignStatus: Int32?
    for step in plan.steps {
        switch step {
        case .assignAddress:
            addressStatus = try assign()
        case .addRoute:
            try addRoutes()
        case .observe(let window) where window == .afterReassign:
            guard let reassignRemoval, reassignRemoval == 0, reassignAfterRemoval == .absent else {
                try sample(window, start: clock.now, scheduled: 0, routeStatus: nil, addressStatus: nil, removalStatus: reassignRemoval,
                           afterRemoval: reassignAfterRemoval, prerequisites: false)
                continue
            }
            try sample(window, start: clock.now, scheduled: 0, routeStatus: nil, addressStatus: reassignStatus, removalStatus: reassignRemoval,
                       afterRemoval: reassignAfterRemoval, prerequisites: reassignStatus == 0)
        case .observe(let window):
            let added = plan.routeAddedAt(window)
            try sample(window, start: clock.now, scheduled: 0, routeStatus: added ? routeStatus : nil,
                       addressStatus: plan.addressExpected(window) ? addressStatus : nil, upperRouteStatus: added ? upperRouteStatus : nil)
        case .settle(let window):
            // The transition is the step just before this window.
            let start = clock.now
            let collisionAssign = window == .afterCollision && plan.order == .tunnelFirst
            for (offset, scheduled) in NetworkSpikeLANCollisionPlan.settleMilliseconds.enumerated() {
                let added = plan.routeAddedAt(window) && offset == 0
                try sample(window, start: start, scheduled: scheduled, routeStatus: added ? routeStatus : nil,
                           addressStatus: collisionAssign && offset == 0 ? addressStatus : nil, upperRouteStatus: added ? upperRouteStatus : nil)
            }
        case .withdrawRoute(let prefix):
            // A refused add left nothing owned to withdraw; the window still samples.
            guard let route = routes.first(where: { $0.prefix == prefix }) else { throw RootNetworkSpikeFailure.protocolViolation }
            guard let sequence = routeSequences[prefix] else { continue }
            try c.channel.remove(sequence: sequence, resource: .route(route)) {
                guard RootNetworkSpikeRoutes.remove(route) else { throw RootNetworkSpikeFailure.worker }
                // A foreign connected route in the same key is expected after an
                // exact-identity delete; it never authorizes a foreign delete. A
                // changed state alone could still be a mismatched tunnel row, so
                // a complete dump must show none before the removal is acknowledged
                // and the withdrawal window samples.
                guard RootNetworkSpikeRoutes.keyHoldsNoTunnelRow(route, caseID: c.request.caseID) else { throw RootNetworkSpikeFailure.worker }
            }
            routeSequences[prefix] = nil
        case .reassignAddress:
            // Measurement 7's control: verified removal, then re-add with the plan's mask.
            try c.channel.configure(sequence: first.0, resource: .interface(first.1)) {
                guard first.1.kind == .fakeEthernet, if_nametoindex(first.1.name) == first.1.index else { throw RootNetworkSpikeFailure.worker }
                reassignRemoval = networkSpikeRemoveLANAddress(state: {
                    RootNetworkSpikeFeth.lanAddressState(first.1, prefixLength: plan.lanPrefixLength)
                }) { zeovpn_lane_feth_remove_address(UInt32(first.1.unit), first.1.index) == 0 ? 0 : errno }
            }
            reassignAfterRemoval = RootNetworkSpikeFeth.lanAddressState(first.1, prefixLength: plan.lanPrefixLength)
            if reassignRemoval == 0, reassignAfterRemoval == .absent {
                reassignStatus = try RootNetworkSpikeFeth.address(first.1, sequence: first.0, channel: c.channel, prefixLength: plan.lanPrefixLength)
            }
        }
    }
    // Measurement 7c: one more full receipt window after the case's last
    // probe, with coverage checked around it. Only then are the held
    // receipts graded and written, with the case-level control, so the
    // closing verdict is authoritative. A leak fails the case.
    if let probe {
        let closing = probe.finish()
        if let closing, closing.leaks > 0 {
            try c.emit(.probeEgressLeak, variant: lastWindow)
            try abandonReceipts()
            throw RootNetworkSpikeFailure.protocolViolation
        }
        if let closing {
            try c.emit(closing.clean ? .probeFinalWindowClean : .probeFinalWindowNotClean, variant: lastWindow,
                       disposition: closing.clean ? .observed : .inconclusive)
        }
        let graded = ledger.close(closing, lateNonces: probe.lateNonces, controlPath: plan.beforeCollisionPath, isControlCase: plan.isControl)
        for (entry, disposition) in graded.receipts {
            try c.emit(entry.receipt, method: entry.host.method, variant: entry.variant, disposition: disposition, elapsed: entry.elapsed)
        }
        if plan.isControl {
            try c.emit(graded.control == true ? .probeControlPassed : .probeControlFailed, variant: lastWindow)
        }
    }
}

/// Measurement 7c: one UDP delivery probe per call, with its receipts and
/// containment evidence. Receipts: the fixture responder's record of the
/// datagram on the tunnel, and the paired peer's inbound ARP requests and
/// frames. Containment: a matching-nonce capture on every up non-loopback
/// interface the fixture does not own, point-to-point included, reconciled
/// from a `getifaddrs` snapshot before each probe and compared with a second
/// snapshot after it. Two snapshots, not continuous monitoring: an interface
/// that appears and disappears between them is missed. Loopback is not
/// captured; a probe is sent only while no probe address is a local address.
/// Nothing is sent after a pre-send drain that was not intact or found an
/// earlier nonce on a watched interface. Every sent probe is observed for its
/// full receipt window, and `finish` observes one more window after the
/// case's last probe. Memory only: frames are classified at once and only
/// counts are kept.
final class RootNetworkSpikeLANProbe {
    struct Result {
        let target: NetworkSpikeLANProbe.Target
        let preSend: NetworkSpikeLANContext.RouteGet?
        let warm: Bool?
        let lateARP: UInt32
        let lateReceipts: UInt32
        /// The probe's nonce, when it was sent.
        let nonce: NetworkSpikeNonce?
        let send: NetworkSpikeLANProbe.Send
        let receipts: NetworkSpikeLANProbe.Receipts?
        let evidence: NetworkSpikeLANProbe.Evidence?
        let watched: Int
    }
    private struct Handle { let name: String; let index: UInt32; let pointer: OpaquePointer; var drops: UInt64 }
    private let service: RootNetworkSpikeDNSService
    private let owned: Set<String>
    private var peer: Handle?
    private var egress: [String: Handle] = [:]
    /// Every nonce sent in the case: a late copy of an earlier probe is still a leak.
    private var nonces: [NetworkSpikeNonce] = []
    /// Every address probed in the case.
    private var sentTargets: Set<NetworkSpikeLANProbe.Target> = []
    /// How many of the responder's probe receipts have been accounted for.
    private var tunnelAccounted = 0
    var watchedCount: Int { egress.count }
    /// Across the whole case, after each probe's window: ARP requests for its
    /// address (diagnostic), and peer datagrams or tunnel receipts carrying
    /// its nonce, with the nonces they carried.
    private(set) var lateARP: UInt32 = 0
    private(set) var lateReceipts: UInt32 = 0
    private(set) var lateNonces: [NetworkSpikeNonce] = []
    private func lateReceipt(_ nonce: NetworkSpikeNonce) {
        lateReceipts = min(lateReceipts + 1, NetworkSpikeCaptureCounts.maximumCount)
        if !lateNonces.contains(nonce) { lateNonces.append(nonce) }
    }

    /// The responder's probe receipts since the last call: whether one is
    /// `target` with `nonce`; any carrying an earlier nonce of the case is late.
    private func tunnelReceipts(target: NetworkSpikeLANProbe.Target?, nonce: NetworkSpikeNonce?) -> Bool {
        let fresh = service.lanProbeReceipts(from: tunnelAccounted)
        tunnelAccounted += fresh.count
        var own = false
        for (to, carried) in fresh {
            if let nonce, to == target && carried == nonce { own = true }
            else if nonces.contains(carried) { lateReceipt(carried) }
        }
        return own
    }
    private var buffer = [UInt8](repeating: 0, count: 1024)
    static let drainLimit = 256

    init(service: RootNetworkSpikeDNSService, tunnel: NetworkSpikeInterfaceIdentity, lan: NetworkSpikeInterfaceIdentity,
         peer identity: NetworkSpikeInterfaceIdentity) throws {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        guard identity.kind == .fakeEthernet, lan.kind == .fakeEthernet, tunnel.kind == .tunnel else { throw RootNetworkSpikeFailure.protocolViolation }
        self.service = service
        owned = [tunnel.name, lan.name, identity.name]
        // Opened by verified identity; without it no probe is sent (no coverage of the LAN path).
        if let pointer = zeovpn_lane_capture_open_lan_probe_peer(identity.name, identity.index) {
            var drops: UInt64 = 0
            if zeovpn_lane_capture_drops(pointer, &drops) == 0 {
                peer = Handle(name: identity.name, index: identity.index, pointer: pointer, drops: drops)
            } else { zeovpn_lane_capture_close(pointer) }
        }
    }
    deinit { close() }

    func close() {
        if let peer { zeovpn_lane_capture_close(peer.pointer) }
        peer = nil
        for handle in egress.values { zeovpn_lane_capture_close(handle.pointer) }
        egress.removeAll()
    }

    /// Every up, non-loopback interface outside `owned`, with its index; nil
    /// when the list cannot be read or a listed name no longer resolves.
    static func inventory(excluding owned: Set<String>) -> Set<NetworkSpikeLANProbe.Watched>? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { if let list { freeifaddrs(list) } }
        var result: Set<NetworkSpikeLANProbe.Watched> = []
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = Int32(entry.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let raw = entry.pointee.ifa_name else { continue }
            let name = String(cString: raw)
            guard !owned.contains(name) else { continue }
            let index = if_nametoindex(name)
            guard index != 0 else { return nil }
            result.insert(.init(name: name, index: index))
        }
        return result
    }

    /// Whether any probe address (a fresh pool address or a fixed host) is an
    /// IPv4 address on any interface; nil when unreadable.
    static func probeHostIsLocal() -> Bool? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { if let list { freeifaddrs(list) } }
        let hosts = NetworkSpikeLANProbe.Host.allCases.map(\.address)
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let address = entry.pointee.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let bytes = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) } }
            if hosts.contains(bytes) || NetworkSpikeLANProbe.Target(address: bytes) != nil { return true }
        }
        return false
    }

    /// Opens a capture for each newly listed interface and closes those no
    /// longer listed or whose index changed. True only when every listed
    /// interface has a working capture with a supported link decoder.
    private func reconcile(_ inventory: Set<NetworkSpikeLANProbe.Watched>) -> Bool {
        for (name, handle) in egress where !inventory.contains(.init(name: name, index: handle.index)) {
            zeovpn_lane_capture_close(handle.pointer); egress[name] = nil
        }
        var complete = true
        for watched in inventory where egress[watched.name] == nil {
            guard let pointer = zeovpn_lane_capture_open_lan_probe_egress(watched.name, watched.index) else { complete = false; continue }
            var drops: UInt64 = 0
            guard zeovpn_lane_capture_drops(pointer, &drops) == 0 else { zeovpn_lane_capture_close(pointer); complete = false; continue }
            egress[watched.name] = Handle(name: watched.name, index: watched.index, pointer: pointer, drops: drops)
        }
        return complete
    }

    /// Reads at most `drainLimit` frames from one handle; false when a frame
    /// is unreadable, its link has no decoder, or the handle did not empty.
    private func drain(_ handle: Handle, _ classify: ([UInt8], NetworkSpikeCaptureLink, Int) -> Bool) -> Bool {
        for _ in 0..<Self.drainLimit {
            var count = 0, original = 0
            var link: Int32 = 0
            var stamp: Int64 = 0
            let result = zeovpn_lane_capture_next_original(handle.pointer, &buffer, buffer.count, &count, &original, &link, &stamp)
            if result == 0 { return true }
            guard result == 1, count >= 0, count <= buffer.count, let decoded = NetworkSpikeCaptureLink(rawValue: link) else { return false }
            if !classify(Array(buffer.prefix(count)), decoded, original) { return false }
        }
        return false
    }

    /// True when no handle's drop count grew; updates the recorded counts.
    private func dropsUnchanged() -> Bool {
        var unchanged = true
        for name in Array(egress.keys) {
            guard var handle = egress[name] else { continue }
            var count: UInt64 = 0
            if zeovpn_lane_capture_drops(handle.pointer, &count) != 0 || count != handle.drops { unchanged = false }
            handle.drops = count; egress[name] = handle
        }
        if var handle = peer {
            var count: UInt64 = 0
            if zeovpn_lane_capture_drops(handle.pointer, &count) != 0 || count != handle.drops { unchanged = false }
            handle.drops = count; peer = handle
        }
        return unchanged
    }

    private func drainEgress(leaks: inout UInt32) -> Bool {
        var intact = true
        let nonces = nonces
        for handle in egress.values {
            var found: UInt32 = 0
            let drained = drain(handle) { frame, link, original in
                switch NetworkSpikeLANProbe.classifyEgress(frame, link: link, originalLength: original, nonces: nonces) {
                case .leak: found = min(found + 1, NetworkSpikeCaptureCounts.maximumCount); return true
                case .unrelated: return true
                case .uninspectable: return false
                }
            }
            leaks = min(leaks + found, NetworkSpikeCaptureCounts.maximumCount)
            if !drained { intact = false }
        }
        return intact
    }

    /// Drains the peer. With `nonce` nil it discards what was queued before a
    /// send. Frames for an earlier probe of the case are recorded as late.
    private func drainPeer(target: NetworkSpikeLANProbe.Target, nonce: NetworkSpikeNonce?, arp: inout Bool, datagram: inout Bool) -> Bool {
        guard let peer else { return false }
        let sent = sentTargets, nonces = nonces
        var arps: UInt32 = 0, carried: [NetworkSpikeNonce] = []
        let drained = drain(peer) { frame, link, original in
            switch NetworkSpikeLANProbe.classifyPeer(frame, link: link, originalLength: original) {
            case .arpRequest(let requested):
                if nonce != nil && requested == target { arp = true } else if sent.contains(requested) { arps += 1 }
                return true
            case .datagram(let to, let seen):
                if let nonce, to == target && seen == nonce { datagram = true } else if nonces.contains(seen) { carried.append(seen) }
                return true
            case .unrelated: return true
            case .uninspectable: return false
            }
        }
        lateARP = min(lateARP + arps, NetworkSpikeCaptureCounts.maximumCount)
        carried.forEach(lateReceipt)
        return drained
    }

    /// One probe to `target`. `hostRows` reads the last octets of every host
    /// entry in a complete table dump, nil when unreadable.
    func run(_ target: NetworkSpikeLANProbe.Target, kind: (UInt32) -> NetworkSpikeLANContext.InterfaceKind,
             hostRows: () -> Set<UInt8>?) throws -> Result {
        let arpBefore = lateARP, receiptsBefore = lateReceipts
        func skipped(_ send: NetworkSpikeLANProbe.Send, evidence: NetworkSpikeLANProbe.Evidence? = nil) -> Result {
            Result(target: target, preSend: nil, warm: nil, lateARP: lateARP - arpBefore, lateReceipts: lateReceipts - receiptsBefore,
                   nonce: nil, send: send, receipts: nil, evidence: evidence, watched: egress.count)
        }
        guard peer != nil, let before = Self.inventory(excluding: owned), Self.probeHostIsLocal() == false, reconcile(before) else {
            return skipped(.skippedNoCoverage)
        }
        _ = tunnelReceipts(target: nil, nonce: nil)
        var leaks: UInt32 = 0, arp = false, datagram = false
        // Frames queued before this probe are discarded; a late copy of an earlier nonce is a leak.
        var intact = drainEgress(leaks: &leaks)
        if !drainPeer(target: target, nonce: nil, arp: &arp, datagram: &datagram) { intact = false }
        if !dropsUnchanged() { intact = false }
        guard intact, leaks == 0 else {
            return skipped(.skippedCaptureNotIntact, evidence: .init(inventoryStable: true, capturesIntact: intact, leaks: leaks, warm: nil))
        }
        // Cold or warm: any host entry for the target, on any interface, before the send.
        let warm = hostRows().map { $0.contains(target.octet) }
        var index: UInt32 = 0
        let preSend: NetworkSpikeLANContext.RouteGet
        if zeovpn_lane_lan_probe_route_get(UInt32(target.octet), 0, &index) == 0 {
            preSend = .init(lookup: .selected, interface: kind(index), errnoCode: nil)
        } else {
            let code = errno
            preSend = code == ESRCH ? .init(lookup: .notInTable, interface: nil, errnoCode: nil) : .init(lookup: .failed, interface: nil, errnoCode: code)
        }
        let path: NetworkSpikeLANProbe.Path? = preSend.interface == .tunnel ? .tunnel : preSend.interface == .lan ? .lan : nil
        var send = NetworkSpikeLANProbe.Send.skippedNotFixture
        var tunnelReceipt = false, sentNonce: NetworkSpikeNonce?
        if let path {
            // The residual race: the route can still change between this check and the send.
            let nonce = try networkSpikeNonce()
            nonces.append(nonce); sentTargets.insert(target); sentNonce = nonce
            if let code = Self.send(target, nonce: nonce) {
                send = .failed(code)
            } else {
                send = .sent(path)
                // The full window, never stopping at the first receipt, so a conflicting later one is still seen.
                let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int(NetworkSpikeLANProbe.receiptMilliseconds)))
                repeat {
                    if !drainPeer(target: target, nonce: nonce, arp: &arp, datagram: &datagram) { intact = false }
                    Thread.sleep(forTimeInterval: 0.01)
                } while ContinuousClock.now < deadline
                tunnelReceipt = tunnelReceipts(target: target, nonce: nonce)
                if !drainPeer(target: target, nonce: nonce, arp: &arp, datagram: &datagram) { intact = false }
            }
        }
        if !drainEgress(leaks: &leaks) { intact = false }
        if !dropsUnchanged() { intact = false }
        let after = Self.inventory(excluding: owned)
        let stable = after == before && egress.values.allSatisfy { if_nametoindex($0.name) == $0.index }
        let receipts: NetworkSpikeLANProbe.Receipts? = if case .sent = send {
            .init(tunnel: tunnelReceipt, arp: arp, lanDatagram: datagram)
        } else { nil }
        return Result(target: target, preSend: preSend, warm: warm, lateARP: lateARP - arpBefore, lateReceipts: lateReceipts - receiptsBefore,
                      nonce: sentNonce, send: send, receipts: receipts,
                      evidence: .init(inventoryStable: stable, capturesIntact: intact, leaks: leaks, warm: warm), watched: egress.count)
    }

    /// After the case's last probe: one more full receipt window, with the
    /// egress inventory checked against the open captures when it opens and
    /// again when it closes; then leaks over every nonce of the case, the
    /// case's late ARP requests and late nonce receipts (from any window),
    /// and whether every capture drained intact. Nil when no probe was sent.
    func finish() -> NetworkSpikeLANProbe.Closing? {
        guard !nonces.isEmpty else { return nil }
        let watched = Set(egress.values.map { NetworkSpikeLANProbe.Watched(name: $0.name, index: $0.index) })
        let before = Self.inventory(excluding: owned)
        let covered = peer != nil && before == watched && Self.probeHostIsLocal() == false
        Thread.sleep(forTimeInterval: Double(NetworkSpikeLANProbe.receiptMilliseconds) / 1_000)
        _ = tunnelReceipts(target: nil, nonce: nil)
        var leaks: UInt32 = 0, arp = false, datagram = false
        var intact = drainEgress(leaks: &leaks)
        if let target = sentTargets.first, !drainPeer(target: target, nonce: nil, arp: &arp, datagram: &datagram) { intact = false }
        if !dropsUnchanged() { intact = false }
        let stable = Self.inventory(excluding: owned) == before && egress.values.allSatisfy { if_nametoindex($0.name) == $0.index }
        // The late counts are the whole case's, including those a later probe's drain saw.
        return .init(covered: covered, stable: stable, intact: intact, lateARP: lateARP, lateReceipts: lateReceipts, leaks: leaks)
    }

    /// One datagram from a fresh unscoped, unconnected UDP socket; nil on
    /// success, else the errno (EIO for a short send).
    static func send(_ target: NetworkSpikeLANProbe.Target, nonce: NetworkSpikeNonce) -> Int32? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return errno }
        defer { Darwin.close(fd) }
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { return errno }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET)
        address.sin_port = NetworkSpikeEcho.port.bigEndian
        withUnsafeMutableBytes(of: &address.sin_addr) { $0.copyBytes(from: target.address) }
        let payload = Array(NetworkSpikeEcho.payload(nonce))
        let sent = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(fd, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        return sent == payload.count ? nil : sent < 0 ? errno : EIO
    }
}

/// Source selection for a UDP socket connected to `host` port 9: connect
/// sends no packet. Nil only when the result cannot be represented.
func networkSpikeLANSource(host: [UInt8], tunnel: [UInt8]) -> NetworkSpikeLANContext.Source? {
    let fd = socket(AF_INET, SOCK_DGRAM, 0)
    guard fd >= 0 else { return .classify(errnoCode: errno, source: nil, tunnel: tunnel) }
    defer { Darwin.close(fd) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); address.sin_family = sa_family_t(AF_INET); address.sin_port = UInt16(9).bigEndian
    withUnsafeMutableBytes(of: &address.sin_addr) { $0.copyBytes(from: host) }
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    guard connected == 0 else { return .classify(errnoCode: errno, source: nil, tunnel: tunnel) }
    var bound = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &bound) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
    }
    guard named == 0 else { return .classify(errnoCode: errno, source: nil, tunnel: tunnel) }
    return .classify(errnoCode: nil, source: withUnsafeBytes(of: bound.sin_addr) { Array($0) }, tunnel: tunnel)
}

/// Run without root: the plan table, the settle schedule, source
/// classification, the refused-add rule and the case-bound collision allowlist
/// hold their designed shape.
func networkSpikeLANCollisionControls() throws {
    func check(_ condition: Bool) throws { guard condition else { throw RootNetworkSpikeFailure.protocolViolation } }
    let plans = NetworkSpikeLANCollisionPlan.cases.compactMap(NetworkSpikeLANCollisionPlan.init)
    try check(plans.count == 6 && Set(plans.map { "\($0.order)-\($0.overlap)" }).count == 6 && plans.allSatisfy { !$0.probes })
    try check(NetworkSpikeBatch.lanPrefix7b.cases == NetworkSpikeLANCollisionPlan.cases)
    try check(NetworkSpikeBatch.lanPrefix7c.cases == NetworkSpikeLANCollisionPlan.splitCases)
    let all = NetworkSpikeLANCollisionPlan.cases + NetworkSpikeLANCollisionPlan.splitCases
    try check(all.allSatisfy { $0.measurement == .equalLANPrefix && NetworkSpikePlan.methods(for: $0) == [.fakeLAN] })
    for plan in plans {
        try check(plan.lanPrefixLength == (plan.overlap == .covering ? 25 : 24))
        try check(plan.tunnelPrefixes == [plan.overlap == .moreSpecific ? .lanLowerHalf : .lanNetwork])
        let steps = plan.steps
        try check(steps.first == (plan.order == .assignFirst ? .assignAddress : .addRoute) && steps.last == .observe(.afterReassign))
        try check(steps.filter { if case .settle = $0 { true } else { false } }.count == 2)
    }
    let split = NetworkSpikeLANCollisionPlan.splitCases.compactMap(NetworkSpikeLANCollisionPlan.init)
    try check(split.count == 7 && split.allSatisfy(\.probes) && split.prefix(2).allSatisfy(\.isControl))
    for plan in split where plan.overlap == .split || plan.overlap == .exactChild {
        try check(plan.tunnelPrefixes == [.lanLowerHalf, .lanUpperHalf])
        try check(plan.steps.contains(.settle(.afterLowerWithdrawal)) && plan.steps.contains(.settle(.afterUpperWithdrawal)))
    }
    try check(NetworkSpikeRoutePrefix.lanUpperHalf.nativeID == 13 && NetworkSpikeRoutePrefix.lanUpperHalf.destination == "192.0.2.128")
    try check(NetworkSpikeLANCollisionPlan.validSchedule(NetworkSpikeLANCollisionPlan.settleMilliseconds))
    for invalid: [UInt32] in [[], [1_000, 1_000], [3_000, 1_000], [0, 30_001], Array(0...8).map { UInt32($0) }] {
        try check(!NetworkSpikeLANCollisionPlan.validSchedule(invalid))
    }
    let tunnel: [UInt8] = [192, 0, 2, 10]
    try check(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: [192, 0, 2, 20], tunnel: tunnel)?.kind == .lan)
    try check(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: tunnel, tunnel: tunnel)?.kind == .tunnel)
    try check(NetworkSpikeLANContext.Source.classify(errnoCode: ENETUNREACH, source: nil, tunnel: tunnel)?.kind == .failed)
    try check(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: [1, 2], tunnel: tunnel) == nil)
    try check(NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .changed, matching: 1, recorded: 1, rowIndexes: [9], tunnelIndex: 7))
    try check(!NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .changed, matching: 1, recorded: 1, rowIndexes: [7], tunnelIndex: 7))
    try check(!NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .changed, matching: 5, recorded: 4, rowIndexes: [9, 9, 9, 9], tunnelIndex: 7))
    try check(!NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .matches, matching: 1, recorded: 1, rowIndexes: [7], tunnelIndex: 7))
    try check(!NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .unavailable, matching: 0, recorded: 0, rowIndexes: [], tunnelIndex: 7))
    // The upper /25 is refused at the worker's add and its withdrawal check
    // outside the three split cases, before any routing-socket access.
    let utun = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
    let lan = try NetworkSpikeInterfaceIdentity(kind: .fakeEthernet, unit: 4096, index: 8)
    let upper = try NetworkSpikeRouteIdentity(prefix: .lanUpperHalf, interface: utun)
    let splitIDs: Set<NetworkSpikeCase> = [.lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst]
    for caseID in NetworkSpikeCase.allCases {
        try check(RootNetworkSpikeRoutes.collisionAdmitted(upper, lan: lan, caseID: caseID) == splitIDs.contains(caseID))
        if !splitIDs.contains(caseID) { try check(!RootNetworkSpikeRoutes.keyHoldsNoTunnelRow(upper, caseID: caseID)) }
    }
    // The native collision writer and host lookup refuse without root, and refuse other ids first.
    var kernel: Int32 = 1, index: UInt32 = 0
    try check(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 4, 8, &kernel) == -1 && errno == EPERM && kernel == 0)
    try check(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 13, 8, &kernel) == -1 && errno == EPERM && kernel == 0)
    try check(zeovpn_lane_lan_host_route_get(0, 0, &index) == -1 && errno == EPERM)
    try check(zeovpn_lane_lan_probe_route_get(40, 0, &index) == -1 && errno == EPERM)
    try check(NetworkSpikeLANProbe.target(.inside, sample: 0)?.octet == 40 && NetworkSpikeLANProbe.target(.outside, sample: 0)?.octet == 168)
    try check(zeovpn_lane_feth_lan_address(4096, 1, 24) == -1 && errno == EPERM)
    try check(zeovpn_lane_feth_lan_address(4096, 1, 23) == -1 && errno == EINVAL)
    // The probe captures are root only, and the general opener keeps its closed filters.
    try check(zeovpn_lane_capture_open_lan_probe_peer("feth4096", 8) == nil && errno == EPERM)
    try check(zeovpn_lane_capture_open_lan_probe_egress("en0", 4) == nil && errno == EPERM)
    try check(zeovpn_lane_capture_open_filtered("en0", 2) == nil && errno == EINVAL)
    try check(zeovpn_lane_capture_open_filtered("en0", 3) == nil && errno == EINVAL)
}
#endif

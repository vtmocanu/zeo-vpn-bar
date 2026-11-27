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
/// only fixture health makes one inconclusive.
func rootNetworkSpikeLANCollision(_ c: RootNetworkSpikeCaseContext) throws {
    guard let plan = NetworkSpikeLANCollisionPlan(c.request.caseID),
          NetworkSpikeLANCollisionPlan.validSchedule(NetworkSpikeLANCollisionPlan.settleMilliseconds) else {
        throw RootNetworkSpikeFailure.protocolViolation
    }
    let tunnel = try c.tunnel(routes: [])
    let route = try NetworkSpikeRouteIdentity(prefix: plan.tunnelPrefix, interface: tunnel)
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
                prerequisites: Bool = true) throws {
        let target = start.advanced(by: .milliseconds(Int(scheduled)))
        while clock.now < target { Thread.sleep(forTimeInterval: min(0.05, Double(milliseconds(target - clock.now)) / 1_000 + 0.001)) }
        let measured = milliseconds(clock.now - start)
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
        try c.emit(observation(unscoped), variant: window, disposition: valid && unscoped.lookup != .failed ? .observed : .inconclusive,
                   elapsed: measured)
        guard let scopedVariant = NetworkSpikeLANCollisionPlan.scoped(window) else { throw RootNetworkSpikeFailure.protocolViolation }
        try c.emit(observation(scoped), variant: scopedVariant, disposition: valid && scoped.lookup != .failed ? .observed : .inconclusive,
                   elapsed: measured)
        guard let source = networkSpikeLANSource(host: [192, 0, 2, 30], tunnel: tunnelAddress),
              let outsideSource = networkSpikeLANSource(host: [192, 0, 2, 130], tunnel: tunnelAddress),
              let collision = NetworkSpikeLANContext.Collision(
                  scheduledMilliseconds: scheduled, measuredMilliseconds: measured, routeStatus: routeStatus,
                  outsideUnscoped: outsideUnscoped, outsideScoped: outsideScoped, source: source, outsideSource: outsideSource),
              let context = NetworkSpikeLANContext(
                  variant: window, addressStatus: addressStatus, removalStatus: removalStatus, afterRemoval: afterRemoval,
                  lanState: lanState, peerState: peerState, matchingRows: summary?.count, rows: summary?.rows ?? [],
                  unscoped: unscoped, scoped: scoped, collision: collision)
        else { throw RootNetworkSpikeFailure.protocolViolation }
        try c.channel.note(context)
    }
    var routeSequence: UInt32?
    var routeStatus: Int32 = 0
    var addressStatus: Int32?
    func assign() throws -> Int32 {
        let status = try RootNetworkSpikeFeth.address(first.1, sequence: first.0, channel: c.channel, prefixLength: plan.lanPrefixLength)
        guard status == 0 || status == EEXIST else { throw RootNetworkSpikeFailure.worker }
        return status
    }
    func addRoute() throws {
        let (sequence, status) = try RootNetworkSpikeRoutes.addCollision(route, lan: first.1, channel: c.channel)
        routeSequence = sequence; routeStatus = status
        try c.emit(sequence == nil ? .tunnelRouteRefused : .tunnelRouteInstalled, method: .routingSocket,
                   variant: plan.order == .tunnelFirst ? .beforeCollision : .afterCollision)
    }
    var reassignRemoval: Int32?
    var reassignAfterRemoval: NetworkSpikeLANContext.AddressState?
    var reassignStatus: Int32?
    for step in plan.steps {
        switch step {
        case .assignAddress:
            addressStatus = try assign()
        case .addRoute:
            try addRoute()
        case .observe(let window) where window == .afterReassign:
            guard let reassignRemoval, reassignRemoval == 0, reassignAfterRemoval == .absent else {
                try sample(window, start: clock.now, scheduled: 0, routeStatus: nil, addressStatus: nil, removalStatus: reassignRemoval,
                           afterRemoval: reassignAfterRemoval, prerequisites: false)
                continue
            }
            try sample(window, start: clock.now, scheduled: 0, routeStatus: nil, addressStatus: reassignStatus, removalStatus: reassignRemoval,
                       afterRemoval: reassignAfterRemoval, prerequisites: reassignStatus == 0)
        case .observe(let window):
            try sample(window, start: clock.now, scheduled: 0, routeStatus: plan.routeAddedAt(window) ? routeStatus : nil,
                       addressStatus: plan.addressExpected(window) ? addressStatus : nil)
        case .settle(let window):
            // The transition is the step just before this window.
            let start = clock.now
            let collisionAssign = window == .afterCollision && plan.order == .tunnelFirst
            for (offset, scheduled) in NetworkSpikeLANCollisionPlan.settleMilliseconds.enumerated() {
                try sample(window, start: start, scheduled: scheduled,
                           routeStatus: plan.routeAddedAt(window) && offset == 0 ? routeStatus : nil,
                           addressStatus: collisionAssign && offset == 0 ? addressStatus : nil)
            }
        case .withdrawRoute:
            // A refused add left nothing owned to withdraw; the window still samples.
            guard let sequence = routeSequence else { continue }
            try c.channel.remove(sequence: sequence, resource: .route(route)) {
                guard RootNetworkSpikeRoutes.remove(route) else { throw RootNetworkSpikeFailure.worker }
                // A foreign connected route in the same key is expected after an
                // exact-identity delete; it never authorizes a foreign delete. A
                // changed state alone could still be a mismatched tunnel row, so
                // a complete dump must show none before the removal is acknowledged
                // and the withdrawal window samples.
                guard RootNetworkSpikeRoutes.keyHoldsNoTunnelRow(route) else { throw RootNetworkSpikeFailure.worker }
            }
            routeSequence = nil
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
/// classification and the refused-add rule hold their designed shape.
func networkSpikeLANCollisionControls() throws {
    func check(_ condition: Bool) throws { guard condition else { throw RootNetworkSpikeFailure.protocolViolation } }
    let plans = NetworkSpikeLANCollisionPlan.cases.compactMap(NetworkSpikeLANCollisionPlan.init)
    try check(plans.count == 6 && Set(plans.map { "\($0.order)-\($0.overlap)" }).count == 6)
    try check(NetworkSpikeBatch.lanPrefix7b.cases == NetworkSpikeLANCollisionPlan.cases)
    try check(NetworkSpikeLANCollisionPlan.cases.allSatisfy { $0.measurement == .equalLANPrefix && NetworkSpikePlan.methods(for: $0) == [.fakeLAN] })
    for plan in plans {
        try check(plan.lanPrefixLength == (plan.overlap == .covering ? 25 : 24))
        try check(plan.tunnelPrefix == (plan.overlap == .moreSpecific ? .lanLowerHalf : .lanNetwork))
        let steps = plan.steps
        try check(steps.first == (plan.order == .assignFirst ? .assignAddress : .addRoute) && steps.last == .observe(.afterReassign))
        try check(steps.filter { if case .settle = $0 { true } else { false } }.count == 2)
    }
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
    // The native collision writer and host lookup refuse without root, and refuse other ids first.
    var kernel: Int32 = 1, index: UInt32 = 0
    try check(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 4, 8, &kernel) == -1 && errno == EPERM && kernel == 0)
    try check(zeovpn_lane_lan_host_route_get(0, 0, &index) == -1 && errno == EPERM)
    try check(zeovpn_lane_feth_lan_address(4096, 1, 24) == -1 && errno == EPERM)
    try check(zeovpn_lane_feth_lan_address(4096, 1, 23) == -1 && errno == EINVAL)
}
#endif

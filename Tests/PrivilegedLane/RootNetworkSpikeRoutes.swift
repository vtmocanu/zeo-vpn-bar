#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

enum RootNetworkSpikeRoutes {
    static func observe(_ identity: NetworkSpikeRouteIdentity) -> NetworkSpikeResourceState {
        observeDetailed(identity).0
    }
    /// The errno accompanies `.unavailable` and is read before any other call.
    static func observeDetailed(_ identity: NetworkSpikeRouteIdentity) -> (NetworkSpikeResourceState, Int32) {
        let state = identity.scope == .interfaceScoped
            ? zeovpn_lane_spike_scoped_route_state(identity.interface.name, identity.interface.index, identity.prefix.nativeID)
            : zeovpn_lane_spike_route_state(identity.interface.name, identity.interface.index, identity.prefix.nativeID)
        let code = errno
        switch state {
        case 0: return (.absent, 0); case 1: return (.matches, 0); case 2: return (.changed, 0)
        default: return (.unavailable, code)
        }
    }
    /// `phase` names the measurement 13 phase; a scoped route is added only in one.
    static func add(_ identity: NetworkSpikeRouteIdentity, channel: RootNetworkSpikeWorkerChannel,
                    phase: NetworkSpikeCoexistencePhaseKind? = nil) throws -> UInt32 {
        if identity.scope == .interfaceScoped {
            guard let phase else { throw RootNetworkSpikeFailure.protocolViolation }
            return try addScoped(identity, channel: channel, phase: phase)
        }
        let (state, conflict, ignored) = inspect(identity)
        guard state == .absent else {
            // The refusal is unchanged; only its diagnostic is richer.
            guard let conflict else { throw RootNetworkSpikeFailure.baseline }
            throw RootNetworkSpikeRouteRefusal(conflict: conflict)
        }
        let sequence = try channel.mutate(.route(identity)) {
            let status = zeovpn_lane_spike_route_write(identity.interface.name, identity.interface.index, identity.prefix.nativeID, 1)
            let code = errno
            guard status == 0 else { throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO) }
            guard observe(identity) == .matches else { throw RootNetworkSpikeFailure.worker }
            return .route(identity)
        }
        // Only after the add is durable, so the note never interleaves with a grant.
        if let context = NetworkSpikeRouteContext(prefix: identity.prefix, ignoredScopedClones: ignored) { try channel.note(context) }
        return sequence
    }
    /// One dump decides the state and supplies the diagnostic.
    static func inspect(_ identity: NetworkSpikeRouteIdentity) -> (NetworkSpikeResourceState, NetworkSpikeRouteConflict?, UInt32) {
        var report = zeovpn_lane_spike_route_report()
        let result = zeovpn_lane_spike_route_inspect(identity.interface.name, identity.interface.index, identity.prefix.nativeID, &report)
        let state: NetworkSpikeResourceState = switch result { case 0: .absent; case 1: .matches; case 2: .changed; default: .unavailable }
        guard state != .absent else { return (state, nil, report.ignored) }
        return (state, networkSpikeRouteConflict(report, prefix: identity.prefix, expectedIndex: identity.interface.index,
                                                 interfaceKind: networkSpikeInterfaceKind), report.ignored)
    }

    /// The scoped host route (measurement 13): the same intent, grant, write
    /// and exact readback as an unscoped route, through the staged scoped
    /// writer. A row already in its key refuses the add before any intent; it
    /// is never replaced or adopted. After the grant, a write that does not end
    /// accepted is reported with its phase and native stage, and the intent
    /// stays for guarded cleanup.
    private static func addScoped(_ identity: NetworkSpikeRouteIdentity, channel: RootNetworkSpikeWorkerChannel,
                                  phase: NetworkSpikeCoexistencePhaseKind) throws -> UInt32 {
        let (state, code) = observeDetailed(identity)
        guard state == .absent else { throw networkSpikePrecheckFailure(state: state, errnoCode: code, phase: phase, guardWrite: false) }
        return try channel.mutate(.route(identity)) {
            var stage: Int32 = 0
            let status = zeovpn_lane_spike_scoped_route_write_detailed(identity.interface.name, identity.interface.index,
                                                                       identity.prefix.nativeID, 1, &stage)
            let code = status == 0 ? 0 : errno
            try networkSpikeCoexistenceWrite(stage: stage, errnoCode: code, readback: observe(identity), phase: phase, guardWrite: false)
            return .route(identity)
        }
    }

    /// Whether a collision add is admitted: the case's own unscoped collision
    /// route (so the upper /25 only in a split case), beside a fake-Ethernet LAN.
    static func collisionAdmitted(_ identity: NetworkSpikeRouteIdentity, lan: NetworkSpikeInterfaceIdentity, caseID: NetworkSpikeCase) -> Bool {
        NetworkSpikeLANCollisionPlan.admits(identity, for: caseID) && lan.kind == .fakeEthernet && lan.index != 0
    }

    /// Measurements 7b and 7c: the collision tunnel route, added the way the
    /// product adds a route, with the kernel's refusal (`EEXIST` for an
    /// occupied key) recorded instead of stopping the case. Before any intent
    /// the key may hold rows only on the fixture LAN interface; any other row
    /// refuses. Returns the manifest sequence when applied, and the add's
    /// errno (0 for success).
    static func addCollision(_ identity: NetworkSpikeRouteIdentity, lan: NetworkSpikeInterfaceIdentity, caseID: NetworkSpikeCase,
                             channel: RootNetworkSpikeWorkerChannel) throws -> (UInt32?, Int32) {
        guard collisionAdmitted(identity, lan: lan, caseID: caseID) else { throw RootNetworkSpikeFailure.protocolViolation }
        var report = zeovpn_lane_spike_route_report()
        let state = zeovpn_lane_spike_route_inspect(identity.interface.name, identity.interface.index, identity.prefix.nativeID, &report)
        let rows = withUnsafeBytes(of: report.rows) { Array($0.bindMemory(to: zeovpn_lane_spike_route_row.self)) }
            .prefix(Int(min(report.recorded, UInt32(ZEOVPN_LANE_ROUTE_REPORT_ROWS))))
        let onlyLAN = state == 2 && report.matching == report.recorded && rows.allSatisfy { $0.index == lan.index }
        guard state == 0 || onlyLAN else {
            let (_, conflict, _) = inspect(identity)
            guard let conflict else { throw RootNetworkSpikeFailure.baseline }
            throw RootNetworkSpikeRouteRefusal(conflict: conflict)
        }
        var status: Int32 = 0
        let sequence = try channel.mutateRouteAllowingRefusal(.route(identity)) {
            var kernel: Int32 = 0
            let result = zeovpn_lane_spike_lan_collision_route_add(identity.interface.name, identity.interface.index,
                                                                   identity.prefix.nativeID, lan.index, &kernel)
            let code = errno
            if result == 0 {
                guard observe(identity) == .matches else { throw RootNetworkSpikeFailure.worker }
                return .route(identity)
            }
            // Only the kernel's own answer is a refusal; any other failure leaves the add's fate unknown.
            guard kernel == 1, code > 0 else { throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO) }
            status = code
            return nil
        }
        return (sequence, status)
    }

    /// The collision key check, from one complete dump: no owned row in the
    /// key, and no row of the key on the tunnel at all. The supervisor's own
    /// check after a refused add, and the worker's after withdrawing the
    /// route; false for any route that is not the case's own collision route.
    static func keyHoldsNoTunnelRow(_ identity: NetworkSpikeRouteIdentity, caseID: NetworkSpikeCase) -> Bool {
        guard NetworkSpikeLANCollisionPlan.admits(identity, for: caseID) else { return false }
        var report = zeovpn_lane_spike_route_report()
        let result = zeovpn_lane_spike_route_inspect(identity.interface.name, identity.interface.index, identity.prefix.nativeID, &report)
        let state: NetworkSpikeResourceState = switch result { case 0: .absent; case 1: .matches; case 2: .changed; default: .unavailable }
        let rows = withUnsafeBytes(of: report.rows) { Array($0.bindMemory(to: zeovpn_lane_spike_route_row.self)) }
            .prefix(Int(min(report.recorded, UInt32(ZEOVPN_LANE_ROUTE_REPORT_ROWS))))
        return NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: state, matching: report.matching, recorded: report.recorded,
                                                                     rowIndexes: rows.map(\.index), tunnelIndex: identity.interface.index)
    }

    static func remove(_ identity: NetworkSpikeRouteIdentity) -> Bool {
        guard observe(identity) == .matches else { return false }
        if identity.scope == .interfaceScoped {
            return zeovpn_lane_spike_scoped_route_write(identity.interface.name, identity.interface.index, identity.prefix.nativeID, 0) == 0
        }
        return zeovpn_lane_spike_route_write(identity.interface.name, identity.interface.index, identity.prefix.nativeID, 0) == 0
    }
}
/// A measurement 13 add refused before any intent: a row in its key (blocked)
/// or an unreadable table.
func networkSpikePrecheckFailure(state: NetworkSpikeResourceState, errnoCode: Int32, phase: NetworkSpikeCoexistencePhaseKind,
                                 guardWrite: Bool) -> NetworkSpikeWorkerFailure {
    .init(stage: guardWrite ? .coexistenceGuardWrite : .coexistenceRouteWrite,
          errorID: state == .unavailable ? .routeObservationUnavailable : .keyOccupied,
          errnoCode: state == .unavailable ? errnoCode : nil, coexistencePhase: phase, writeStage: .precheck, readback: state)
}
/// Throws the classified failure unless the staged write ended accepted.
func networkSpikeCoexistenceWrite(stage: Int32, errnoCode: Int32, readback: NetworkSpikeResourceState,
                                  phase: NetworkSpikeCoexistencePhaseKind, guardWrite: Bool) throws {
    // An unknown stage value is treated as a send whose fate is unknown.
    let staged = NetworkSpikeWriteStage(rawValue: stage) ?? .send
    let write = NetworkSpikeCoexistenceWrite.classify(stage: staged, errno: errnoCode, readback: readback)
    if let failure = NetworkSpikeWorkerFailure.coexistence(phase: phase, guardWrite: guardWrite, write: write, stage: staged,
                                                           errnoCode: errnoCode, readback: readback) {
        throw failure
    }
}
struct RootNetworkSpikeRouteRefusal: Error { let conflict: NetworkSpikeRouteConflict }

/// The kind of interface that currently holds `index`, from its name prefix only.
func networkSpikeInterfaceKind(_ index: UInt32) -> NetworkSpikeRouteConflict.InterfaceKind {
    var buffer = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
    guard index != 0, if_indextoname(index, &buffer) != nil else { return .absent }
    let name = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    if name.hasPrefix("utun") { return .tunnel }
    if name.hasPrefix("lo") { return .loopback }
    if name.hasPrefix("bridge") { return .bridge }
    if name.hasPrefix("en") || name.hasPrefix("feth") { return .ethernet }
    return .other
}

let networkSpikeRouteFlagBits: [(NetworkSpikeRouteConflict.Flag, Int32)] = [
    (.up, RTF_UP), (.gateway, RTF_GATEWAY), (.host, RTF_HOST), (.reject, RTF_REJECT), (.dynamic, RTF_DYNAMIC),
    (.modified, RTF_MODIFIED), (.done, RTF_DONE), (.cloning, RTF_CLONING), (.xresolve, RTF_XRESOLVE),
    (.llinfo, RTF_LLINFO), (.static, RTF_STATIC), (.blackhole, RTF_BLACKHOLE), (.proto2, RTF_PROTO2),
    (.proto1, RTF_PROTO1), (.prcloning, RTF_PRCLONING), (.wascloned, RTF_WASCLONED), (.proto3, RTF_PROTO3),
    (.local, RTF_LOCAL), (.broadcast, RTF_BROADCAST), (.multicast, RTF_MULTICAST), (.ifscope, RTF_IFSCOPE),
    (.condemned, RTF_CONDEMNED), (.ifref, RTF_IFREF), (.proxy, RTF_PROXY), (.router, RTF_ROUTER),
    (.delclone, RTF_DELCLONE), (.noifref, RTF_NOIFREF), (.pinned, RTF_PINNED), (.dead, RTF_DEAD), (.global, RTF_GLOBAL),
]

/// Pure mapping of a native report; `interfaceKind` is injected for controls.
func networkSpikeRouteConflict(_ report: zeovpn_lane_spike_route_report, prefix: NetworkSpikeRoutePrefix, expectedIndex: UInt32,
                               interfaceKind: (UInt32) -> NetworkSpikeRouteConflict.InterfaceKind) -> NetworkSpikeRouteConflict? {
    let state: NetworkSpikeRouteConflict.State
    switch report.state { case 1: state = .matches; case 2: state = .changed; default: state = .unavailable }
    let stage: NetworkSpikeRouteConflict.Stage? = switch Int(report.stage) {
        case ZEOVPN_LANE_ROUTE_STAGE_IDENTITY: .identity
        case ZEOVPN_LANE_ROUTE_STAGE_DUMP: .dump
        case ZEOVPN_LANE_ROUTE_STAGE_PARSE: .parse
        default: nil
    }
    let native = withUnsafeBytes(of: report.rows) { Array($0.bindMemory(to: zeovpn_lane_spike_route_row.self)) }
    let rows = native.prefix(Int(min(report.recorded, UInt32(NetworkSpikeRouteConflict.maximumRows)))).map { row in
        let known = networkSpikeRouteFlagBits.reduce(UInt32(0)) { $0 | UInt32(bitPattern: $1.1) }
        let family: NetworkSpikeRouteConflict.GatewayFamily = switch Int32(row.gateway_family) {
            case AF_LINK: .link; case AF_INET: .inet; case AF_INET6: .inet6; case AF_UNSPEC: .none; default: .other
        }
        return NetworkSpikeRouteConflict.Row(expectedInterface: row.index == expectedIndex, interfaceKindNow: interfaceKind(row.index),
            flags: networkSpikeRouteFlagBits.filter { row.flags & UInt32(bitPattern: $0.1) != 0 }.map(\.0),
            otherFlagBits: row.flags & ~known != 0, gatewayFamily: family,
            gatewayIndexMatchesExpected: family == .link && row.gateway_index == expectedIndex,
            ignoredAsScopedClone: row.ignored_scoped_clone != 0)
    }
    return NetworkSpikeRouteConflict(prefix: prefix, state: state, stage: state == .unavailable ? stage : nil,
                                     errnoCode: state == .unavailable ? report.error : nil,
                                     matchingRows: report.matching, rows: Array(rows))
}
/// Run without root: the native report maps to allowlisted fields, and only an
/// unavailable observation carries a stage and errno.
func networkSpikeRouteConflictControls() throws {
    let known = networkSpikeRouteFlagBits.reduce(UInt32(0)) { $0 | UInt32(bitPattern: $1.1) }
    guard let unnamed = (0..<32).map({ UInt32(1) << $0 }).first(where: { known & $0 == 0 }) else { throw RootNetworkSpikeFailure.protocolViolation }
    var report = zeovpn_lane_spike_route_report()
    report.state = 2; report.matching = 7; report.recorded = 2; report.error = EINVAL; report.stage = 3
    report.rows.0 = .init(index: 8, flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_WASCLONED) | unnamed,
                          gateway_family: AF_INET, gateway_index: 0, ignored_scoped_clone: 0)
    report.rows.1 = .init(index: 7, flags: UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_HOST), gateway_family: AF_LINK, gateway_index: 7, ignored_scoped_clone: 0)
    let kinds: (UInt32) -> NetworkSpikeRouteConflict.InterfaceKind = { $0 == 7 ? .tunnel : .ethernet }
    guard let changed = networkSpikeRouteConflict(report, prefix: .firstServer, expectedIndex: 7, interfaceKind: kinds),
          changed.state == .changed, changed.stage == nil, changed.errnoCode == nil, changed.matchingRows == 7,
          changed.rows == [
              .init(expectedInterface: false, interfaceKindNow: .ethernet, flags: [.up, .gateway, .host, .wascloned],
                    otherFlagBits: true, gatewayFamily: .inet, gatewayIndexMatchesExpected: false),
              .init(expectedInterface: true, interfaceKindNow: .tunnel, flags: [.up, .static, .proto1, .host],
                    otherFlagBits: false, gatewayFamily: .link, gatewayIndexMatchesExpected: true),
          ] else { throw RootNetworkSpikeFailure.protocolViolation }
    var failed = zeovpn_lane_spike_route_report()
    failed.state = -1; failed.stage = Int32(ZEOVPN_LANE_ROUTE_STAGE_DUMP); failed.error = ENOMEM
    guard let unavailable = networkSpikeRouteConflict(failed, prefix: .ipv6Server, expectedIndex: 7, interfaceKind: kinds),
          unavailable.state == .unavailable, unavailable.stage == .dump, unavailable.errnoCode == ENOMEM, unavailable.rows.isEmpty,
          networkSpikeWorkerFailure(RootNetworkSpikeRouteRefusal(conflict: unavailable), stage: .routeAdd)
              == .init(stage: .routeAdd, errorID: .routeObservationUnavailable, errnoCode: ENOMEM, routeConflict: unavailable),
          networkSpikeWorkerFailure(RootNetworkSpikeRouteRefusal(conflict: changed), stage: .routeAdd)
              == .init(stage: .routeAdd, errorID: .routePresentBeforeAdd, routeConflict: changed),
          networkSpikeInterfaceKind(1) == .loopback, networkSpikeInterfaceKind(0) == .absent
    else { throw RootNetworkSpikeFailure.protocolViolation }
}
#endif

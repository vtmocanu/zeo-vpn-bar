#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
@testable import ZeoVPNHelperCore

func rootRouteCase(resources: RootResources, fixture: String, invoking: InvokingIdentity) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let before = try LaneRoutes.capture(interface: nil)
    var opened: (any TunnelInterface)?
    for unit in 256...383 {
        do { opened = try POSIXTunnelInterfaces().openInterface(unit: unit); break }
        catch TunnelInterfaceError.unitBusy { continue }
    }
    guard let interface = opened else { throw InterfaceCaseFailure.noUnit }
    resources.record(interface)
    let route = try RootScopedRoute(interface: interface.name.rawValue, before: before)
    resources.record(route)
    guard try KernelInterfaceSnapshot.read(interface.name.rawValue).addresses.isEmpty else { throw ScopedRouteFailure.changed }
    let baseline = try LaneRoutes.capture(interface: interface.name.rawValue)
    try route.install()
    let installed = try LaneRoutes.capture(interface: interface.name.rawValue)
    guard RootScopedRoute.validDelta(before: baseline, after: installed, interface: interface.name.rawValue) else {
        LaneRoutes.reportDelta(site: "scoped-route-install", before: baseline, after: installed, testInterface: interface.name.rawValue)
        throw ScopedRouteFailure.changed
    }
    let executableFD = try LaneFiles.openExecutable(fixture, invokingUID: invoking.uid)
    Darwin.close(executableFD)
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    var transferred = false
    defer {
        if pair[1] >= 0 { Darwin.close(pair[1]) }
        if !transferred { Darwin.close(pair[0]) }
    }
    try pair.forEach { try LaneMessage.configureSocket($0) }
    let pid = fixture.withCString { zeovpn_lane_spawn_desktop_route_probe($0, invoking.uid, invoking.gid, pair[1]) }
    guard pid > 0 else { throw LaneMessageError.ioFailure }
    let child = LaneChild(pid: pid)
    do { try resources.record(child, uid: nil) }
    catch { _ = try? child.killAndReap(); throw error }
    resources.record(descriptor: pair[0])
    transferred = true
    Darwin.close(pair[1]); pair[1] = -1
    try LaneMessage(kind: .setup, body: JSONSerialization.data(withJSONObject: ["candidate": "ipv4"])).write(to: pair[0])
    let message = try LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(15)))
    guard message.kind == .progress else { throw LaneMessageError.unknownKind }
    let observation = try RootRouteObservation.decode(message.body)
    guard try KernelInterfaceSnapshot.read(interface.name.rawValue).addresses.isEmpty else { throw ScopedRouteFailure.changed }
    try LaneMessage.requireEnd(from: pair[0])
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    guard try child.poll() == LaneChildOutcome(forced: false, exitStatus: 0, signal: nil) else { throw LaneChildError.waitFailed }
    resources.release(descriptor: pair[0])
    try route.remove()
    interface.close()
    let detach = ContinuousClock.now.advanced(by: .seconds(5))
    while if_nametoindex(interface.name.rawValue) != 0 && ContinuousClock.now < detach { Thread.sleep(forTimeInterval: 0.01) }
    guard if_nametoindex(interface.name.rawValue) == 0 else { throw InterfaceCaseFailure.remained }
    try route.verifyRestored()
    // Categories are fixed enum values; no arbitrary endpoint or error text.
    guard observation.unusable == (observation.result == .addressNotAvailable) else { throw ScopedRouteFailure.changed }
    switch observation.result {
    case .addressNotAvailable: report("natural-route-probe", "pass", "kernel-address-not-available-production-probe")
    case .connected: report("natural-route-probe", "explained", "scoped-unaddressed-route-probe-connected")
    case .noRoute: report("natural-route-probe", "explained", "scoped-unaddressed-route-probe-no-route")
    case .invalid: report("natural-route-probe", "explained", "scoped-unaddressed-route-probe-invalid")
    case .refused: report("natural-route-probe", "explained", "scoped-unaddressed-route-probe-refused")
    case .other: report("natural-route-probe", "explained", "scoped-unaddressed-route-probe-other-kernel-result")
    }
}
#endif

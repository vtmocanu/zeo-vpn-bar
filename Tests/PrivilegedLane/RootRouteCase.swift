#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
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
    let name = interface.name.rawValue
    guard try KernelInterfaceSnapshot.read(name).addresses.isEmpty else { throw ScopedRouteFailure.changed }
    // The kernel refuses a scoped route on an address-less utun (ENETUNREACH,
    // measured as root). Install it while the interface holds an IPv4 address,
    // then remove the address: the state a tunnel leaves when its address goes
    // away under a live route.
    try interface.applyHostAddresses(ipv4: IPAddressLiteral(rawValue: "192.0.2.10"), ipv6: nil, mtu: 1400)
    let baseline = try LaneRoutes.capture(interface: name)
    try route.install()
    let installed = try LaneRoutes.capture(interface: name)
    guard RootScopedRoute.validDelta(before: baseline, after: installed, interface: name) else {
        LaneRoutes.reportDelta(site: "scoped-route-install", before: baseline, after: installed, testInterface: name)
        throw ScopedRouteFailure.changed
    }
    LaneRoutes.reportOwnAddressChange(site: "scoped-route-install", before: baseline, after: installed)
    interface.removeHostAddresses()
    guard try KernelInterfaceSnapshot.read(name).addresses.isEmpty else { throw ScopedRouteFailure.changed }
    guard try LaneRoutes.capture(interface: name).contains(where: { RootScopedRoute.isTarget($0) }) else {
        // The kernel purged the route with the address: no route-unusable state
        // can be produced locally without fault injection.
        try route.remove()
        interface.close()
        let detach = ContinuousClock.now.advanced(by: .seconds(5))
        while if_nametoindex(name) != 0 && ContinuousClock.now < detach { Thread.sleep(forTimeInterval: 0.01) }
        guard if_nametoindex(name) == 0 else { throw InterfaceCaseFailure.remained }
        try route.verifyRestored()
        report("natural-route-probe", "explained", "kernel-refuses-unaddressed-route-and-purges-it-with-the-address")
        return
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
    case .connected: report("natural-route-probe", "explained", "route-after-address-removal-probe-connected")
    case .noRoute: report("natural-route-probe", "explained", "route-after-address-removal-probe-no-route")
    case .invalid: report("natural-route-probe", "explained", "route-after-address-removal-probe-invalid")
    case .refused: report("natural-route-probe", "explained", "route-after-address-removal-probe-refused")
    case .other: report("natural-route-probe", "explained", "route-after-address-removal-probe-other-kernel-result")
    }
}
#endif

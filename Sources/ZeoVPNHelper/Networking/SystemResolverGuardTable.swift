#if ZEOVPN_ROUTE_SLICE
import Darwin
import VPNCore
import ZeoVPNHelperLaunch

/// M3 D1e, unwired: loopback reject guards on the real routing table. Writes
/// exactly what the measurement-14 lane wrote (UP, STATIC, PROTO1, REJECT,
/// with the loopback as gateway and interface). It grants no authority:
/// ownership, readback before a delete and proof of absence stay with
/// `ResolverLifecycle` and `GuardRouteMatcher`.
struct SystemResolverGuardTable: ResolverGuardTable {
    typealias Send = @Sendable (zeovpn_route_spec, Int32) -> (code: Int32, provenance: Int32)
    typealias LoopbackCheck = @Sendable (UInt32) -> Bool

    private let routes: POSIXRouteTable
    private let send: Send
    private let isLoopback: LoopbackCheck

    init(routes: POSIXRouteTable = POSIXRouteTable(), send: @escaping Send = POSIXRouteTable.sendDetailed,
         isLoopback: @escaping LoopbackCheck = Self.isLoopback) {
        self.routes = routes
        self.send = send
        self.isLoopback = isLoopback
    }

    /// The interface named `lo0`, both ways.
    static func isLoopback(_ index: UInt32) -> Bool {
        guard index > 0, index <= UInt32(UInt16.max), if_nametoindex("lo0") == index else { return false }
        var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &name) != nil else { return false }
        return String(cString: name) == "lo0"
    }

    func readRoutes() throws -> [KernelRoute] {
        try routes.routes(of: .ipv4)
    }

    func install(_ route: GuardRoute) throws(GuardTableError) {
        let (code, provenance) = try exchange(route, Int32(ZEOVPN_ROUTE_ADD))
        guard code != 0 else { return }
        guard provenance == Int32(ZEOVPN_ROUTE_PROVENANCE_KERNEL) else { throw .unavailable }
        throw code == EEXIST ? .exists : .refused
    }

    /// A kernel ESRCH returns normally: only the caller's full readback can
    /// prove the guard absent.
    func remove(_ route: GuardRoute) throws(GuardTableError) {
        let (code, provenance) = try exchange(route, Int32(ZEOVPN_ROUTE_DELETE))
        guard code != 0 else { return }
        guard provenance == Int32(ZEOVPN_ROUTE_PROVENANCE_KERNEL) else { throw .unavailable }
        if code == ESRCH { return }
        throw .refused
    }

    private func exchange(_ route: GuardRoute, _ type: Int32) throws(GuardTableError) -> (code: Int32, provenance: Int32) {
        guard isLoopback(route.loopbackIndex), let spec = Self.spec(route) else { throw .refused }
        return send(spec, type)
    }

    static func spec(_ route: GuardRoute) -> zeovpn_route_spec? {
        guard var spec = try? KernelRouteMapping.spec(prefix: route.prefix) else { return nil }
        spec.gateway_kind = Int32(ZEOVPN_ROUTE_GATEWAY_LINK)
        spec.gateway_index = route.loopbackIndex
        spec.interface_index = route.loopbackIndex
        spec.scoped = 0
        spec.reject = 1
        return spec
    }
}
#endif

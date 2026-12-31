#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import VPNCore
@testable import ZeoVPNHelperCore

/// The routing seams a route-slice helper needs, in memory, for the
/// app-to-helper journeys: without them the helper cannot prove its gateway's
/// route and refuses every start (`gatewayRouteUnusable`), as it must.
/// Writes are keyed like the kernel (prefix plus scope); `get` selects no
/// route, so a gateway is never covered and needs no protection. Like the
/// kernel, rows on an interface go when it closes (`isOpen` false for its
/// index), checked at every access.
final class IntegrationRouteTable: RouteTable, @unchecked Sendable {
    private let lock = NSLock()
    private var stored: [KernelRoute] = []
    private let isOpen: @Sendable (UInt32) -> Bool

    init(isOpen: @escaping @Sendable (UInt32) -> Bool) { self.isOpen = isOpen }

    /// Every row the helper installed and the kernel would still hold.
    var rows: [KernelRoute] { lock.withLock { purge(); return stored } }

    /// Under the lock.
    private func purge() { stored.removeAll { !isOpen($0.interfaceIndex) } }

    private func key(_ prefix: IPPrefix, scoped: Bool, index: UInt32) -> String {
        "\(prefix.rawValue)|\(scoped ? index : 0)"
    }

    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
        lock.withLock { purge(); return stored.filter { $0.prefix.address.family == family } }
    }

    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? { nil }

    func add(_ request: RouteRequest) throws {
        try lock.withLock {
            purge()
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard !stored.contains(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else {
                throw RouteTableError.exists
            }
            stored.append(Self.row(for: request))
        }
    }

    func change(_ request: RouteRequest) throws {
        try lock.withLock {
            purge()
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let at = stored.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else {
                throw RouteTableError.notFound
            }
            stored[at] = Self.row(for: request)
        }
    }

    func delete(_ request: RouteRequest) throws {
        try lock.withLock {
            purge()
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let at = stored.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else {
                throw RouteTableError.notFound
            }
            stored.remove(at: at)
        }
    }

    /// The row the kernel reports for an added request (flags as measured).
    static func row(for request: RouteRequest) -> KernelRoute {
        let host = request.prefix.length == request.prefix.address.bitWidth
        var flags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1)
        if host { flags |= UInt32(RTF_HOST) }
        if request.scoped { flags |= UInt32(RTF_IFSCOPE) }
        if !host, case .link = request.gateway { flags |= UInt32(RTF_PRCLONING) }
        let gateway: KernelRoute.Gateway
        switch request.gateway {
        case .link(let index): gateway = .link(index: index)
        case .address(let address, let scope): gateway = .address(address, scope: scope); flags |= UInt32(RTF_GATEWAY)
        }
        let index: UInt32 = if case .link(let i) = request.gateway, !request.scoped { i } else { request.interfaceIndex }
        return KernelRoute(prefix: request.prefix, gateway: gateway, interfaceIndex: index, flags: flags)
    }
}

/// A `utunN` the journeys opened is present, with index 1000 + N, until it
/// closes; any other name is absent.
struct IntegrationInterfacePresence: InterfacePresenceObserver {
    let interfaces: LaneInterfaces

    func observe(_ name: String) -> InterfacePresence { isOpen(name) ? .present : .absent }

    func index(of name: String) -> UInt32? { isOpen(name) ? Self.index(of: name) : nil }

    func isOpen(_ name: String) -> Bool {
        interfaces.opened.contains { $0.name.rawValue == name && !$0.isClosed }
    }

    func isOpen(index: UInt32) -> Bool {
        interfaces.opened.contains { Self.index(of: $0.name.rawValue) == index && !$0.isClosed }
    }

    static func index(of name: String) -> UInt32? {
        guard name.hasPrefix("utun"), let unit = UInt32(name.dropFirst(4)) else { return nil }
        return 1_000 + unit
    }
}

/// No local networks and no system resolvers: nothing is skipped or protected.
struct IntegrationNetworkSnapshot: NetworkSnapshotReader {
    func attachedSubnets() -> [IPPrefix]? { [] }
    func attachedNetworks() -> [LocalNetwork]? { [] }
    func systemResolvers() -> [IPAddressLiteral]? { [] }
}
#endif

import Foundation
import VPNCore
@testable import ZeoVPNHelperCore

/// An in-memory routing table. Writes are keyed like the kernel (prefix plus
/// scope) so collisions behave the same; it does not model kernel route
/// selection. `get` returns only what a test scripted in `selections`.
/// Requests are recorded in order; failures can be injected per operation.
final class RouteTableDouble: RouteTable, @unchecked Sendable {
    enum Operation: Hashable { case add(RouteRequest), change(RouteRequest), delete(RouteRequest), get(IPPrefix, UInt32?), routes }
    private let lock = NSLock()
    private(set) var rows: [KernelRoute] = []
    private(set) var operations: [Operation] = []
    var failures: [Operation: RouteTableError] = [:]
    struct Selection: Hashable { let prefix: IPPrefix; let scope: UInt32? }
    /// The route a GET for (prefix, scope) selects; absent means none.
    var selections: [Selection: KernelRoute] = [:]
    /// Runs inside every add, before it takes effect, outside the lock: a
    /// test can block, stop or race the caller there.
    var onAdd: (@Sendable (RouteRequest) -> Void)?
    /// Runs inside every get, before it answers, outside the lock.
    var onGet: (@Sendable (IPPrefix) -> Void)?
    /// Runs before every dump, outside the lock.
    var onRoutes: (@Sendable () -> Void)?
    /// Runs inside every change, before it takes effect, outside the lock.
    var onChange: (@Sendable (RouteRequest) -> Void)?

    init(rows: [KernelRoute] = []) { self.rows = rows }

    private func key(_ prefix: IPPrefix, scoped: Bool, index: UInt32) -> String { "\(prefix.rawValue)|\(scoped ? index : 0)" }
    private func record(_ operation: Operation) throws {
        try lock.withLock {
            operations.append(operation)
            if let failure = failures[operation] { throw failure }
        }
    }

    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
        try record(.routes)
        lock.withLock { onRoutes }?()
        return lock.withLock { rows.filter { $0.prefix.address.family == family } }
    }

    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? {
        try record(.get(prefix, scope))
        lock.withLock { onGet }?(prefix)
        return lock.withLock { selections[Selection(prefix: prefix, scope: scope)] }
    }

    func add(_ request: RouteRequest) throws {
        try record(.add(request))
        lock.withLock { onAdd }?(request)
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard !rows.contains(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.exists }
            rows.append(Self.row(for: request))
        }
    }

    func change(_ request: RouteRequest) throws {
        try record(.change(request))
        lock.withLock { onChange }?(request)
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let index = rows.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.notFound }
            rows[index] = Self.row(for: request)
        }
    }

    func delete(_ request: RouteRequest) throws {
        try record(.delete(request))
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let index = rows.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.notFound }
            rows.remove(at: index)
        }
    }

    /// Replaces one row in place, as a foreign writer changing it would.
    func replace(_ row: KernelRoute, with replacement: KernelRoute) {
        lock.withLock { if let index = rows.firstIndex(of: row) { rows[index] = replacement } }
    }

    /// The kernel's purge when an interface goes away: every row on it.
    func purge(interfaceIndex: UInt32) {
        lock.withLock { rows.removeAll { $0.interfaceIndex == interfaceIndex } }
    }

    static func row(for request: RouteRequest) -> KernelRoute {
        let host = request.prefix.length == request.prefix.address.bitWidth
        var flags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1)
        if host { flags |= UInt32(RTF_HOST) }
        if request.scoped { flags |= UInt32(RTF_IFSCOPE) }
        // As measured (`US1c`): the kernel adds RTF_PRCLONING to a network
        // interface route.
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

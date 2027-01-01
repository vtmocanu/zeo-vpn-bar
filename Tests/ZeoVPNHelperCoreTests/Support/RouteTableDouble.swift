import Foundation
import VPNCore
@testable import ZeoVPNHelperCore

/// An in-memory routing table. Writes are keyed like the kernel (prefix plus
/// scope) so collisions behave the same. `get` returns only what a test
/// scripted in `selections`, unless `longestPrefixWith` is set.
/// Requests are recorded in order; failures can be injected per operation.
final class RouteTableDouble: RouteTable, @unchecked Sendable {
    enum Operation: Hashable { case add(RouteRequest), change(RouteRequest), delete(RouteRequest), get(IPPrefix, UInt32?), routes }
    private let lock = NSLock()
    private var table: [KernelRoute] = []
    private var log: [Operation] = []
    /// Read under the lock: the helper's own checks use the table meanwhile.
    var rows: [KernelRoute] { lock.withLock { table } }
    var operations: [Operation] { lock.withLock { log } }
    @Guarded var failures: [Operation: RouteTableError] = [:]
    /// Adds that write their row and then fail, as when a reply is lost.
    @Guarded var writtenThenTimedOut: Set<RouteRequest> = []
    struct Selection: Hashable { let prefix: IPPrefix; let scope: UInt32? }
    /// The route a GET for (prefix, scope) selects; absent means none.
    @Guarded var selections: [Selection: KernelRoute] = [:]
    /// When set, an unscoped GET with no entry in `selections` selects the
    /// longest matching unscoped row, as the kernel does, over this table's
    /// rows and the ones given here (for example the guards').
    @Guarded var longestPrefixWith: (@Sendable () -> [KernelRoute])? = nil
    /// Runs inside every add, before it takes effect, outside the lock: a
    /// test can block, stop or race the caller there.
    @Guarded var onAdd: (@Sendable (RouteRequest) -> Void)? = nil
    /// Runs inside every get, before it answers, outside the lock.
    @Guarded var onGet: (@Sendable (IPPrefix) -> Void)? = nil
    /// Runs before every dump, outside the lock.
    @Guarded var onRoutes: (@Sendable () -> Void)? = nil
    /// Runs inside every change, before it takes effect, outside the lock.
    @Guarded var onChange: (@Sendable (RouteRequest) -> Void)? = nil

    /// The next N dumps fail.
    private var failDumps = 0
    func failNextDumps(_ count: Int) { lock.withLock { failDumps = count } }
    /// Runs inside every delete, before it takes effect, outside the lock.
    @Guarded var onDelete: (@Sendable (RouteRequest) -> Void)? = nil

    init(rows: [KernelRoute] = []) { table = rows }

    private func key(_ prefix: IPPrefix, scoped: Bool, index: UInt32) -> String { "\(prefix.rawValue)|\(scoped ? index : 0)" }
    private func record(_ operation: Operation) throws {
        try lock.withLock {
            log.append(operation)
            if let failure = failures[operation] { throw failure }
        }
    }

    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
        try record(.routes)
        try lock.withLock { if failDumps > 0 { failDumps -= 1; throw RouteTableError.timedOut } }
        lock.withLock { onRoutes }?()
        return lock.withLock { table.filter { $0.prefix.address.family == family } }
    }

    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? {
        try record(.get(prefix, scope))
        lock.withLock { onGet }?(prefix)
        let (chosen, others) = lock.withLock { (selections[Selection(prefix: prefix, scope: scope)], longestPrefixWith) }
        guard chosen == nil, scope == nil, let others else { return chosen }
        return (lock.withLock { table } + others())
            .filter { !$0.isScoped && $0.isUp && RoutePrefixArithmetic.contains($0.prefix, address: prefix.address) }
            .max { $0.prefix.length < $1.prefix.length }
    }

    func add(_ request: RouteRequest) throws {
        try record(.add(request))
        lock.withLock { onAdd }?(request)
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard !table.contains(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.exists }
            table.append(Self.row(for: request))
            if writtenThenTimedOut.contains(request) { throw RouteTableError.timedOut }
        }
    }

    func change(_ request: RouteRequest) throws {
        try record(.change(request))
        lock.withLock { onChange }?(request)
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let index = table.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.notFound }
            table[index] = Self.row(for: request)
        }
    }

    func delete(_ request: RouteRequest) throws {
        try record(.delete(request))
        lock.withLock { onDelete }?(request)
        try lock.withLock {
            let k = key(request.prefix, scoped: request.scoped, index: request.interfaceIndex)
            guard let index = table.firstIndex(where: { key($0.prefix, scoped: $0.isScoped, index: $0.interfaceIndex) == k }) else { throw RouteTableError.notFound }
            table.remove(at: index)
        }
    }

    /// Replaces one row in place, as a foreign writer changing it would.
    func replace(_ row: KernelRoute, with replacement: KernelRoute) {
        lock.withLock { if let index = table.firstIndex(of: row) { table[index] = replacement } }
    }

    /// Injects a failure, or takes it away, while other threads use the table.
    func fail(_ operation: Operation, with error: RouteTableError?) { lock.withLock { failures[operation] = error } }

    /// Another writer's row appearing, or one going away.
    func place(_ row: KernelRoute) { lock.withLock { table.append(row) } }
    func drop(_ row: KernelRoute) { lock.withLock { table.removeAll { $0 == row } } }

    /// The kernel's purge when an interface goes away: every row on it.
    func purge(interfaceIndex: UInt32) {
        lock.withLock { table.removeAll { $0.interfaceIndex == interfaceIndex } }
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

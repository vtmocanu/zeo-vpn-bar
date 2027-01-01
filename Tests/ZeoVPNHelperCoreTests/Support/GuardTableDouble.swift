import Darwin
import Foundation
import VPNCore
@testable import ZeoVPNHelperCore

/// An IPv4 routing table holding loopback reject guards as the kernel reads
/// them back. An add never replaces a row. Failures are injected per call.
final class GuardTableDouble: ResolverGuardTable, @unchecked Sendable {
    /// What an installed guard reads back as (see `GuardRouteMatcher`).
    static let guardFlags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT | RTF_PRCLONING)

    private let lock = NSLock()
    private var storage: [KernelRoute] = []
    private var counts = (installs: 0, removes: 0)
    /// The next N dumps fail.
    @Guarded var failDumps = 0
    /// Dumps with these 1-based call numbers fail.
    @Guarded var failDumpNumbers: Set<Int> = []
    private var dumpCount = 0
    /// The next install of this route fails with the error, without adding.
    @Guarded var failInstall: [GuardRoute: GuardTableError] = [:]
    /// Every install fails with this, without writing (any route).
    @Guarded var failEveryInstall: GuardTableError? = nil
    /// Runs before every dump, outside the lock.
    @Guarded var onDump: (@Sendable () -> Void)? = nil
    /// Runs before every install or remove, outside the lock.
    @Guarded var onWrite: (@Sendable () -> Void)? = nil
    /// The next install of this route adds a row with these flags instead.
    @Guarded var installFlags: [GuardRoute: UInt32] = [:]
    /// The next remove of this route fails with the error, without removing.
    @Guarded var failRemove: [GuardRoute: GuardTableError] = [:]
    /// Right before the next install of this route, another writer adds this row.
    @Guarded var raceBeforeInstall: [GuardRoute: KernelRoute] = [:]

    var rows: [KernelRoute] { lock.withLock { storage } }
    var installs: Int { lock.withLock { counts.installs } }
    var removes: Int { lock.withLock { counts.removes } }

    /// The exact row an installed guard reads back as.
    static func row(_ route: GuardRoute, flags: UInt32 = guardFlags) -> KernelRoute {
        KernelRoute(prefix: route.prefix, gateway: .link(index: route.loopbackIndex), interfaceIndex: route.loopbackIndex, flags: flags)
    }

    /// Another writer's row.
    func add(_ row: KernelRoute) { lock.withLock { storage.append(row) } }

    /// Another writer removes every row at this prefix.
    func take(_ prefix: IPPrefix) { lock.withLock { storage.removeAll { $0.prefix == prefix } } }

    func readRoutes() throws -> [KernelRoute] {
        onDump?()
        return try lock.withLock {
            dumpCount += 1
            let fails = $failDumps.update { left in
                guard left > 0 else { return false }
                left -= 1
                return true
            }
            if fails { throw GuardTableError.unavailable }
            if failDumpNumbers.contains(dumpCount) { throw GuardTableError.unavailable }
            return storage
        }
    }

    func install(_ route: GuardRoute) throws(GuardTableError) {
        onWrite?()
        let failure: GuardTableError? = lock.withLock {
            counts.installs += 1
            if let row = raceBeforeInstall.removeValue(forKey: route) { storage.append(row) }
            if let error = failInstall.removeValue(forKey: route) ?? failEveryInstall { return error }
            if storage.contains(where: { $0.prefix == route.prefix }) { return .exists }
            storage.append(Self.row(route, flags: installFlags.removeValue(forKey: route) ?? Self.guardFlags))
            return nil
        }
        if let failure { throw failure }
    }

    func remove(_ route: GuardRoute) throws(GuardTableError) {
        onWrite?()
        let failure: GuardTableError? = lock.withLock {
            counts.removes += 1
            if let error = failRemove.removeValue(forKey: route) { return error }
            guard let index = storage.firstIndex(of: Self.row(route)) else { return .refused }
            storage.remove(at: index)
            return nil
        }
        if let failure { throw failure }
    }
}

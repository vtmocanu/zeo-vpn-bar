import CryptoKit
import Foundation
import PrivilegedIPC
import VPNCore

/// Two connected VPNs that both have routes for some of the same addresses
/// (PRD #93), worked out from what the gateway sent and what the helper
/// reports. Nothing here reads or changes the system.
public struct RouteOverlap: Equatable, Sendable {
    /// What one connected VPN brings. `metadata` and `report` are those of the
    /// attempt that is connected now.
    public struct VPN: Equatable, Sendable {
        public let id: ProfileID
        public let metadata: EngineNetworkMetadata
        public let report: EngineNetworkReport

        public init(id: ProfileID, metadata: EngineNetworkMetadata, report: EngineNetworkReport) {
            self.id = id
            self.metadata = metadata
            self.report = report
        }

        /// How much of all public addresses the routes in use cover, without
        /// those the user added, and whichever VPN is used where another one
        /// has a smaller route. Not complete when the helper skipped more
        /// than it listed: then it can be less. Nil without routes.
        public var publicShare: (percent: Int, isComplete: Bool)? {
            guard hasRoutes, let used else { return nil }
            let routes = RouteOverlap.routes(used, excludes: excludes, skipped: report.skipped)
            return (PublicShare.percent(of: routes.compactMap(\.prefix)), report.skippedOverflow == 0)
        }

        /// With truncated routes the helper applies none.
        fileprivate var hasRoutes: Bool {
            (report.failure == nil || report.failure == .takeoverFailed) && !metadata.overflow.contains(.routePrefixes)
        }

        /// What the gateway sent, without its routes when the user does not
        /// use them: the helper installs none of them then.
        fileprivate var used: EngineNetworkMetadata? {
            try? metadata.using(dnsServersOf: [], gatewayRoutes: report.usesGatewayRoutes)
        }

        /// What the user leaves out of this VPN, the helper cuts out like the
        /// gateway's excludes, so it is not asked for either.
        fileprivate var excludes: [IPPrefix] { metadata.ipv4SplitExclude + metadata.ipv6SplitExclude + report.leftOutRoutes }
    }

    public struct Part: Equatable, Sendable {
        public let prefix: IPPrefix
        /// The VPN whose route is used, which can be a third one. Nil in every
        /// part when that is not certain.
        public let used: ProfileID?
    }

    /// In the order the VPNs were given.
    public let first: ProfileID
    public let second: ProfileID
    /// All shared addresses, in order and without overlaps.
    public let parts: [Part]
    /// Names the shared addresses without containing them. The same whichever
    /// VPN is used and however the routes are cut. Nil when the helper's list
    /// was cut, so that there can be more shared addresses.
    public let digest: String?

    public var isComplete: Bool { digest != nil }

    /// Every overlapping pair of these VPNs. One whose routes are not applied
    /// takes no part.
    public static func find(_ vpns: [VPN]) -> [RouteOverlap] {
        let applied = vpns.compactMap(Applied.init)
        var overlaps: [RouteOverlap] = []
        for (index, a) in applied.enumerated() {
            for b in applied.dropFirst(index + 1) {
                if let overlap = overlap(a, b, among: applied) { overlaps.append(overlap) }
            }
        }
        return overlaps
    }

    private static func overlap(_ a: Applied, _ b: Applied, among all: [Applied]) -> RouteOverlap? {
        let isComplete = a.isComplete && b.isComplete
        // Beside a cut list, only a skip that names the other VPN is certain.
        let shared = isComplete ? AddressRange.common(a.asked, b.asked)
            : AddressRange.joined((a.skipped(for: b.id) + b.skipped(for: a.id)).map(\.range))
        guard !shared.isEmpty else { return nil }
        // A cut list can also hide which routes are there, so it gives no name.
        let parts = (isComplete ? usedParts(shared, among: all) : nil) ?? unnamedParts(shared)
        return RouteOverlap(first: a.id, second: b.id, parts: parts, digest: isComplete ? digest(shared) : nil)
    }

    /// The same addresses, without saying which VPN is used.
    public func unnamed() -> RouteOverlap {
        let shared = AddressRange.joined(parts.map { AddressBlock($0.prefix).range })
        return RouteOverlap(first: first, second: second, parts: Self.unnamedParts(shared), digest: digest)
    }

    private static func unnamedParts(_ shared: [AddressRange]) -> [Part] {
        shared.flatMap(\.blocks).compactMap { block in block.prefix.map { Part(prefix: $0, used: nil) } }
    }

    /// The shared ranges cut by the VPN that is used. Nil unless that is
    /// certain for all of them.
    private static func usedParts(_ shared: [AddressRange], among all: [Applied]) -> [Part]? {
        var routes: [(block: AddressBlock, owner: ProfileID)] = []
        for vpn in all {
            let touching = vpn.routes.filter { !AddressRange.common([$0.range], shared).isEmpty }
            guard !touching.isEmpty else { continue }
            guard vpn.isCounted else { return nil }
            routes += touching.map { ($0, vpn.id) }
        }
        // Two VPNs cannot both hold one route; the reports are of different moments.
        guard Set(routes.map(\.block)).count == routes.count else { return nil }

        var parts: [Part] = []
        var covered: [AddressRange] = []
        let owned = smallestRoutes(routes)
        // Neighbouring addresses of one owner are shown as one.
        for owner in all.map(\.id) {
            let ranges = AddressRange.common(shared, AddressRange.joined(owned.filter { $0.owner == owner }.map(\.range)))
            covered += ranges
            parts += ranges.flatMap(\.blocks).compactMap { block in block.prefix.map { Part(prefix: $0, used: owner) } }
        }
        guard AddressRange.joined(covered) == shared else { return nil }
        return parts.sorted { AddressPoint($0.prefix.address) < AddressPoint($1.prefix.address) }
    }

    /// Each address with the smallest route that contains it. Two routes are
    /// nested or apart, so the open ones form a stack with the smallest on top.
    private static func smallestRoutes(_ routes: [(block: AddressBlock, owner: ProfileID)]) -> [(range: AddressRange, owner: ProfileID)] {
        var result: [(range: AddressRange, owner: ProfileID)] = []
        var open: [(last: AddressPoint, owner: ProfileID)] = []
        var position: AddressPoint?
        func close() {
            let top = open.removeLast()
            if let from = position, from <= top.last {
                result.append((.init(first: from, last: top.last), top.owner))
                position = top.last.next
            }
        }
        for route in routes.sorted(by: { ($0.block.first, $0.block.length) < ($1.block.first, $1.block.length) }) {
            let range = route.block.range
            while let top = open.last, top.last < range.first { close() }
            if let top = open.last, let from = position, from < range.first, let end = range.first.previous {
                result.append((.init(first: from, last: end), top.owner))
            }
            position = range.first
            open.append((range.last, route.owner))
        }
        while !open.isEmpty { close() }
        return result
    }

    private static func digest(_ shared: [AddressRange]) -> String {
        let text = shared.map { range in
            let ends = [range.first, range.last].map { "\($0.high):\($0.low)" }.joined(separator: "-")
            return (range.first.isIPv6 ? "6 " : "4 ") + ends
        }.joined(separator: "\n")
        return SHA256.hash(data: Data(text.utf8)).map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
    }

    // MARK: One VPN

    /// Whether this policy leaves its VPN without any route, whatever the
    /// gateway reports: it does not use the gateway's, and the user's own are
    /// missing or all left out.
    public static func leavesNoRoute(_ policy: NetworkPolicy?) -> Bool {
        guard let policy, !policy.usesGatewayRoutes else { return false }
        return leavesNoRoute(added: policy.includedRoutes, leftOut: policy.excludedRoutes)
    }

    /// The same for the user's routes while they are being edited.
    public static func leavesNoRoute(added: some Sequence<IPPrefix>, leftOut: some Sequence<IPPrefix>) -> Bool {
        let removed = AddressRange.joined((specialPrefixes + leftOut).map { AddressBlock($0).range })
        return added.allSatisfy { AddressBlock($0).range.subtracting(removed).isEmpty }
    }

    /// The special-purpose ranges the helper never routes into a tunnel. A
    /// test holds them equal to the helper's own.
    static let specialPrefixes = [
        "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
        "::/128", "::1/128", "fe80::/10", "ff00::/8", "::ffff:0.0.0.0/96",
    ].compactMap(IPPrefix.init(rawValue:))

    /// The routes the helper installs for these includes, in its own order of
    /// steps. When its list of skips was cut, some of them may not be there.
    static func routes(_ metadata: EngineNetworkMetadata, added: [IPPrefix] = [], excludes: [IPPrefix],
                       skipped: [EngineNetworkReport.Skipped]) -> [AddressBlock] {
        // A route that the VPN keeps although a local network has the range too
        // is listed only to say so: it is installed.
        let skips = Set(skipped.filter { $0.reason != .localNetworkKept }.map { AddressBlock($0.prefix) })
        // `0.0.0.0/32`, which the helper ignores as an exclude, lies in a
        // special range anyway.
        let removed = AddressRange.joined((specialPrefixes + excludes).map { AddressBlock($0).range })
        var seen: Set<AddressBlock> = []
        var routes: [AddressBlock] = []
        for include in (metadata.ipv4SplitInclude + metadata.ipv6SplitInclude + added).map(AddressBlock.init) where !skips.contains(include) {
            for piece in include.range.subtracting(removed).flatMap(\.blocks) where !skips.contains(piece) && seen.insert(piece).inserted {
                routes.append(piece)
            }
        }
        return routes
    }

    private struct Applied {
        let id: ProfileID
        let routes: [AddressBlock]
        /// Its routes, and what it did not get because another VPN has it.
        let asked: [AddressRange]
        /// The helper listed every skip.
        let isComplete: Bool
        /// The routes above are exactly the installed ones.
        let isCounted: Bool
        private let skips: [EngineNetworkReport.Skipped]

        init?(_ vpn: VPN) {
            let report = vpn.report
            guard vpn.hasRoutes else { return nil }
            id = vpn.id
            guard let used = vpn.used else { return nil }
            routes = RouteOverlap.routes(used, added: report.addedRoutes, excludes: vpn.excludes, skipped: report.skipped)
            skips = report.skipped.filter { $0.reason == .ownedByOtherProfile }
            asked = AddressRange.joined((routes + skips.map { AddressBlock($0.prefix) }).map(\.range))
            isComplete = report.skippedOverflow == 0
            let dnsRoutes = Self.dnsRouteCount(report, routes: routes)
            isCounted = isComplete && dnsRoutes != nil && routes.count + (dnsRoutes ?? 0) == Int(report.installedRouteCount)
        }

        func skipped(for owner: ProfileID) -> [AddressBlock] {
            skips.filter { $0.owner == owner }.map { AddressBlock($0.prefix) }
        }

        /// The helper's own host routes for DNS, which its count includes: one
        /// per server without a route of its own, and one for the address that
        /// shares each server's guard. Nil when it is not known.
        private static func dnsRouteCount(_ report: EngineNetworkReport, routes: [AddressBlock]) -> Int? {
            switch report.dns {
            case nil, .publicationHeld?, .notApplied?: return 0
            case .failed?, .failedCleanupPending?, .cleanupPending?: return nil
            case .configured?:
                guard let servers = report.dnsPlan?.servers else { return nil }
                let own = Set(routes)
                return servers.count + servers.count { !own.contains(.init(first: AddressPoint($0), length: Int($0.bitWidth))) }
            }
        }
    }
}

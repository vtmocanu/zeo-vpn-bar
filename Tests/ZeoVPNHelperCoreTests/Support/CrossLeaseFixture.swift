import Darwin
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

/// A fake serial network section for the pure cross-lease plans: it commits
/// plans into an ownership view, a journal and kernel rows, the way the later
/// runtime step will. Documentation values only; the physical interface is 4.
enum CrossLeaseFixture {
    static func address(_ text: String) -> IPAddressLiteral { IPAddressLiteral(rawValue: text)! }
    static func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }

    static let defaultV4 = KernelRoute(prefix: prefix("0.0.0.0/0"), gateway: .address(address("192.0.2.1"), scope: 0), interfaceIndex: 4,
                                       flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
    static let defaultV6 = KernelRoute(prefix: prefix("::/0"), gateway: .address(address("fe80::1"), scope: 4), interfaceIndex: 4,
                                       flags: UInt32(RTF_UP | RTF_GATEWAY | RTF_STATIC))
    /// The connected LAN route of acceptance examples 4 and 5.
    static let lanV4 = KernelRoute(prefix: prefix("192.0.2.0/24"), gateway: .link(index: 4), interfaceIndex: 4, flags: UInt32(RTF_UP))

    struct Lease: Hashable {
        let id: LeaseID
        let tunnel: UInt32
        let hostV4: IPAddressLiteral
        let hostV6: IPAddressLiteral
        let gateway: IPAddressLiteral

        /// Lease `n` (below 50 for distinct hosts): tunnel `8 + n`, hosts inside the test prefixes (a
        /// prefix containing a host is kept), an IPv6 gateway no IPv4 route
        /// covers unless a test names another.
        static func number(_ n: Int, gateway: String? = nil) -> Lease {
            Lease(id: syntheticLeaseID(n), tunnel: UInt32(8 + n), hostV4: address("198.51.100.\(200 + n % 50)"),
                  hostV6: address("2001:db8:9::\(n)"), gateway: address(gateway ?? "2001:db8:ffff::\(n)"))
        }

        var live: RouteSlicePlan.LiveLease { .init(leaseID: id, gatewayAddress: gateway) }
    }

    struct Push {
        var v4: [String] = []
        var v4Exclude: [String] = []
        var v6: [String] = []
        var v6Exclude: [String] = []
        /// The ranges the user leaves out.
        var leftOut: [String] = []
        /// The ranges the user adds.
        var added: [String] = []
    }

    static func metadata(_ lease: Lease, _ push: Push) throws -> EngineNetworkMetadata {
        try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: lease.hostV4, netmask: address("255.255.255.255")),
            ipv6: IPv6Assignment(address: lease.hostV6, prefixLength: 64), mtu: 1_400,
            dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
            ipv4SplitInclude: push.v4.map(prefix), ipv4SplitExclude: push.v4Exclude.map(prefix),
            ipv6SplitInclude: push.v6.map(prefix), ipv6SplitExclude: push.v6Exclude.map(prefix),
            gatewayAddress: lease.gateway, overflow: [])
    }

    static func tunnelRow(_ route: RouteRequest) -> KernelRoute { RouteTableDouble.row(for: route) }

    struct Network {
        /// Live leases in connection order (connecting ones after).
        var leases: [Lease] = []
        var pushes: [LeaseID: Push] = [:]
        /// Connected leases, in connection order.
        var connected: [Lease] = []
        var view = RouteSlicePlan.OwnershipView.empty
        var baseRows: [KernelRoute] = [defaultV4, defaultV6]
        var lans: [IPPrefix] = []
        var resolvers: [IPAddressLiteral] = []
        /// Table entries whose kernel row is gone (a stale owner entry).
        var missingRows: Set<RouteRequest> = []
        /// What the planned section executes: same-kind re-points on.
        var repointsEnabled = true

        private var tunnelRows: [KernelRoute] {
            view.tunnelRoutes.filter { !missingRows.contains($0.route) }.map { tunnelRow($0.route) }
        }

        var journal: [LeaseJournalSnapshot.ProtectionRoute] { view.protections.map(\.record) }

        var kernelRoutes: [KernelRoute] {
            baseRows + tunnelRows + journal.compactMap { $0.request.map(RouteTableDouble.row(for:)) }
        }

        func installed(_ lease: Lease) -> [IPPrefix] { view.tunnelRoutes.filter { $0.owner == lease.id }.map(\.route.prefix) }

        func input(for lease: Lease) throws -> RouteSlicePlan.Input {
            RouteSlicePlan.Input(
                leaseID: lease.id, metadata: try metadata(lease, pushes[lease.id] ?? Push()),
                leftOutRoutes: (pushes[lease.id]?.leftOut ?? []).map(prefix),
                addedRoutes: (pushes[lease.id]?.added ?? []).map(prefix), tunnelIndex: lease.tunnel,
                helperTunnelInterfaces: Set(leases.map(\.tunnel)), helperTunnelHosts: leases.flatMap { [$0.hostV4, $0.hostV6] },
                localNetworks: lans, systemResolvers: resolvers, kernelRoutes: kernelRoutes, journaledProtections: journal,
                crossLease: .init(leases: leases.map(\.live), ownership: view, repointsEnabled: repointsEnabled))
        }

        /// Makes a lease live (its gateway counts) without connecting it.
        mutating func admit(_ lease: Lease, _ push: Push) {
            if !leases.contains(lease) { leases.append(lease) }
            pushes[lease.id] = push
        }

        func plan(_ lease: Lease, cap: Int = RouteSlicePlan.maximumTunnelRoutes,
                  helperRouteLimit: RouteSlicePlan.HelperRouteLimit = .refuse) throws -> RouteSlicePlan.Plan {
            try RouteSlicePlan.make(try input(for: lease), maximumTunnelRoutes: cap, helperRouteLimit: helperRouteLimit)
        }

        @discardableResult
        mutating func connect(_ lease: Lease, _ push: Push, cap: Int = RouteSlicePlan.maximumTunnelRoutes) throws -> RouteSlicePlan.Plan {
            admit(lease, push)
            let plan = try plan(lease, cap: cap)
            commit(lease, plan)
            if !connected.contains(lease) { connected.append(lease) }
            return plan
        }

        /// Records what applying the plan installs, as the section would.
        mutating func commit(_ lease: Lease, _ plan: RouteSlicePlan.Plan) {
            let existing = Set(view.tunnelRoutes.map(\.route))
            view.tunnelRoutes += plan.tunnelRoutes.filter { !existing.contains($0) }.map { .init(owner: lease.id, route: $0) }
            guard let cross = plan.crossLease else { return }
            for shared in cross.sharedProtections {
                if let index = view.protections.firstIndex(where: { $0.record == shared.record }) {
                    view.protections[index] = .init(holder: shared.holder, record: shared.record, references: shared.references)
                }
            }
            for planned in cross.newProtections {
                var record = planned.record
                record.phase = .applied
                view.protections.append(.init(holder: planned.holder, record: record, references: planned.references))
            }
        }

        func releaseInput(_ lease: Lease) throws -> RouteReleasePlan.Input {
            let remaining = leases.filter { $0 != lease }
            // The released interface is gone, and its routes with it.
            let rows = baseRows + tunnelRows.filter { $0.interfaceIndex != lease.tunnel }
                + journal.compactMap { $0.request.map(RouteTableDouble.row(for:)) }
            return RouteReleasePlan.Input(
                releasing: lease.id, releasedTunnelIndex: lease.tunnel, leases: leases.map(\.live), ownership: view,
                remaining: try connected.filter { $0 != lease }.map {
                    .init(leaseID: $0.id, metadata: try metadata($0, pushes[$0.id] ?? Push()),
                          leftOutRoutes: (pushes[$0.id]?.leftOut ?? []).map(prefix),
                          addedRoutes: (pushes[$0.id]?.added ?? []).map(prefix), tunnelIndex: $0.tunnel)
                },
                helperTunnelInterfaces: Set(remaining.map(\.tunnel)), helperTunnelHosts: remaining.flatMap { [$0.hostV4, $0.hostV6] },
                localNetworks: lans, systemResolvers: resolvers, kernelRoutes: rows, journaledProtections: journal,
                executesRepoints: repointsEnabled)
        }

        /// Plans the release and adopts the table it leaves.
        @discardableResult
        mutating func release(_ lease: Lease) throws -> RouteReleasePlan.Plan {
            let plan = try RouteReleasePlan.make(try releaseInput(lease))
            leases.removeAll { $0 == lease }
            connected.removeAll { $0 == lease }
            pushes[lease.id] = nil
            view = plan.ownership
            return plan
        }
    }
}

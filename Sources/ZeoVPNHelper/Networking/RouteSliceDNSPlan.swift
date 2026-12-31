import PrivilegedIPC
import VPNCore

/// Route slice S9a: which pushed DNS servers and domains one lease may
/// publish as a scoped resolver. Pure, like `RouteSlicePlan`: every system
/// read is passed in. Nothing is published from this value until the
/// resolver's confinement is measured (S9m).
///
/// A server is usable only when this lease's tunnel would carry its queries:
/// either the most specific covering route is one of the lease's installed
/// tunnel routes, or nothing more specific than a default route covers it, in
/// which case the plan adds a tunnel host route for it. A server only a
/// broader tunnel route covers also gets its own host route (a pinned one):
/// its guard is more specific than that route. A server that is
/// excluded, on a local network, special, a system resolver, the pinned
/// gateway, a helper tunnel host, protected, or covered by a more specific
/// foreign route is never usable, and no route is added to override that.
enum RouteSliceDNSPlan {
    static let maximumServers = DNSCandidateSelection.maximumServers
    static let maximumDomains = 64

    enum ServerReason: Equatable, Sendable {
        case familyUnavailable, linkLocal, specialPurpose, systemResolver, excluded, localNetwork
        /// The pinned gateway address.
        case gateway
        /// The address of a helper tunnel interface.
        case helperHost
        /// The plan keeps this address on the physical path.
        case protected
        /// A foreign route more specific than a default route, or a foreign
        /// route at the key the tunnel route would need, covers it, or it is
        /// this Mac's router.
        case routedElsewhere
        /// No tunnel route covers it and the best foreign route is not one
        /// usable default (none, down, reject, ambiguous or unusable hop).
        case noUsableRoute
        /// No capacity left under the lease's route cap for its host route.
        case overCap
    }

    enum DomainReason: Equatable, Sendable {
        case specialPurpose
        /// A single label: only VPN-wide DNS (PRD #5) could answer it.
        case requiresVPNWideDNS
        case tooMany
        /// Accepted, but no pushed server is usable, so nothing is published.
        case serversUnreachable
    }

    struct SkippedServer: Equatable, Sendable {
        let server: IPAddressLiteral
        let reason: ServerReason
    }

    struct SkippedDomain: Equatable, Sendable {
        let domain: DNSDomain
        let reason: DomainReason
    }

    struct Input: Sendable {
        let metadata: EngineNetworkMetadata
        /// The names the user adds. Kept apart from the gateway's, and without
        /// a default: no plan may forget them.
        let addedDomains: [DNSDomain]
        /// As in `RouteSlicePlan.Input`: a server in one of them is not used.
        let leftOutRoutes: [IPPrefix]
        let tunnelIndex: UInt32
        /// The tunnel routes the lease installs (planned, or actually
        /// installed after conflicts and skips).
        let tunnelRoutes: [RouteRequest]
        /// Addresses the lease's protections keep on the physical path,
        /// installed or reused.
        let protectedAddresses: [IPAddressLiteral]
        let helperTunnelHosts: [IPAddressLiteral]
        let systemResolvers: [IPAddressLiteral]
        let localNetworks: [IPPrefix]
        /// The kernel routes before this lease applies anything, both
        /// families. Rows on helper tunnel interfaces are ignored.
        let kernelRoutes: [KernelRoute]
        let helperTunnelInterfaces: Set<UInt32>
        /// Route capacity left under the lease's cap after its tunnel routes.
        let remainingRouteCapacity: Int
    }

    struct Plan: Equatable, Sendable {
        /// Usable servers in pushed order.
        let servers: [IPAddressLiteral]
        /// Tunnel host routes for usable servers no tunnel route covers.
        let serverRoutes: [RouteRequest]
        /// Tunnel host routes for usable servers a broader installed tunnel
        /// route already carries.
        var pinnedRoutes: [RouteRequest] = []
        /// Pushed split domains, then the default domain, deduplicated; after
        /// `adding`, all names to publish.
        let matchDomains: [DNSDomain]
        /// The user's names that the gateway did not push, not yet approved.
        var profileDomains: [DNSDomain] = []
        let skippedServers: [SkippedServer]
        let skippedDomains: [SkippedDomain]

        /// Publish only with at least one usable server and one domain.
        var publishes: Bool { !servers.isEmpty && !(matchDomains.isEmpty && profileDomains.isEmpty) }

        /// This plan with the approved names beside the gateway's: the
        /// profile's and those of the approval. Servers and routes stay.
        func adding(_ extra: [DNSDomain]) -> Plan {
            Plan(servers: servers, serverRoutes: serverRoutes, pinnedRoutes: pinnedRoutes, matchDomains: matchDomains + extra,
                 skippedServers: skippedServers, skippedDomains: skippedDomains)
        }

        /// This plan without `held`: names that another VPN has.
        func without(_ held: [DNSDomain]) -> Plan {
            Plan(servers: servers, serverRoutes: serverRoutes, pinnedRoutes: pinnedRoutes, matchDomains: matchDomains.filter { !held.contains($0) },
                 profileDomains: profileDomains, skippedServers: skippedServers, skippedDomains: skippedDomains)
        }
    }

    enum Refusal: Error, Equatable, Sendable {
        case invalidInput
        case limitExceeded
    }

    static func make(_ input: Input) throws(Refusal) -> Plan {
        let metadata = input.metadata
        // Server routes use the excludes, so truncated routes refuse
        // too. Only an extra search suffix (never used: search domains are
        // user-specified) leaves the DNS input complete.
        guard metadata.overflow.subtracting(.searchDomains).isEmpty else { throw .invalidInput }
        guard input.kernelRoutes.count <= RouteSlicePlan.maximumKernelRoutes,
              input.tunnelRoutes.count <= RouteSlicePlan.maximumTunnelRoutes,
              input.helperTunnelHosts.count <= RouteSlicePlan.maximumHelperTunnelHosts,
              input.helperTunnelInterfaces.count <= RouteSlicePlan.maximumHelperTunnels,
              input.systemResolvers.count <= RouteSlicePlan.maximumSystemResolvers,
              input.localNetworks.count <= RouteSlicePlan.maximumLocalNetworks,
              input.protectedAddresses.count <= RouteSlicePlan.maximumJournaledProtections
        else { throw .limitExceeded }
        // The same tunnel facts the route plan requires, and capacity that
        // keeps the lease within its route cap.
        let validIndex = 1...UInt32(UInt16.max)
        let ownHosts = [metadata.ipv4?.address, metadata.ipv6?.address].compactMap { $0 }
        guard validIndex.contains(input.tunnelIndex), input.helperTunnelInterfaces.allSatisfy(validIndex.contains),
              input.helperTunnelInterfaces.contains(input.tunnelIndex), ownHosts.allSatisfy(input.helperTunnelHosts.contains),
              input.tunnelRoutes.allSatisfy({ $0.gateway == .link(index: input.tunnelIndex) && $0.interfaceIndex == input.tunnelIndex && !$0.scoped }),
              (0...RouteSlicePlan.maximumTunnelRoutes).contains(input.remainingRouteCapacity),
              input.tunnelRoutes.count + input.remainingRouteCapacity <= RouteSlicePlan.maximumTunnelRoutes
        else { throw .invalidInput }

        let requested = domains(metadata, added: input.addedDomains)
        var matchDomains = requested.pushed, profileDomains = requested.added, skippedDomains = requested.skipped
        // Without an accepted domain nothing would be published: no server
        // is considered and no route is proposed.
        guard !(matchDomains.isEmpty && profileDomains.isEmpty) else {
            return Plan(servers: [], serverRoutes: [], matchDomains: [], skippedServers: [], skippedDomains: skippedDomains)
        }

        // Local rejections first, with the existing candidate rules.
        let local: DNSCandidateSelection.Result
        do {
            local = try DNSCandidateSelection.select(
                servers: metadata.dnsServers, families: .init(ipv4: metadata.ipv4 != nil, ipv6: metadata.ipv6 != nil),
                systemResolvers: input.systemResolvers, excludes: LeftOutRoutes.excludes(metadata, leftOut: input.leftOutRoutes),
                localNetworks: input.localNetworks, inputLimit: RouteSlicePlan.preprocessingWorkLimit)
        } catch { throw .invalidInput }
        var skipped = local.rejected.map { SkippedServer(server: $0.server, reason: reason($0.reason)) }

        // Selection as the protection model does it: longest prefix over every
        // unscoped row first (down, reject and unusable rows still block), then
        // the forwarding check; equal best rows are ambiguous.
        let unscoped = input.kernelRoutes.filter { !$0.isScoped && !input.helperTunnelInterfaces.contains($0.interfaceIndex) }
        let foreign = KernelRouteSnapshot.routes(unscoped)
        let base = UInt64(foreign.count)
        let ours = input.tunnelRoutes.enumerated().map { index, route in
            ProtectedRouteModel.Route(id: base + UInt64(index), prefix: route.prefix, nextHop: .interface, interfaceIndex: input.tunnelIndex)
        }
        let ourIDs = Set(ours.map(\.id))
        var budget: ProtectedRouteModel.OperationBudget
        do { budget = try .init(limit: RouteSlicePlan.operationLimit) } catch { throw .invalidInput }
        let protected = Set(input.protectedAddresses), hosts = Set(input.helperTunnelHosts)
        var servers: [IPAddressLiteral] = [], serverRoutes: [RouteRequest] = [], pinnedRoutes: [RouteRequest] = []
        var capacity = input.remainingRouteCapacity
        for server in local.candidates {
            if server == metadata.gatewayAddress { skipped.append(.init(server: server, reason: .gateway)); continue }
            // This Mac's router: no host route may take it into the tunnel.
            if foreign.contains(where: { $0.prefix.length == 0 && $0.nextHop == .address(server) }) { skipped.append(.init(server: server, reason: .routedElsewhere)); continue }
            if hosts.contains(server) { skipped.append(.init(server: server, reason: .helperHost)); continue }
            if protected.contains(server) { skipped.append(.init(server: server, reason: .protected)); continue }
            let selected: ProtectedRouteModel.Route?
            do { selected = try ProtectedRouteModel.lookup(server, routes: foreign + ours, budget: &budget) } catch { throw .limitExceeded }
            guard let host = IPPrefix(rawValue: "\(server.rawValue)/\(server.bitWidth)") else { throw .invalidInput }
            let hostRoute = RouteRequest(prefix: host, gateway: .link(index: input.tunnelIndex), interfaceIndex: input.tunnelIndex, scoped: false)
            if let selected, ourIDs.contains(selected.id) {
                if selected.prefix.length < server.bitWidth {
                    guard capacity > 0 else { skipped.append(.init(server: server, reason: .overCap)); continue }
                    capacity -= 1
                    pinnedRoutes.append(hostRoute)
                }
                servers.append(server)
                continue
            }
            // Not ours: a tunnel route covering it lost to, or tied with, a
            // foreign row; or no tunnel route covers it.
            if ours.contains(where: { $0.prefix.address.family == server.family && RoutePrefixArithmetic.contains($0.prefix, address: server) }) {
                skipped.append(.init(server: server, reason: .routedElsewhere)); continue
            }
            // A host route is proposed only over one usable default route.
            let fallback: ProtectedRouteModel.Route?
            do { fallback = try ProtectedRouteModel.lookup(server, routes: foreign, budget: &budget) } catch { throw .limitExceeded }
            guard let fallback else {
                // A longer foreign row that is down or ambiguous is still policy.
                let covered = foreign.contains { $0.prefix.length > 0 && $0.prefix.address.family == server.family
                    && RoutePrefixArithmetic.contains($0.prefix, address: server) }
                skipped.append(.init(server: server, reason: covered ? .routedElsewhere : .noUsableRoute)); continue
            }
            guard fallback.prefix.length == 0 else { skipped.append(.init(server: server, reason: .routedElsewhere)); continue }
            guard capacity > 0 else { skipped.append(.init(server: server, reason: .overCap)); continue }
            capacity -= 1
            serverRoutes.append(hostRoute)
            servers.append(server)
        }
        if servers.isEmpty {
            skippedDomains += (matchDomains + profileDomains).map { .init(domain: $0, reason: .serversUnreachable) }
            matchDomains = []
            profileDomains = []
        }
        return Plan(servers: servers, serverRoutes: serverRoutes, pinnedRoutes: pinnedRoutes, matchDomains: matchDomains,
                    profileDomains: profileDomains, skippedServers: skipped, skippedDomains: skippedDomains)
    }

    struct RequestedDomains: Equatable, Sendable {
        let pushed: [DNSDomain]
        /// The user's names that are not pushed as well.
        let added: [DNSDomain]
        let skipped: [SkippedDomain]
        var isEmpty: Bool { pushed.isEmpty && added.isEmpty }
    }

    /// Pushed split domains, then the default domain: a server pushing only a
    /// default domain still gets that domain answered by its resolver. The
    /// user's names, already checked as a profile's, fill what is left of the
    /// limit.
    static func domains(_ metadata: EngineNetworkMetadata, added: [DNSDomain]) -> RequestedDomains {
        var seen: Set<DNSDomain> = [], kept: [DNSDomain] = [], skipped: [SkippedDomain] = []
        for domain in metadata.splitDNSDomains + [metadata.defaultDomain].compactMap({ $0 }) where seen.insert(domain).inserted {
            switch RequestedPolicyClaims.specialDomainReason(domain) {
            case nil:
                if kept.count < maximumDomains { kept.append(domain) } else { skipped.append(.init(domain: domain, reason: .tooMany)) }
            case .requiresVPNWideDNS?: skipped.append(.init(domain: domain, reason: .requiresVPNWideDNS))
            // Any other reason is a refusal of the name itself.
            case .some: skipped.append(.init(domain: domain, reason: .specialPurpose))
            }
        }
        let own = added.filter { seen.insert($0).inserted }, room = maximumDomains - kept.count
        skipped += own.dropFirst(room).map { .init(domain: $0, reason: .tooMany) }
        return .init(pushed: kept, added: Array(own.prefix(room)), skipped: skipped)
    }

    private static func reason(_ reason: DNSCandidateSelection.Reason) -> ServerReason {
        switch reason {
        case .familyUnavailable: .familyUnavailable
        case .linkLocal: .linkLocal
        case .specialPurpose: .specialPurpose
        case .systemResolver: .systemResolver
        case .excluded: .excluded
        case .localNetwork: .localNetwork
        }
    }
}

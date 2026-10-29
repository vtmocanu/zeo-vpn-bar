import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: provisional combined route and DNS requests")
struct RequestedNetworkCompositionTests {
    typealias Model = RequestedNetworkComposition
    typealias Network = ProtectedRouteModel

    @Test
    func twoProfilesComposeWithoutGlobalOrCrossProfileDNS() throws {
        let first = try request(1, includes: ["198.51.100.0/24"], servers: ["198.51.100.53"], domains: ["a.test"])
        let second = try request(2, includes: ["203.0.113.0/24"], servers: ["203.0.113.53"], domains: ["b.test", "lab.b.test"])
        let result = try compose([first, second])
        #expect(result.failure == nil && result.plan.leases.count == 2)
        #expect(result.plan.leases[0].baseRoutes == first.includes)
        #expect(result.plan.leases[0].servers == first.servers && result.plan.leases[0].domains == first.domains)
        #expect(result.plan.leases[1].servers == second.servers && result.plan.leases[1].domains == second.domains)
        #expect(result.plan.leases.allSatisfy { $0.dnsHostRoutes.isEmpty })
        #expect(result.plan.protections.isEmpty)
    }

    @Test(arguments: ["198.51.100.53", "2001:db8::53"])
    func fallbackAddsOnlyThisLeaseHostAndPreservesAddressFamily(text: String) throws {
        let input = try request(1, servers: [text], domains: ["work.test"])
        let result = try compose([input])
        let server = try address(text)
        #expect(result.plan.leases[0].dnsHostRoutes == [try prefix(text + "/\(server.bitWidth)")])
        #expect(result.plan.leases[0].servers == input.servers && result.plan.leases[0].domains == input.domains)
    }

    @Test
    func identicalDNSHostsFollowConnectionOrderAndTakeOverOnRelease() throws {
        let first = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let second = try request(2, servers: ["198.51.100.53"], domains: ["b.test"])
        let result = try compose([first, second])
        #expect(result.plan.leases[0].servers == first.servers)
        #expect(result.plan.leases[1].dnsHostRoutes.isEmpty && result.plan.leases[1].servers.isEmpty)
        #expect(result.plan.leases[1].domainSkips == [.init(domain: try domain("b.test"), reason: .serversUnreachable)])
        let takeover = try compose([second])
        #expect(takeover.plan.leases[0].dnsHostRoutes == result.plan.leases[0].dnsHostRoutes)
        #expect(takeover.plan.leases[0].servers == second.servers)
        #expect(try compose([second, first]).plan.leases[0].leaseID == second.leaseID)
    }

    @Test
    func laterNestedRouteCanReleaseEarlierDomainsButCannotBeReclaimedByAHost() throws {
        let first = try request(1, includes: ["198.51.0.0/16"], servers: ["198.51.100.53"], domains: ["shared.test"])
        let second = try request(2, includes: ["198.51.100.0/24"], servers: ["198.51.100.54"], domains: ["shared.test"])
        #expect(try compose([first]).plan.leases[0].domains == first.domains)
        let result = try compose([first, second])
        #expect(result.plan.leases[0].servers.isEmpty && result.plan.leases[0].dnsHostRoutes.isEmpty)
        #expect(result.plan.leases[0].domains.isEmpty)
        #expect(result.plan.leases[1].domains == second.domains)
        #expect(result.plan.leases[1].servers == second.servers)
    }

    @Test
    func hostWhoseDomainWasLostRemainsSoOwnershipHasNoFeedback() throws {
        let owner = try request(1, servers: ["192.0.2.53"], domains: ["shared.test"])
        let loser = try request(2, servers: ["198.51.100.53"], domains: ["shared.test"])
        let later = try request(3, servers: ["198.51.100.53"], domains: ["other.test"])
        let result = try compose([owner, loser, later])
        #expect(result.plan.leases[1].domains.isEmpty)
        #expect(result.plan.leases[1].dnsHostRoutes == [try prefix("198.51.100.53/32")])
        #expect(result.plan.leases[2].servers.isEmpty && result.plan.leases[2].dnsHostRoutes.isEmpty)
    }

    @Test(arguments: ["local", "host.localhost", "home.arpa", "printer.home.arpa", "arpa", "in-addr.arpa", "ip6.arpa", "work", "work.test", "home.arpa.test"])
    func staticHostEligibilitySharesTheClaimsSpecialDomainPredicate(text: String) throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: [text])
        let result = try compose([input])
        let special = RequestedPolicyClaims.specialDomainReason(try domain(text))
        #expect(result.plan.leases[0].dnsHostRoutes.isEmpty == (special != nil))
        if let special { #expect(result.plan.leases[0].domainSkips == [.init(domain: try domain(text), reason: .policy(special))]) }
    }

    @Test
    func hostsNeverCoverGatewayOrSystemResolverProtectionTargets() throws {
        let first = try request(1, includes: ["203.0.113.0/24"], servers: ["203.0.113.9"], domains: ["a.test"])
        let gateway = try Network.Gateway(leaseID: first.leaseID, address: address("203.0.113.9"))
        let context = try context(gateways: [gateway])
        let result = try compose([first], context: context)
        #expect(result.plan.leases[0].servers.isEmpty && result.plan.leases[0].dnsHostRoutes.isEmpty)
        #expect(result.plan.leases[0].domainSkips == [.init(domain: try domain("a.test"), reason: .serversUnreachable)])
        #expect(result.plan.protections.map(\.address) == [gateway.address])
        let system = try compose([first], context: self.context(resolvers: [gateway.address]))
        #expect(system.plan.leases[0].locallyRejectedServers.first?.reason == .systemResolver)
        #expect(system.plan.leases[0].dnsHostRoutes.isEmpty)
    }

    @Test
    func protectionSkippedOtherLeaseRouteFreesFallbackWithoutAFixedPoint() throws {
        let first = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let second = try request(2, includes: ["198.51.100.0/24"])
        let gateway = try Network.Gateway(leaseID: second.leaseID, address: address("198.51.100.1"))
        let reject = try row(3, "198.51.100.1/32", state: .reject)
        let context = try context(rows: defaults() + [reject], gateways: [gateway])
        let result = try compose([first, second], context: context)
        #expect(result.plan.leases[1].baseRoutes.isEmpty)
        #expect(result.plan.leases[1].routeSkips.contains(.init(prefix: second.includes[0], reason: .unprotectable)))
        #expect(result.plan.leases[0].dnsHostRoutes == [try prefix("198.51.100.53/32")])
        let final = result.plan.leases.flatMap { item in
            (item.baseRoutes + item.dnsHostRoutes).map { Network.Candidate(leaseID: item.leaseID, prefix: $0) }
        }
        let recheck = try Network.evaluate(final, snapshot: context.network, inputLimit: 100, operationLimit: 100_000)
        #expect(recheck.routes == final && recheck.unprotectable.isEmpty)
        #expect(recheck.protections == result.plan.protections)
    }

    @Test(arguments: [Network.State.reject, .blackhole, .down])
    func foreignUnusableDefaultsNeverAuthorizeFallback(state: Network.State) throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let result = try compose([input], context: context(rows: [row(1, "0.0.0.0/0", state: state)]))
        #expect(result.plan.leases[0].servers.isEmpty && result.plan.leases[0].dnsHostRoutes.isEmpty)
    }

    @Test
    func foreignSplitsAndAmbiguousDefaultsNeverAuthorizeFallback() throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let split = try compose([input], context: context(rows: defaults() + [row(3, "198.51.100.0/24")]))
        #expect(split.plan.leases[0].dnsHostRoutes.isEmpty && split.plan.leases[0].servers.isEmpty)
        let ambiguous = try compose([input], context: context(rows: [row(1, "0.0.0.0/0"), row(3, "0.0.0.0/0", interface: 8)]))
        #expect(ambiguous.plan.leases[0].dnsHostRoutes.isEmpty && ambiguous.plan.leases[0].servers.isEmpty)
    }

    @Test
    func completeInterfaceSetIsDerivedAndMarkersNeverProveOwnership() throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let helper = try row(3, "198.51.100.53/32", interface: input.interfaceIndex)
        let result = try compose([input], context: context(rows: defaults() + [helper]))
        #expect(result.plan.leases[0].servers == input.servers)
        let markedForeign = try row(3, "198.51.100.53/32", marker: true)
        let blocked = try compose([input], context: context(rows: defaults() + [markedForeign]))
        #expect(blocked.plan.leases[0].servers.isEmpty)
    }

    @Test
    func scopedForeignHostCopiesDoNotBlockAnUnscopedFallback() throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let scoped = try Network.Route(id: 3, prefix: prefix("198.51.100.53/32"), nextHop: .interface,
            interfaceIndex: 7, scope: 7, onLink: true)
        let result = try compose([input], context: context(rows: defaults() + [scoped]))
        #expect(result.plan.leases[0].servers == input.servers)
        #expect(result.plan.leases[0].dnsHostRoutes == [try prefix("198.51.100.53/32")])
    }

    @Test
    func failureReturnsStoredPrefixAndLeavesLaterRowsUnevaluated() throws {
        let first = try request(1, includes: ["198.51.100.0/24"], servers: ["198.51.100.53"], domains: ["shared.test"])
        let invalid = try request(2, includes: ["198.51.100.128/25"], search: Array(repeating: "search.test", count: 9))
        let later = try request(3, domains: ["later.test"])
        let baseline = try compose([first]).plan
        let result = try compose([first, invalid, later])
        #expect(result.plan == baseline)
        #expect(result.failure == .init(leaseID: invalid.leaseID, requestIndex: 1, reason: .tooManySearchDomains))
        #expect(result.notEvaluatedFrom == 2)
    }

    @Test
    func laterGatewayRemainsProtectedEvenWhenItsPolicyRequestFails() throws {
        let first = try request(1, servers: ["203.0.113.9"], domains: ["a.test"])
        let later = try request(2, search: Array(repeating: "search.test", count: 9))
        let gateway = try Network.Gateway(leaseID: later.leaseID, address: address("203.0.113.9"))
        let context = try context(gateways: [gateway])
        let baseline = try compose([first], context: context)
        #expect(baseline.plan.leases[0].dnsHostRoutes.isEmpty && baseline.plan.leases[0].servers.isEmpty)
        let failed = try compose([first, later], context: context)
        #expect(failed.plan == baseline.plan && failed.failure?.requestIndex == 1)
    }

    @Test
    func prefixWorkBudgetRawBoundaryIs4096AndLaterFailurePreservesEarlierPlan() throws {
        let first = try request(1, includes: ["192.0.2.0/24"])
        let exact = try request(2, includes: Array(repeating: "198.51.100.0/24", count: 4_096))
        #expect(try compose([first, exact]).failure == nil)
        let excessive = try request(2, includes: Array(repeating: "198.51.100.0/24", count: 4_097))
        let failed = try compose([first, excessive])
        #expect(failed.failure?.reason == .prefixWorkLimitExceeded)
        #expect(failed.plan == (try compose([first])).plan)
    }

    @Test
    func laterGatewayProtectionDoesNotRechargeAnEarlierStaticPrefixBudget() throws {
        let first = try request(1, includes: Array(repeating: "198.51.100.0/24", count: 4_095))
        let second = try request(2, includes: ["203.0.113.0/24"])
        let gateway = try Network.Gateway(leaseID: first.leaseID, address: address("203.0.113.9"))
        let result = try compose([first, second], context: context(gateways: [gateway]))
        #expect(result.failure == nil)
        #expect(result.plan.protections.first?.references == [first.leaseID])
    }

    @Test
    func exact512RouteCapAndNewLeaseOverageOnEarlierOwnerPreservePrefix() throws {
        let routes = (0...255).map { "192.0.2.\($0)/32" } + (0...255).map { "198.51.100.\($0)/32" }
        let first = try request(1, includes: routes)
        let second = try request(2, includes: ["203.0.113.0/24"])
        let gateway = try Network.Gateway(leaseID: first.leaseID, address: address("203.0.113.9"))
        let context = try context(gateways: [gateway])
        let baseline = try compose([first], context: context)
        #expect(baseline.failure == nil && baseline.plan.leases[0].baseRoutes.count == 512)
        let failed = try compose([first, second], context: context)
        #expect(failed.failure == .init(leaseID: second.leaseID, requestIndex: 1, reason: .leaseRouteLimitExceeded(first.leaseID)))
        #expect(failed.plan == baseline.plan)
        let oversized = try request(1, includes: routes + ["203.0.113.1/32"])
        #expect(try compose([oversized]).failure?.reason == .leaseRouteLimitExceeded(first.leaseID))
    }

    @Test
    func global2048CapCountsDistinctRoutesAndRejectsOnlyTheNewRequest() throws {
        let requests = try (1...4).map { index in
            var routes = (0..<(index == 4 ? 511 : 512)).map {
                "2001:db8:\(index)::" + ($0 == 0 ? "" : String($0, radix: 16)) + "/128"
            }
            if index == 1 { routes.removeLast(); routes.append("203.0.113.0/24") }
            return try request(index, includes: routes)
        }
        let gateway = try Network.Gateway(leaseID: requests[3].leaseID, address: address("203.0.113.9"))
        let context = try context(gateways: [gateway])
        let baseline = try compose(requests, context: context)
        #expect(baseline.failure == nil && baseline.plan.leases.reduce(0) { $0 + $1.baseRoutes.count } == 2_047)
        #expect(baseline.plan.protections.count == 1)
        let extra = try request(5, includes: ["2001:db8:5::/128"])
        let failed = try compose(requests + [extra], context: context)
        #expect(failed.failure == .init(leaseID: extra.leaseID, requestIndex: 4, reason: .globalRouteLimitExceeded))
        #expect(failed.plan == baseline.plan)
    }

    @Test
    func operationFailureReturnsTheCompletedPrefixRatherThanRecomputingIt() throws {
        let first = try request(1, servers: ["198.51.100.53"], domains: ["a.test"])
        let second = try request(2, includes: ["198.51.100.0/24"])
        let third = try request(3)
        var low = 0
        var high = 1_024
        while low < high {
            let middle = (low + high) / 2
            if try compose([first], operations: middle).failure == nil { high = middle }
            else { low = middle + 1 }
        }
        let failed = try compose([first, second, third], operations: low)
        #expect(failed.failure?.reason == .operationLimitExceeded && failed.failure?.requestIndex == 1)
        #expect(failed.notEvaluatedFrom == 2)
        #expect(failed.plan == (try compose([first])).plan)
    }

    @Test
    func localFiltersForeignExactAndRawValidationRemainVisible() throws {
        let input = try request(1, includes: ["192.0.2.0/24", "198.51.100.0/24"], servers: ["203.0.113.53"],
            domains: ["a.test"], excludes: ["203.0.113.0/24"])
        let result = try compose([input], context: context(rows: defaults() + [row(3, "198.51.100.0/24")], lans: ["192.0.2.0/24"]))
        #expect(result.plan.leases[0].baseRoutes.isEmpty)
        #expect(result.plan.leases[0].routeSkips.contains(.init(prefix: try prefix("192.0.2.0/24"), reason: .policy(.localNetwork))))
        #expect(result.plan.leases[0].routeSkips.contains(.init(prefix: try prefix("198.51.100.0/24"), reason: .foreignRoute)))
        #expect(result.plan.leases[0].locallyRejectedServers.first?.reason == .excluded)
        let invalid = try request(2, servers: Array(repeating: "198.51.100.53", count: 4))
        #expect(try compose([try request(1), invalid]).failure?.reason == .invalidServers(.tooManyServers))
    }

    @Test
    func operationAllowanceIsSharedExactlyAcrossClaimPhasesAndPrefixes() throws {
        let first = try request(1)
        let second = try request(2)
        let empty = try context(rows: [])
        #expect(try compose([first], context: empty, operations: 4).failure == nil)
        #expect(try compose([first], context: empty, operations: 3).failure?.reason == .operationLimitExceeded)
        #expect(try compose([first, second], context: empty, operations: 11).failure == nil)
        let failed = try compose([first, second], context: empty, operations: 10)
        #expect(failed.failure?.requestIndex == 1 && failed.failure?.reason == .operationLimitExceeded)
        #expect(failed.plan == (try compose([first], context: empty)).plan)
    }

    @Test
    func anotherGatewayNeverConsumesThisLeasesStaticPrefixReservation() throws {
        let first = try request(1, includes: Array(repeating: "198.51.100.0/24", count: 4_096))
        let second = try request(2, includes: ["203.0.113.0/24"])
        let gateway = try Network.Gateway(leaseID: second.leaseID, address: address("203.0.113.9"))
        #expect(try compose([first, second], context: context(gateways: [gateway])).failure == nil)
    }

    @Test
    func ownDNSReservationsShareThe4096PrefixBoundary() throws {
        let exact = try request(1, includes: Array(repeating: "192.0.2.0/24", count: 4_094),
            servers: ["198.51.100.53", "203.0.113.53"], domains: ["a.test"])
        #expect(try compose([exact]).failure == nil)
        let excessive = try request(1, includes: Array(repeating: "192.0.2.0/24", count: 4_095),
            servers: exact.servers.map(\.rawValue), domains: ["a.test"])
        #expect(try compose([excessive]).failure?.reason == .prefixWorkLimitExceeded)
    }

    @Test
    func winningDNSHostsCountTowardTheLeaseRouteCap() throws {
        let routes = (0...255).map { "192.0.2.\($0)/32" } + (0...252).map { "198.51.100.\($0)/32" }
        let servers = ["203.0.113.53", "203.0.113.54", "203.0.113.55"]
        let exact = try compose([request(1, includes: routes, servers: servers, domains: ["a.test"])])
        #expect(exact.failure == nil && exact.plan.leases[0].dnsHostRoutes.count == 3)
        let excessive = try compose([request(1, includes: routes + ["198.51.100.253/32"], servers: servers, domains: ["a.test"])])
        #expect(excessive.failure?.reason == .leaseRouteLimitExceeded(try request(1).leaseID))
    }

    @Test
    func reusingForeignProtectionConsumesNoHelperOwnedRouteCapacity() throws {
        let routes = (0...255).map { "192.0.2.\($0)/32" } + (0...255).map { "198.51.100.\($0)/32" }
        let first = try request(1, includes: routes)
        let second = try request(2, includes: ["203.0.113.0/24"])
        let gateway = try Network.Gateway(leaseID: first.leaseID, address: address("203.0.113.9"))
        let context = try context(rows: defaults() + [row(3, "203.0.113.9/32")], gateways: [gateway])
        let result = try compose([first, second], context: context)
        #expect(result.failure == nil)
        #expect(result.plan.protections.first?.reusesForeignHost == true)
        #expect(result.plan.leases[0].baseRoutes.count == 512)
    }

    @Test(arguments: [true, false])
    func unavailableFamiliesCannotGainReachabilityFromAHost(ipv4: Bool) throws {
        let input = try request(1, servers: ["198.51.100.53", "2001:db8::53"], domains: ["a.test"],
            families: .init(ipv4: ipv4, ipv6: !ipv4))
        let result = try compose([input])
        #expect(result.plan.leases[0].servers == [input.servers[ipv4 ? 0 : 1]])
        #expect(result.plan.leases[0].locallyRejectedServers.map(\.reason) == [.familyUnavailable])
    }

    @Test(arguments: [false, true], [false, true])
    func localAddressesOfOwnOrOtherTunnelAreNeverUsableDNS(otherTunnel: Bool, withBase: Bool) throws {
        // The supplied global host table comes from interface 501 or 502 in
        // these fixtures. Selection must not depend on which lease owns it.
        let text = otherTunnel ? "203.0.113.53" : "198.51.100.53"
        let parent = otherTunnel ? "203.0.113.0/24" : "198.51.100.0/24"
        let first = try request(1, includes: withBase ? [parent, text + "/32"] : [],
            servers: [text], domains: ["a.test"])
        let requests = try otherTunnel ? [first, request(2)] : [first]
        let result = try compose(requests, context: context(tunnelHosts: [address(text)]))
        #expect(result.failure == nil && result.plan.leases[0].servers.isEmpty)
        #expect(result.plan.leases[0].dnsHostRoutes.isEmpty)
        #expect(result.plan.leases[0].unreachableServers == first.servers)
        #expect(result.plan.leases[0].domainSkips == [.init(domain: try domain("a.test"), reason: .serversUnreachable)])
        if withBase {
            #expect(result.plan.leases[0].routeSkips.contains(.init(prefix: try prefix(text + "/32"), reason: .policy(.specialPurpose))))
        }
    }

    @Test
    func unreachableServersReportEveryUnselectedExplicitSearchSuffix() throws {
        let input = try request(1, servers: ["198.51.100.53"], domains: ["a.test"],
            search: ["search.test", "search.test"], excludes: ["198.51.100.0/24"])
        let result = try compose([input])
        #expect(result.plan.leases[0].searchDomains.isEmpty)
        #expect(result.plan.leases[0].searchDomainSkips == [.init(domain: try domain("search.test"), reason: .serversUnreachable)])
    }

    @Test(arguments: [false, true])
    func unselectedMatchDomainsReportSearchSuffixesWithoutPromotingThem(ownedElsewhere: Bool) throws {
        let first = try request(1, servers: ["192.0.2.53"], domains: ["shared.test"])
        let second = try request(2, includes: ["203.0.113.0/24"], servers: ["203.0.113.53"],
            domains: ownedElsewhere ? ["shared.test"] : ["local"], search: ["search.test"])
        let result = try compose([first, second])
        #expect(result.plan.leases[1].servers == second.servers)
        #expect(result.plan.leases[1].domains.isEmpty && result.plan.leases[1].searchDomains.isEmpty)
        #expect(result.plan.leases[1].searchDomainSkips == [.init(domain: try domain("search.test"), reason: .noMatchDomains)])
        let selected = try compose([request(1, servers: ["192.0.2.53"], domains: ["a.test"], search: ["search.test"])])
        #expect(selected.plan.leases[0].searchDomains == [try domain("search.test")])
        #expect(selected.plan.leases[0].searchDomainSkips.isEmpty)
    }

    @Test
    func callerErrorsAndEmptyZeroBudgetAreFailClosed() throws {
        let empty = try context(rows: [])
        #expect(try Model.compose([], context: empty, inputLimit: 0, operationLimit: 0).plan.leases.isEmpty)
        #expect(throws: Model.Failure.invalidLimit) { try Model.compose([], context: empty, inputLimit: -1, operationLimit: 0) }
        #expect(throws: Model.Failure.inputLimitExceeded) {
            try Model.compose([request(1)], context: empty, inputLimit: 0, operationLimit: 100)
        }
        let duplicate = try request(1)
        #expect(throws: Model.Failure.duplicateLease) { try compose([duplicate, duplicate]) }
    }

    private func compose(_ requests: [Model.Request], context supplied: Model.Context? = nil,
                         operations: Int = 100_000_000) throws -> Model.Result {
        try Model.compose(requests, context: supplied ?? context(), inputLimit: 20_000, operationLimit: operations)
    }

    private func context(rows: [Network.Route]? = nil, gateways: [Network.Gateway] = [],
                         resolvers: [IPAddressLiteral] = [], lans: [String] = [],
                         tunnelHosts: [IPAddressLiteral] = []) throws -> Model.Context {
        try Model.Context(network: .init(routes: rows ?? defaults(), helperOwnedRouteIDs: [],
            helperTunnelInterfaces: [], gateways: gateways, systemResolvers: resolvers),
            localNetworks: lans.map(prefix), tunnelHosts: tunnelHosts)
    }

    private func defaults() throws -> [Network.Route] {
        try [row(1, "0.0.0.0/0"), row(2, "::/0")]
    }

    private func row(_ id: UInt64, _ text: String, interface: UInt32 = 7,
                     state: Network.State = .forwarding, marker: Bool = false) throws -> Network.Route {
        try .init(id: id, prefix: prefix(text), nextHop: .interface, interfaceIndex: interface,
            onLink: true, state: state, hasProtocolMarker: marker)
    }

    private func request(_ index: Int, includes: [String] = [], servers: [String] = [], domains: [String] = [],
                         search: [String] = [], excludes: [String] = [],
                         families: RoutePreprocessing.Families = .init(ipv4: true, ipv6: true)) throws -> Model.Request {
        let tail = String(index)
        let id = try #require(LeaseID(rawValue: "00000000-0000-4000-8000-" + String(repeating: "0", count: 12 - tail.count) + tail))
        return try .init(leaseID: id, interfaceIndex: UInt32(500 + index), families: families,
            includes: includes.map(prefix), excludes: excludes.map(prefix), servers: servers.map(address),
            domains: domains.map(domain), searchDomains: search.map(domain))
    }

    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
    private func domain(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }
}

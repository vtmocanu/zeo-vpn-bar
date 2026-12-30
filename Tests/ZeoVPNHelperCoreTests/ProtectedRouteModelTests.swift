import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: provisional protection requests")
struct ProtectedRouteModelTests {
    typealias Model = ProtectedRouteModel

    @Test
    func firstApplyUsesUnderlyingDefaultAndGatewayOwnerReference() throws {
        let route = try candidate(2, "203.0.113.0/24")
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("203.0.113.9"))
        let result = try evaluate([route], routes: [physical()], gateways: [gateway])
        #expect(result.routes == [route] && result.unprotectable.isEmpty)
        let protection = try #require(result.protections.first)
        #expect(protection.address == gateway.address)
        #expect(protection.underlying.id == 1 && !protection.reusesForeignHost)
        #expect(protection.references == [gateway.leaseID])
    }

    @Test
    func staleOwnedAndEveryHelperInterfaceAreExcludedWithoutMarkerTrust() throws {
        let route = try candidate(1, "203.0.113.0/24")
        let stale = try physical(2, prefix: "203.0.113.9/32", marker: true)
        let tunnel = try physical(3, prefix: "203.0.113.9/32", interface: 512)
        let result = try evaluate([route], routes: [physical(), stale, tunnel], owned: [2], helpers: [512])
        #expect(result.routes == [route])
        #expect(result.protections.map(\.underlying.id) == [1])
    }

    @Test
    func markedForeignHostIsReusedWithoutOwnership() throws {
        let host = try physical(2, prefix: "203.0.113.9/32", marker: true)
        let result = try evaluate([candidate(1, "203.0.113.0/24")], routes: [physical(), host])
        #expect(result.protections.map(\.underlying.id) == [2])
        #expect(result.protections.map(\.reusesForeignHost) == [true])
    }

    @Test
    func onLinkPathIsPreserved() throws {
        let connected = try Model.Route(id: 2, prefix: prefix("203.0.113.0/24"), nextHop: .link,
            interfaceIndex: 7, onLink: true)
        let result = try evaluate([candidate(1, "203.0.113.0/24")], routes: [connected])
        #expect(result.protections.first?.underlying == connected)
        #expect(result.protections.first?.reusesForeignHost == false)
    }

    @Test(arguments: [Model.State.reject, .blackhole, .down])
    func unusableMostSpecificPathNeverFallsBack(state: Model.State) throws {
        let blocked = try physical(2, prefix: "203.0.113.0/24", state: state)
        let route = try candidate(1, "203.0.113.0/24")
        let result = try evaluate([route], routes: [physical(), blocked])
        #expect(result.routes.isEmpty && result.unprotectable == [route])
        #expect(result.protections.isEmpty)
    }

    @Test
    func ambiguousBestRoutesAreUnprotectableInEitherOrder() throws {
        let route = try candidate(1, "203.0.113.0/24")
        let defaults = try [physical(), physical(2, interface: 7)]
        for rows in [defaults, Array(defaults.reversed())] {
            let result = try evaluate([route], routes: rows)
            #expect(result.unprotectable == [route] && result.protections.isEmpty)
        }
        let specific = try physical(3, prefix: "203.0.113.0/24")
        let result = try evaluate([route], routes: defaults + [specific])
        #expect(result.routes == [route] && result.protections.map(\.underlying.id) == [3])
    }

    @Test
    func scopedCopiesAreNotDefaultCandidatesAndExplicitScopeIsExact() throws {
        let scoped = try physical(2, prefix: "203.0.113.9/32", interface: 7, scope: 7)
        let route = try candidate(1, "203.0.113.0/24")
        let snapshot = try snapshot(routes: [physical(), scoped])
        let ordinary = try Model.evaluate([route], snapshot: snapshot, inputLimit: 100, operationLimit: 1_000)
        #expect(ordinary.protections.map(\.underlying.id) == [1])
        let explicit = try Model.evaluate([route], snapshot: snapshot, inputLimit: 100, operationLimit: 1_000, scope: .interface(7))
        #expect(explicit.protections.map(\.underlying.id) == [2])
        #expect(explicit.protections.first?.underlying.scope == 7)
    }

    @Test
    func helperOnlyOrMissingPathsNeverProtectThroughATunnel() throws {
        let route = try candidate(1, "203.0.113.0/24")
        for rows in [[], [try physical(interface: 512)]] {
            let result = try evaluate([route], routes: rows, helpers: [512])
            #expect(result.unprotectable == [route] && result.protections.isEmpty)
        }
    }

    @Test
    func ipv6LinkLocalNextHopCarriesAnExplicitInterfaceNotAZonedLiteral() throws {
        let bytes: [UInt8] = [0xFE, 0x80] + Array(repeating: 0, count: 13) + [1]
        let linkLocal = try RoutePrefixArithmetic.prefix(bytes: bytes, length: 128, family: .ipv6).address
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("2001:db8:1::9"))
        let route = try candidate(1, "2001:db8:1::/64")
        for index: UInt32? in [nil, 0, 7] {
            let row = try Model.Route(id: 1, prefix: prefix("::/0"), nextHop: .address(linkLocal), interfaceIndex: index)
            let result = try evaluate([route], routes: [row], gateways: [gateway])
            if index == 7 {
                #expect(result.routes == [route])
                #expect(result.protections.first?.underlying.interfaceIndex == 7)
                #expect(result.protections.first?.underlying.nextHop == .address(linkLocal))
            } else {
                #expect(result.unprotectable == [route] && result.protections.isEmpty)
            }
        }
    }

    @Test
    func addressFamilyMismatchIsUnprotectable() throws {
        let row = try Model.Route(id: 1, prefix: prefix("::/0"), nextHop: .address(address("192.0.2.1")), interfaceIndex: 7)
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("2001:db8::9"))
        let route = try candidate(1, "2001:db8::/64")
        #expect(try evaluate([route], routes: [row], gateways: [gateway]).unprotectable == [route])
    }

    @Test
    func onlyFirstEightRawResolverSlotsCanBeProtected() throws {
        let resolvers = try (1...9).map { try address("203.0.113.\($0)") }
        let routes = try [candidate(1, "203.0.113.0/24"), candidate(2, "203.0.113.0/31"), candidate(3, "203.0.113.9/32")]
        let result = try evaluate(routes, routes: [physical()], gateways: [], resolvers: resolvers)
        #expect(result.routes == [routes[1]])
        #expect(result.unprotectable == [routes[0], routes[2]])
        #expect(result.protections.map(\.address) == [resolvers[0]])
        #expect(result.protections.first?.references == [try lease(2)])
    }

    @Test
    func repeatedResolverRetainsItsFirstRawSlot() throws {
        let first = try (1...8).map { try address("203.0.113.\($0)") }
        let route = try candidate(1, "203.0.113.0/24")
        let result = try evaluate([route], routes: [physical()], gateways: [], resolvers: first + [first[1]])
        #expect(result.routes == [route] && result.unprotectable.isEmpty)
        #expect(result.protections.map(\.address) == first)
    }

    @Test
    func lateFirstResolverOccurrenceStillFailsEvenWhenAlreadyAGateway() throws {
        let earlier = try (1...8).map { try address("192.0.2.\($0)") }
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("203.0.113.9"))
        let route = try candidate(1, "203.0.113.0/24")
        let result = try evaluate([route], routes: [physical()], gateways: [gateway], resolvers: earlier + [gateway.address])
        #expect(result.routes.isEmpty && result.unprotectable == [route])
        #expect(result.protections.isEmpty)
    }

    @Test
    func duplicateRawSlotsDoNotGrantMoreThanEightResolverPositions() throws {
        let first = try address("192.0.2.1")
        let late = try address("203.0.113.9")
        let route = try candidate(1, "203.0.113.0/24")
        let result = try evaluate([route], routes: [physical()], gateways: [],
            resolvers: Array(repeating: first, count: 8) + [late])
        #expect(result.routes.isEmpty && result.unprotectable == [route])
    }

    @Test
    func completeHelperInterfaceSetIsATrustBoundaryNotAnInterfaceKindGuess() throws {
        let row = try physical(interface: 512)
        let route = try candidate(1, "203.0.113.0/24")
        // Indices are synthetic opaque values, not this machine's lo0/en0.
        // An omitted helper is indistinguishable from an allowed foreign VPN.
        let suppliedAsForeign = try evaluate([route], routes: [row], helpers: [])
        #expect(suppliedAsForeign.protections.first?.underlying.interfaceIndex == 512)
        let suppliedAsHelper = try evaluate([route], routes: [row], helpers: [512])
        #expect(suppliedAsHelper.unprotectable == [route] && suppliedAsHelper.protections.isEmpty)
    }

    @Test
    func sharedTargetsDeduplicateAndChargeGatewayOwnersAndCoveringResolverLeases() throws {
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("203.0.113.9"))
        let routes = try [candidate(2, "203.0.113.0/24"), candidate(3, "203.0.113.8/31")]
        let result = try evaluate(routes, routes: [physical()], gateways: [gateway, gateway], resolvers: [gateway.address, gateway.address])
        #expect(result.protections.count == 1)
        #expect(result.protections.first?.references == [try lease(1), try lease(2), try lease(3)])
    }

    @Test
    func removingUnprotectableCandidatesCannotCreateNewProtectionNeeds() throws {
        let gateway = try Model.Gateway(leaseID: lease(1), address: address("203.0.113.9"))
        let resolver = try address("203.0.113.100")
        let rows = try [physical(), physical(2, prefix: "203.0.113.100/32", state: .reject)]
        let routes = try [candidate(1, "203.0.113.0/24"), candidate(2, "203.0.113.8/31")]
        let result = try evaluate(routes, routes: rows, gateways: [gateway], resolvers: [resolver])
        #expect(result.routes == [routes[1]] && result.unprotectable == [routes[0]])
        #expect(result.protections.map(\.address) == [gateway.address])
        let second = try evaluate(result.routes, routes: rows, gateways: [gateway], resolvers: [resolver])
        #expect(second.routes == result.routes && second.protections == result.protections)
        #expect(second.unprotectable.isEmpty)
    }

    @Test(arguments: ["203.0.113.9", "2001:db8::9"])
    func exactProtectedHostRequestsCannotCollideWithPhysicalProtections(text: String) throws {
        let destination = try address(text)
        let gateway = try Model.Gateway(leaseID: lease(1), address: destination)
        let narrow = try candidate(1, text + "/\(destination.bitWidth)")
        let broad = try candidate(1, destination.family == .ipv4 ? "203.0.113.0/24" : "2001:db8::/64")
        let row = try Model.Route(id: 1, prefix: prefix(destination.family == .ipv4 ? "0.0.0.0/0" : "::/0"),
            nextHop: .interface, interfaceIndex: 7, onLink: true)
        let alone = try evaluate([narrow], routes: [row], gateways: [gateway])
        #expect(alone.unprotectable == [narrow] && alone.protections.isEmpty)
        let covered = try evaluate([broad, narrow], routes: [row], gateways: [gateway])
        #expect(covered.routes == [broad] && covered.unprotectable == [narrow])
        #expect(covered.protections.map(\.address) == [destination])
    }

    @Test
    func rawInputAndOperationBudgetsHaveExactBoundaries() throws {
        let route = try candidate(1, "203.0.113.0/24")
        let snapshot = try snapshot(routes: [physical()])
        // Candidate + route + gateway = three raw rows. Five operations:
        // route validation, gateway insertion, lookup, coverage, reference scan.
        #expect(try Model.evaluate([route], snapshot: snapshot, inputLimit: 3, operationLimit: 5).routes == [route])
        #expect(throws: Model.Failure.inputLimitExceeded) {
            try Model.evaluate([route], snapshot: snapshot, inputLimit: 2, operationLimit: 5)
        }
        #expect(throws: Model.Failure.operationLimitExceeded) {
            try Model.evaluate([route], snapshot: snapshot, inputLimit: 3, operationLimit: 4)
        }
        #expect(throws: Model.Failure.invalidLimit) {
            try Model.evaluate([route], snapshot: snapshot, inputLimit: -1, operationLimit: 5)
        }
        #expect(throws: Model.Failure.invalidLimit) {
            try Model.evaluate([route], snapshot: snapshot, inputLimit: 3, operationLimit: -1)
        }
        let empty = Model.Snapshot(routes: [], helperOwnedRouteIDs: [], helperTunnelInterfaces: [], gateways: [], systemResolvers: [])
        #expect(try Model.evaluate([], snapshot: empty, inputLimit: 0, operationLimit: 0).routes.isEmpty)
    }

    @Test
    func duplicateRouteIDsAndInvalidInterfaceScopeFailClosed() throws {
        let row = try physical()
        #expect(throws: Model.Failure.invalidSnapshot) {
            try evaluate([], routes: [row, row])
        }
        #expect(throws: Model.Failure.invalidSnapshot) {
            try evaluate([], routes: [], helpers: [0])
        }
        #expect(throws: Model.Failure.invalidSnapshot) {
            try Model.evaluate([], snapshot: snapshot(routes: []), inputLimit: 100, operationLimit: 100, scope: .interface(0))
        }
    }

    private func evaluate(_ candidates: [Model.Candidate], routes: [Model.Route],
                          owned: Set<UInt64> = [], helpers: Set<UInt32> = [],
                          gateways: [Model.Gateway]? = nil, resolvers: [IPAddressLiteral] = []) throws -> Model.Result {
        try Model.evaluate(candidates, snapshot: snapshot(routes: routes, owned: owned, helpers: helpers,
            gateways: gateways, resolvers: resolvers), inputLimit: 10_000, operationLimit: 100_000)
    }

    private func snapshot(routes: [Model.Route], owned: Set<UInt64> = [], helpers: Set<UInt32> = [],
                          gateways: [Model.Gateway]? = nil, resolvers: [IPAddressLiteral] = []) throws -> Model.Snapshot {
        try Model.Snapshot(routes: routes, helperOwnedRouteIDs: owned, helperTunnelInterfaces: helpers,
            gateways: gateways ?? [.init(leaseID: lease(1), address: address("203.0.113.9"))], systemResolvers: resolvers)
    }

    private func physical(_ id: UInt64 = 1, prefix text: String = "0.0.0.0/0", interface: UInt32 = 1,
                          scope: UInt32? = nil, state: Model.State = .forwarding, marker: Bool = false) throws -> Model.Route {
        try Model.Route(id: id, prefix: prefix(text), nextHop: .address(address("192.0.2.1")),
            interfaceIndex: interface, scope: scope, state: state, hasProtocolMarker: marker)
    }

    private func candidate(_ index: Int, _ text: String) throws -> Model.Candidate {
        try Model.Candidate(leaseID: lease(index), prefix: prefix(text))
    }

    private func lease(_ index: Int) throws -> LeaseID {
        let tail = String(index)
        return try #require(LeaseID(rawValue: "00000000-0000-4000-8000-" + String(repeating: "0", count: 12 - tail.count) + tail))
    }

    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private func address(_ text: String) throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: text)) }
}

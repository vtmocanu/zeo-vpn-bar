import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

// Measurement 7b and the lane-only no-search case. Documentation prefixes and
// `.test` names only; no root, no route or interface mutation.

struct NetworkSpikeLANCollisionTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")
    private let header = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"

    @Test("the case table covers both orders for equal, covering and more specific tunnel prefixes, in one batch")
    func caseTable() throws {
        let expected: [(NetworkSpikeCase, NetworkSpikeLANCollisionPlan.Order, NetworkSpikeLANCollisionPlan.Overlap, UInt8, NetworkSpikeRoutePrefix)] = [
            (.lanEqualAssignFirst, .assignFirst, .equal, 24, .lanNetwork),
            (.lanEqualTunnelFirst, .tunnelFirst, .equal, 24, .lanNetwork),
            (.lanCoveringAssignFirst, .assignFirst, .covering, 25, .lanNetwork),
            (.lanCoveringTunnelFirst, .tunnelFirst, .covering, 25, .lanNetwork),
            (.lanSpecificAssignFirst, .assignFirst, .moreSpecific, 24, .lanLowerHalf),
            (.lanSpecificTunnelFirst, .tunnelFirst, .moreSpecific, 24, .lanLowerHalf),
        ]
        #expect(expected.map(\.0) == NetworkSpikeLANCollisionPlan.cases)
        for (caseID, order, overlap, lan, tunnel) in expected {
            let plan = try #require(NetworkSpikeLANCollisionPlan(caseID))
            #expect(plan.order == order && plan.overlap == overlap && plan.lanPrefixLength == lan && plan.tunnelPrefix == tunnel)
            #expect(caseID.measurement == .equalLANPrefix && NetworkSpikePlan.methods(for: caseID) == [.fakeLAN])
            #expect(NetworkSpikePlan.online.contains(caseID))
        }
        #expect(NetworkSpikeLANCollisionPlan(.equalLANPrefix) == nil && NetworkSpikeLANCollisionPlan(.implicitSearch) == nil)
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "lan-prefix-7b", "--online-preflight-confirmed"])
        #expect(selection.online == NetworkSpikeLANCollisionPlan.cases && selection.batches == [.lanPrefix7b])
        // The covering case's tunnel /24 and the more specific /25 are distinct kernel keys.
        let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        let wide = NetworkSpikeResource.route(try .init(prefix: .lanNetwork, interface: interface))
        let narrow = NetworkSpikeResource.route(try .init(prefix: .lanLowerHalf, interface: interface))
        #expect(!wide.sameKernelKey(as: narrow))
        #expect(NetworkSpikeRoutePrefix.lanLowerHalf.destination == "192.0.2.0" && NetworkSpikeRoutePrefix.lanLowerHalf.prefixLength == 25)
        #expect(NetworkSpikeRoutePrefix.lanLowerHalf.nativeID == 12 && !NetworkSpikeRoutePrefix.lanLowerHalf.ipv6)
    }

    @Test("each plan samples before, through the collision and withdrawal settle windows, and ends with measurement 7's control")
    func steps() throws {
        let assign = NetworkSpikeLANCollisionPlan(order: .assignFirst, overlap: .equal)
        #expect(assign.steps == [.assignAddress, .observe(.beforeCollision), .addRoute, .settle(.afterCollision), .withdrawRoute,
                                 .settle(.afterWithdrawal), .reassignAddress, .observe(.afterReassign)])
        let tunnel = NetworkSpikeLANCollisionPlan(order: .tunnelFirst, overlap: .covering)
        #expect(tunnel.steps == [.addRoute, .observe(.beforeCollision), .assignAddress, .settle(.afterCollision), .withdrawRoute,
                                 .settle(.afterWithdrawal), .reassignAddress, .observe(.afterReassign)])
        // The address is expected before the collision only when it came first.
        #expect(assign.addressExpected(.beforeCollision) && !tunnel.addressExpected(.beforeCollision))
        for window in [NetworkSpikeVariant.afterCollision, .afterWithdrawal, .afterReassign] {
            #expect(assign.addressExpected(window) && tunnel.addressExpected(window))
        }
        #expect(assign.routeAddedAt(.afterCollision) && !assign.routeAddedAt(.beforeCollision))
        #expect(tunnel.routeAddedAt(.beforeCollision) && !tunnel.routeAddedAt(.afterCollision))
        #expect(NetworkSpikeLANCollisionPlan.scoped(.afterCollision) == .afterCollisionScoped)
        #expect(NetworkSpikeLANCollisionPlan.scoped(.afterReassign) == .afterReassignScoped)
        #expect(NetworkSpikeLANCollisionPlan.scoped(.beforeRemoval) == nil)
    }

    @Test("the settle schedule is bounded, strictly increasing and nonempty")
    func schedule() {
        #expect(NetworkSpikeLANCollisionPlan.settleMilliseconds == [0, 1_000, 3_000, 10_000])
        #expect(NetworkSpikeLANCollisionPlan.validSchedule(NetworkSpikeLANCollisionPlan.settleMilliseconds))
        #expect(NetworkSpikeLANCollisionPlan.validSchedule([500]) && NetworkSpikeLANCollisionPlan.validSchedule([0, 30_000]))
        for invalid: [UInt32] in [[], [0, 0], [2_000, 1_000], [0, 30_001], (0...8).map { UInt32($0) }] {
            #expect(!NetworkSpikeLANCollisionPlan.validSchedule(invalid))
        }
    }

    @Test("the table summary reads /24 and /25 network rows and finds the connected route at the LAN's own length")
    func summary() throws {
        func summarize(_ rows: String, length: UInt8) -> NetworkSpikeLANContext.Summary? {
            NetworkSpikeLANContext.summarize(header + rows, tunnel: "utun800", lan: "feth4096", peer: "feth4097", lanPrefixLength: length)
        }
        let rows = """
            192.0.2            link#30            UCS1               utun800
            192.0.2/25         link#31            UCS                feth4096
            192.0.2.0/25       link#31            UCSI               feth4096
            192.0.2.127        link#31            UHLWbI             feth4096
            """
        let covering = try #require(summarize(rows, length: 25))
        #expect(covering.count == 4 && covering.connected)
        #expect(covering.rows.map(\.prefixLength) == [24, 25, 25, nil])
        // The same rows with a /24 LAN: the only /24 row is the tunnel's.
        #expect(try #require(summarize(rows, length: 24)).connected == false)
        let specific = try #require(summarize("""
            192.0.2/25         link#30            UCS1               utun800
            192.0.2/24         link#31            UCS                feth4096
            """, length: 24))
        #expect(specific.connected && specific.rows.map(\.interface) == [.tunnel, .lan])
        // The marked tunnel route is never the connected route, and other lengths or halves stay unknown.
        #expect(summarize("192.0.2/25         link#31            UCS1               feth4096", length: 25)?.connected == false)
        #expect(summarize("192.0.2.128/25     link#31            UCS                feth4096", length: 25) == nil)
        #expect(summarize("192.0.2/26         link#31            UCS                feth4096", length: 24) == nil)
        #expect(NetworkSpikeLANContext.summarize(header, tunnel: "utun800", lan: "feth4096", peer: "feth4097", lanPrefixLength: 26) == nil)
    }

    private let missing = NetworkSpikeLANContext.RouteGet(lookup: .notInTable, interface: nil, errnoCode: nil)
    private let selected = NetworkSpikeLANContext.RouteGet(lookup: .selected, interface: .lan, errnoCode: nil)

    private func collision(scheduled: UInt32 = 1_000, measured: UInt32 = 1_004, status: Int32? = nil,
                           outside: NetworkSpikeLANContext.RouteGet? = nil) -> NetworkSpikeLANContext.Collision? {
        guard let lan = NetworkSpikeLANContext.Source(kind: .lan, errnoCode: nil),
              let failed = NetworkSpikeLANContext.Source(kind: .failed, errnoCode: ENETUNREACH) else { return nil }
        return .init(scheduledMilliseconds: scheduled, measuredMilliseconds: measured, routeStatus: status,
                     outsideUnscoped: outside ?? selected, outsideScoped: missing, source: lan, outsideSource: failed)
    }

    @Test("a collision sample validates its windows, offsets, statuses and sources, round trips, and leaves measurement 7 unchanged")
    func contextValidation() throws {
        let state = NetworkSpikeLANContext.InterfaceState(up: true, running: true, maskLength: 25)
        let row = NetworkSpikeLANContext.Row(host: false, interface: .lan, flags: "UCS", prefixLength: 25)
        func make(_ variant: NetworkSpikeVariant, _ sample: NetworkSpikeLANContext.Collision?,
                  rows: [NetworkSpikeLANContext.Row] = []) -> NetworkSpikeLANContext? {
            .init(variant: variant, addressStatus: 0, removalStatus: nil, lanState: state, peerState: state,
                  matchingRows: UInt16(rows.count), rows: rows, unscoped: selected, scoped: missing, collision: sample)
        }
        let context = try #require(make(.afterCollision, collision(status: EEXIST), rows: [row]))
        let decoded = try JSONDecoder().decode(NetworkSpikeLANContext.self, from: JSONEncoder().encode(context))
        #expect(decoded == context && decoded.collision?.routeStatus == EEXIST && decoded.collision?.outsideSource.errnoCode == ENETUNREACH)
        for window in [NetworkSpikeVariant.beforeCollision, .afterWithdrawal, .afterReassign] { #expect(make(window, collision()) != nil) }
        // Windows belong to their measurement.
        #expect(make(.beforeRemoval, collision()) == nil && make(.afterCollision, nil) == nil && make(.afterCollisionScoped, collision()) == nil)
        #expect(make(.beforeRemoval, nil) != nil)
        // A measurement 7 context encodes without the collision key or row lengths it never had.
        let legacy = try #require(NetworkSpikeLANContext(variant: .beforeRemoval, addressStatus: 0, removalStatus: nil, lanState: nil,
            peerState: nil, matchingRows: 1, rows: [.init(host: false, interface: .tunnel, flags: "UCS1")], unscoped: selected, scoped: missing))
        let json = String(decoding: try JSONEncoder().encode(legacy), as: UTF8.self)
        #expect(!json.contains("collision") && !json.contains("prefixLength"))
        // Offsets, statuses, lookups, sources and row lengths are bounded.
        #expect(collision(scheduled: 30_001, measured: 30_001) == nil && collision(scheduled: 1_000, measured: 999) == nil)
        #expect(collision(measured: 600_001) == nil && collision(status: -1) == nil && collision(status: 107) == nil)
        #expect(collision(outside: .init(lookup: .failed, interface: nil, errnoCode: nil)) == nil)
        #expect(NetworkSpikeLANContext.Source(kind: .failed, errnoCode: nil) == nil && NetworkSpikeLANContext.Source(kind: .lan, errnoCode: EIO) == nil)
        #expect(make(.afterCollision, collision(), rows: [.init(host: false, interface: .lan, flags: "UCS", prefixLength: 26)]) == nil)
        #expect(make(.afterCollision, collision(), rows: [.init(host: true, interface: .lan, flags: "UHS", prefixLength: 25)]) == nil)
        let bad = Data(#"{"kind":"failed"}"#.utf8)
        #expect(throws: DecodingError.self) { _ = try JSONDecoder().decode(NetworkSpikeLANContext.Source.self, from: bad) }
    }

    @Test("source classification names the LAN address, the tunnel address, others and failures")
    func source() {
        let tunnel: [UInt8] = [192, 0, 2, 10]
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: [192, 0, 2, 20], tunnel: tunnel)?.kind == .lan)
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: tunnel, tunnel: tunnel)?.kind == .tunnel)
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: [198, 51, 100, 7], tunnel: tunnel)?.kind == .other)
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: EHOSTUNREACH, source: nil, tunnel: tunnel)
            == NetworkSpikeLANContext.Source(kind: .failed, errnoCode: EHOSTUNREACH))
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: nil, source: nil, tunnel: tunnel) == nil)
        #expect(NetworkSpikeLANContext.Source.classify(errnoCode: 0, source: nil, tunnel: tunnel) == nil)
    }

    private func digest(_ character: Character = "a") throws -> NetworkSpikeDigest { try .init(String(repeating: String(character), count: 64)) }
    private func manifest() throws -> NetworkSpikeManifest {
        try .init(nonce: nonce, baseline: .init(markedRoutes: digest(), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                                                physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
    }
    private func lanRoute() throws -> NetworkSpikeResource {
        .route(try .init(prefix: .lanNetwork, interface: .init(kind: .tunnel, unit: 800, index: 7)))
    }
    private func granted(verify: @escaping (NetworkSpikeRouteIdentity) -> Bool) throws -> NetworkSpikeSupervisorProtocol {
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: verify)
        state.authorizeRefusedAdd()
        _ = try state.receive(.hello(nonce), save: { _ in })
        #expect(try state.receive(.willMutate(sequence: 1, resource: lanRoute()), save: { _ in }) == .grant(sequence: 1))
        return state
    }

    @Test("a refused add settles its intent only after the supervisor's own check, and the same key may then be granted again")
    func refusedAdd() throws {
        let route = try lanRoute()
        #expect(try NetworkSpikeWorkerMessage.decode(NetworkSpikeWorkerMessage.notApplied(sequence: 1, resource: route).frame())
            == .notApplied(sequence: 1, resource: route))
        var settled = try granted(verify: { $0.prefix == .lanNetwork && $0.interface.index == 7 })
        var saves = 0
        #expect(try settled.receive(.notApplied(sequence: 1, resource: route), save: { _ in saves += 1 }) == .acknowledged(sequence: 1))
        #expect(saves == 1 && settled.phase == .ready && settled.ledger.manifest.entries[0].phase == .removed)
        #expect(try settled.receive(.willMutate(sequence: 2, resource: route), save: { _ in }) == .grant(sequence: 2))
        // The default verifier fails closed, and a refusal leaves the intent and the outstanding grant.
        var closed = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        closed.authorizeRefusedAdd()
        _ = try closed.receive(.hello(nonce), save: { _ in })
        _ = try closed.receive(.willMutate(sequence: 1, resource: route), save: { _ in })
        #expect(try closed.receive(.notApplied(sequence: 1, resource: route), save: { _ in Issue.record("no save") }) == .settlementRefused(sequence: 1))
        #expect(closed.ledger.manifest.entries[0].phase == .intent && closed.phase == .awaitingApplied(1))
        // A failure after the refusal is still accepted, and cleanup then sees the intent.
        #expect(try closed.receive(.failed(.init(stage: .routeAdd, errorID: .unexpected)), save: { _ in }) == nil)
        #expect(NetworkSpikeCleanup.decision(entry: closed.ledger.manifest.entries[0], state: .changed) == .preserveIntent)
        // Persistence failure keeps the intent.
        struct SaveFailed: Error {}
        var unsaved = try granted(verify: { _ in true })
        #expect(throws: SaveFailed.self) { _ = try unsaved.receive(.notApplied(sequence: 1, resource: route), save: { _ in throw SaveFailed() }) }
        #expect(unsaved.ledger.manifest.entries[0].phase == .intent)
    }

    @Test("a refused add is accepted only for the outstanding route intent with exactly its identity")
    func refusedAddRefusals() throws {
        let route = try lanRoute()
        let other = NetworkSpikeResource.route(try .init(prefix: .lanNetwork, interface: .init(kind: .tunnel, unit: 801, index: 8)))
        var state = try granted(verify: { _ in true })
        for (sequence, resource) in [(UInt32(2), route), (1, other)] {
            #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try state.receive(.notApplied(sequence: sequence, resource: resource), save: { _ in }) }
        }
        // Never for an applied route, a ready phase, or a non-route resource.
        _ = try state.receive(.applied(sequence: 1, resource: route), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try state.receive(.notApplied(sequence: 1, resource: route), save: { _ in }) }
        let store = NetworkSpikeResource.store(try .init(slot: 0, entity: .dns, valueDigest: digest()))
        var storeState = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _ in true })
        storeState.authorizeRefusedAdd()
        _ = try storeState.receive(.hello(nonce), save: { _ in })
        _ = try storeState.receive(.willMutate(sequence: 1, resource: store), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try storeState.receive(.notApplied(sequence: 1, resource: store), save: { _ in }) }
        var ledger = NetworkSpikeMutationLedger(try manifest())
        _ = try ledger.prepare(store, save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { try ledger.notApplied(sequence: 1, resource: store, save: { _ in }) }
    }

    @Test("a refused add is a protocol violation outside the 7b cases, and for any route but the LAN collision prefixes")
    func refusedAddScope() throws {
        let route = try lanRoute()
        // Another case's supervisor never authorizes it: refused even with a verifier that would pass, intent kept.
        var other = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _ in true })
        #expect(!other.refusedAddAuthorized)
        _ = try other.receive(.hello(nonce), save: { _ in })
        _ = try other.receive(.willMutate(sequence: 1, resource: route), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            _ = try other.receive(.notApplied(sequence: 1, resource: route), save: { _ in Issue.record("no save") })
        }
        #expect(other.ledger.manifest.entries[0].phase == .intent && other.phase == .awaitingApplied(1))
        // Authorized, but a route outside the collision prefixes is still refused.
        let server = NetworkSpikeResource.route(try .init(prefix: .firstServer, interface: .init(kind: .tunnel, unit: 800, index: 7)))
        var authorized = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _ in true })
        authorized.authorizeRefusedAdd()
        _ = try authorized.receive(.hello(nonce), save: { _ in })
        _ = try authorized.receive(.willMutate(sequence: 1, resource: server), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try authorized.receive(.notApplied(sequence: 1, resource: server), save: { _ in }) }
        // Only the 7b cases are authorized by the supervisor's case table.
        let authorizedCases = NetworkSpikeCase.allCases.filter { NetworkSpikeLANCollisionPlan($0) != nil }
        #expect(authorizedCases == NetworkSpikeLANCollisionPlan.cases && !authorizedCases.contains(.equalLANPrefix))
    }

    @Test("the key check needs an empty key, or every row seen and none on the tunnel")
    func refusedAddRule() {
        func rule(_ state: NetworkSpikeResourceState, _ matching: UInt32, _ indexes: [UInt32]) -> Bool {
            NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: state, matching: matching, recorded: UInt32(indexes.count),
                                                                  rowIndexes: indexes, tunnelIndex: 7)
        }
        #expect(rule(.absent, 0, []) && rule(.changed, 2, [9, 9]))
        #expect(!rule(.changed, 2, [9, 7]) && !rule(.changed, 5, [9, 9, 9, 9]) && !rule(.matches, 1, [7]) && !rule(.unavailable, 0, []))
        #expect(!NetworkSpikeLANCollisionPlan.keyHoldsNoTunnelRow(state: .changed, matching: 1, recorded: 1, rowIndexes: [], tunnelIndex: 7))
    }

    @Test("the native collision writer, host lookup and /25 address refuse without root or with another id")
    func nativeRefusals() {
        var kernel: Int32 = 1, index: UInt32 = 0
        #expect(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 4, 8, &kernel) == -1 && errno == EPERM && kernel == 0)
        #expect(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 4, 8, nil) == -1 && errno == EINVAL)
        #expect(zeovpn_lane_lan_host_route_get(0, 0, &index) == -1 && errno == EPERM)
        #expect(zeovpn_lane_feth_lan_address(4096, 1, 25) == -1 && errno == EPERM)
        for length: Int32 in [0, 23, 26, 32] { #expect(zeovpn_lane_feth_lan_address(4096, 1, length) == -1 && errno == EINVAL) }
    }

    @Test("the no-search case publishes measurement 3's value plus only the undocumented key, as a lane-only batch")
    func noSearch() throws {
        let value = try NetworkSpikeDNSConfiguration(search: .noSearch).dictionary(nonce: nonce)
        #expect(value["SupplementalMatchDomainsNoSearch"] as? Int == 1 && value["SearchDomains"] == nil)
        var baseline = try NetworkSpikeDNSConfiguration().dictionary(nonce: nonce)
        baseline["SupplementalMatchDomainsNoSearch"] = 1
        #expect(NSDictionary(dictionary: value).isEqual(to: baseline))
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try NetworkSpikeDNSConfiguration(match: .omitted, search: .noSearch) }
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try NetworkSpikeDNSConfiguration(search: .noSearch, productShape: true) }
        #expect(NetworkSpikeCase.matchDomainsNoSearch.measurement == .resolverSelection)
        #expect(NetworkSpikePlan.methods(for: .matchDomainsNoSearch) == NetworkSpikePlan.APIs)
        #expect(NetworkSpikeBatch.matchDomainsNoSearch.cases == [.matchDomainsNoSearch])
        #expect(NetworkSpikePlan.online.contains(.matchDomainsNoSearch))
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "match-domains-nosearch", "--online-preflight-confirmed"])
        #expect(selection.online == [.matchDomainsNoSearch])
    }
}

import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

// Measurements 7b and 7c, and the lane-only no-search case. Documentation prefixes and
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
            #expect(plan.order == order && plan.overlap == overlap && plan.lanPrefixLength == lan && plan.tunnelPrefixes == [tunnel])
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
        #expect(assign.steps == [.assignAddress, .observe(.beforeCollision), .addRoute, .settle(.afterCollision), .withdrawRoute(.lanNetwork),
                                 .settle(.afterWithdrawal), .reassignAddress, .observe(.afterReassign)])
        let tunnel = NetworkSpikeLANCollisionPlan(order: .tunnelFirst, overlap: .covering)
        #expect(tunnel.steps == [.addRoute, .observe(.beforeCollision), .assignAddress, .settle(.afterCollision), .withdrawRoute(.lanNetwork),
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
        // Measurement 7c's upper half is read, never as the connected route.
        let upper = try #require(summarize("192.0.2.128/25     link#31            UCS                feth4096", length: 25))
        #expect(!upper.connected && upper.rows.map(\.upperHalf) == [true] && upper.rows.map(\.prefixLength) == [25])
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
        var state = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { route, _ in verify(route) })
        state.authorizeRefusedAdd(for: .lanEqualTunnelFirst)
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
        closed.authorizeRefusedAdd(for: .lanEqualTunnelFirst)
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
        var storeState = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _, _ in true })
        storeState.authorizeRefusedAdd(for: .lanEqualTunnelFirst)
        _ = try storeState.receive(.hello(nonce), save: { _ in })
        _ = try storeState.receive(.willMutate(sequence: 1, resource: store), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try storeState.receive(.notApplied(sequence: 1, resource: store), save: { _ in }) }
        var ledger = NetworkSpikeMutationLedger(try manifest())
        _ = try ledger.prepare(store, save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { try ledger.notApplied(sequence: 1, resource: store, save: { _ in }) }
    }

    @Test("a refused add is a protocol violation outside the 7b and 7c cases, and for any route but the case's own collision prefixes")
    func refusedAddScope() throws {
        let route = try lanRoute()
        // Another case's supervisor never authorizes it: refused even with a verifier that would pass, intent kept.
        var other = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _, _ in true })
        #expect(!other.refusedAddAuthorized)
        _ = try other.receive(.hello(nonce), save: { _ in })
        _ = try other.receive(.willMutate(sequence: 1, resource: route), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) {
            _ = try other.receive(.notApplied(sequence: 1, resource: route), save: { _ in Issue.record("no save") })
        }
        #expect(other.ledger.manifest.entries[0].phase == .intent && other.phase == .awaitingApplied(1))
        // Authorized, but a route outside the collision prefixes is still refused.
        let server = NetworkSpikeResource.route(try .init(prefix: .firstServer, interface: .init(kind: .tunnel, unit: 800, index: 7)))
        var authorized = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _, _ in true })
        authorized.authorizeRefusedAdd(for: .lanEqualTunnelFirst)
        _ = try authorized.receive(.hello(nonce), save: { _ in })
        _ = try authorized.receive(.willMutate(sequence: 1, resource: server), save: { _ in })
        #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try authorized.receive(.notApplied(sequence: 1, resource: server), save: { _ in }) }
        // Only the 7b and 7c cases are authorized by the supervisor's case table.
        let authorizedCases = NetworkSpikeCase.allCases.filter { NetworkSpikeLANCollisionPlan($0) != nil }
        #expect(authorizedCases == NetworkSpikeLANCollisionPlan.cases + NetworkSpikeLANCollisionPlan.splitCases)
        #expect(!authorizedCases.contains(.equalLANPrefix))
        var none = NetworkSpikeSupervisorProtocol(manifest: try manifest())
        none.authorizeRefusedAdd(for: .implicitSearch)
        #expect(!none.refusedAddAuthorized)
    }

    @Test("the upper /25 settles a refused add only in the three split cases; every other case refuses it")
    func upperHalfSettlement() throws {
        let tunnel = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        let upper = NetworkSpikeResource.route(try .init(prefix: .lanUpperHalf, interface: tunnel))
        let split: Set<NetworkSpikeCase> = [.lanSplitAssignFirst, .lanSplitTunnelFirst, .lanSplitExactChildTunnelFirst]
        for caseID in NetworkSpikeCase.allCases {
            var verified: [NetworkSpikeCase] = []
            var state = NetworkSpikeSupervisorProtocol(manifest: try manifest(), verifyNotApplied: { _, id in verified.append(id); return true })
            state.authorizeRefusedAdd(for: caseID)
            _ = try state.receive(.hello(nonce), save: { _ in })
            _ = try state.receive(.willMutate(sequence: 1, resource: upper), save: { _ in })
            if split.contains(caseID) {
                #expect(try state.receive(.notApplied(sequence: 1, resource: upper), save: { _ in }) == .acknowledged(sequence: 1))
                #expect(verified == [caseID])
            } else {
                #expect(throws: NetworkSpikeOwnershipError.transition) { _ = try state.receive(.notApplied(sequence: 1, resource: upper), save: { _ in }) }
                #expect(verified.isEmpty && state.ledger.manifest.entries[0].phase == .intent)
            }
        }
    }

    @Test("each case admits only its own unscoped collision prefixes")
    func admission() throws {
        let tunnel = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        let prefixes: [NetworkSpikeRoutePrefix] = [.lanNetwork, .lanLowerHalf, .lanUpperHalf, .firstServer, .neighbourCover]
        for caseID in NetworkSpikeCase.allCases {
            let expected = NetworkSpikeLANCollisionPlan(caseID)?.tunnelPrefixes ?? []
            for prefix in prefixes {
                let route = try NetworkSpikeRouteIdentity(prefix: prefix, interface: tunnel)
                #expect(NetworkSpikeLANCollisionPlan.admits(route, for: caseID) == expected.contains(prefix))
            }
        }
        #expect(NetworkSpikeLANCollisionPlan(.lanProbeLANControl)?.tunnelPrefixes == [])
        #expect(NetworkSpikeLANCollisionPlan(.lanProbeTunnelControl)?.tunnelPrefixes == [.lanNetwork])
        #expect(NetworkSpikeLANCollisionPlan(.lanEqualTunnelFirst)?.tunnelPrefixes == [.lanNetwork])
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
        #expect(zeovpn_lane_spike_lan_collision_route_add("utun800", 7, 13, 8, &kernel) == -1 && errno == EPERM && kernel == 0)
        #expect(zeovpn_lane_capture_open_lan_probe_peer("feth4096", 8) == nil && errno == EPERM)
        #expect(zeovpn_lane_capture_open_lan_probe_egress("utun800", 7) == nil && errno == EPERM)
        for filter: Int32 in [2, 3, 4, -1] { #expect(zeovpn_lane_capture_open_filtered("lo0", filter) == nil && errno == EINVAL) }
        #expect(zeovpn_lane_lan_host_route_get(0, 0, &index) == -1 && errno == EPERM)
        #expect(zeovpn_lane_lan_probe_route_get(40, 0, &index) == -1 && errno == EPERM)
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

    @Test("the explicit search case publishes the product's value plus one search domain below its match domain, as a lane-only batch")
    func explicitSearch() throws {
        let searching = try NetworkSpikeSelectionPlan.searching(), nested = try NetworkSpikeSelectionPlan.nested()
        var expected = try NetworkSpikeDNSConfiguration(productShape: true).dictionary(nonce: nonce)
        #expect(expected["SearchDomains"] == nil)
        expected["SearchDomains"] = ["lab." + nonce.label + ".a.test"]
        #expect(NSDictionary(dictionary: searching.dictionary(nonce: nonce)).isEqual(to: expected))
        #expect(searching.searchDomain(nonce: nonce) == nested.domain(nonce: nonce) && searching.server != nested.server)
        #expect(throws: NetworkSpikeOwnershipError.bounds) { try NetworkSpikeDNSConfiguration(search: .nested) }
        #expect(NetworkSpikeCase.explicitSearch.measurement == .resolverSelection)
        #expect(NetworkSpikePlan.methods(for: .explicitSearch) == [.getaddrinfo, .dscacheutil, .multiResolver])
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "explicit-search", "--online-preflight-confirmed"])
        #expect(selection.online == [.explicitSearch])
        // A control that failed leaves a later answer inconclusive, a good one too.
        for outcome in [NetworkSpikeLookupOutcome.firstAnswer, .secondAnswer, .noSuchHost] {
            func grade(_ prerequisites: Bool) -> NetworkSpikeDisposition {
                NetworkSpikeInterpretation.disposition(outcome: outcome, receipts: 1, matched: 0, prerequisites: prerequisites, captureCovered: false, requiresCoverage: false)
            }
            #expect(grade(false) == .inconclusive && grade(true) == .observed)
        }
        // The fixture answers a name outside once a search domain is added to it.
        let outside = nonce.label + ".unmatched.a.test." + (searching.searchDomain(nonce: nonce) ?? "")
        let wire: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + outside.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0, 0, 1, 0, 1]
        let question = try NetworkSpikeDNS.question(Data(wire))
        #expect(question.matches(nonce: nonce, zone: .a))
        // The two names outside differ only in the dot that rules out a search.
        func asked(_ name: NetworkSpikeLookupName) throws -> NetworkSpikeLookupRequest { try .init(owner: nonce, query: nonce, name: name, method: .getaddrinfo) }
        #expect(try asked(.unmatched).queryName == asked(.unmatchedRelative).queryName + "." && asked(.unmatched).hostname == asked(.unmatchedRelative).hostname)
    }

    // MARK: Measurement 7c

    @Test("the split batch runs both controls first, then unsplit and split tunnel prefixes against an equal LAN")
    func splitCaseTable() throws {
        let expected: [(NetworkSpikeCase, NetworkSpikeLANCollisionPlan.Order, NetworkSpikeLANCollisionPlan.Overlap, UInt8, [NetworkSpikeRoutePrefix])] = [
            (.lanProbeTunnelControl, .tunnelOnly, .equal, 24, [.lanNetwork]),
            (.lanProbeLANControl, .lanOnly, .equal, 24, []),
            (.lanUnsplitAssignFirst, .assignFirst, .equal, 24, [.lanNetwork]),
            (.lanUnsplitTunnelFirst, .tunnelFirst, .equal, 24, [.lanNetwork]),
            (.lanSplitAssignFirst, .assignFirst, .split, 24, [.lanLowerHalf, .lanUpperHalf]),
            (.lanSplitTunnelFirst, .tunnelFirst, .split, 24, [.lanLowerHalf, .lanUpperHalf]),
            (.lanSplitExactChildTunnelFirst, .tunnelFirst, .exactChild, 25, [.lanLowerHalf, .lanUpperHalf]),
        ]
        #expect(expected.map(\.0) == NetworkSpikeLANCollisionPlan.splitCases && NetworkSpikeBatch.lanPrefix7c.cases == NetworkSpikeLANCollisionPlan.splitCases)
        for (caseID, order, overlap, lan, prefixes) in expected {
            let plan = try #require(NetworkSpikeLANCollisionPlan(caseID))
            #expect(plan.order == order && plan.overlap == overlap && plan.lanPrefixLength == lan && plan.tunnelPrefixes == prefixes && plan.probes)
            #expect(caseID.measurement == .equalLANPrefix && NetworkSpikePlan.methods(for: caseID) == [.fakeLAN])
        }
        let selection = try NetworkSpikeBatchSelection(arguments: ["--batches", "lan-prefix-7c", "--online-preflight-confirmed"])
        #expect(selection.online == NetworkSpikeLANCollisionPlan.splitCases && selection.batches == [.lanPrefix7c])
        #expect(NetworkSpikeRoutePrefix.lanUpperHalf.destination == "192.0.2.128" && NetworkSpikeRoutePrefix.lanUpperHalf.prefixLength == 25)
        #expect(NetworkSpikeRoutePrefix.lanUpperHalf.nativeID == 13 && !NetworkSpikeRoutePrefix.lanUpperHalf.ipv6)
        let interface = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 7)
        let lower = NetworkSpikeResource.route(try .init(prefix: .lanLowerHalf, interface: interface))
        let upper = NetworkSpikeResource.route(try .init(prefix: .lanUpperHalf, interface: interface))
        #expect(!lower.sameKernelKey(as: upper))
    }

    @Test("split plans withdraw each half with its own window; the controls hold one resource and probe it")
    func splitSteps() throws {
        let split = try #require(NetworkSpikeLANCollisionPlan(.lanSplitAssignFirst))
        #expect(split.steps == [.assignAddress, .observe(.beforeCollision), .addRoute, .settle(.afterCollision),
                                .withdrawRoute(.lanLowerHalf), .settle(.afterLowerWithdrawal), .withdrawRoute(.lanUpperHalf),
                                .settle(.afterUpperWithdrawal), .reassignAddress, .observe(.afterReassign)])
        #expect(split.beforeCollisionPath == .lan && !split.isControl)
        let child = try #require(NetworkSpikeLANCollisionPlan(.lanSplitExactChildTunnelFirst))
        #expect(child.steps.first == .addRoute && child.beforeCollisionPath == .tunnel)
        let unsplit = try #require(NetworkSpikeLANCollisionPlan(.lanUnsplitTunnelFirst))
        #expect(unsplit.steps.contains(.settle(.afterWithdrawal)) && !unsplit.steps.contains(.settle(.afterLowerWithdrawal)))
        let tunnel = try #require(NetworkSpikeLANCollisionPlan(.lanProbeTunnelControl))
        #expect(tunnel.steps == [.addRoute, .observe(.beforeCollision), .withdrawRoute(.lanNetwork), .observe(.afterWithdrawal)])
        #expect(tunnel.isControl && tunnel.beforeCollisionPath == .tunnel && tunnel.routeAddedAt(.beforeCollision))
        #expect([NetworkSpikeVariant.beforeCollision, .afterWithdrawal].allSatisfy { !tunnel.addressExpected($0) })
        let lan = try #require(NetworkSpikeLANCollisionPlan(.lanProbeLANControl))
        #expect(lan.steps == [.assignAddress, .observe(.beforeCollision)] && lan.isControl && lan.beforeCollisionPath == .lan)
        #expect(lan.addressExpected(.beforeCollision) && !lan.routeAddedAt(.beforeCollision) && !lan.routeAddedAt(.afterCollision))
        #expect(NetworkSpikeLANCollisionPlan(.lanEqualAssignFirst)?.beforeCollisionPath == nil)
        #expect(NetworkSpikeLANCollisionPlan.scoped(.afterLowerWithdrawal) == .afterLowerWithdrawalScoped)
        #expect(NetworkSpikeLANCollisionPlan.scoped(.afterUpperWithdrawal) == .afterUpperWithdrawalScoped)
    }

    private func target(_ octet: UInt8) -> NetworkSpikeLANProbe.Target { NetworkSpikeLANProbe.Target(octet: octet)! }
    private func probeIP(_ to: NetworkSpikeLANProbe.Target, nonce: NetworkSpikeNonce, port: UInt16 = 7, fragment: Bool = false,
                         payload: Data? = nil) -> [UInt8] {
        let body = Array(payload ?? NetworkSpikeEcho.payload(nonce))
        let udpLength = 8 + body.count, total = 20 + udpLength
        let flags: [UInt8] = fragment ? [0x20, 0] : [0, 0]
        return [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), 0, 0] + flags + [64, 17, 0, 0] + [192, 0, 2, 20] + to.address
            + [0xc0, 0x00, UInt8(port >> 8), UInt8(port & 0xff), UInt8(udpLength >> 8), UInt8(udpLength & 0xff), 0, 0] + body
    }
    private func ethernet(_ type: UInt16, _ body: [UInt8]) -> [UInt8] {
        [UInt8](repeating: 0xff, count: 6) + [2, 0, 0, 0, 0, 1] + [UInt8(type >> 8), UInt8(type & 0xff)] + body
    }
    private func arp(target: [UInt8], sender: [UInt8] = [192, 0, 2, 20], operation: UInt8 = 1) -> [UInt8] {
        ethernet(0x0806, [0, 1, 8, 0, 6, 4, 0, operation, 2, 0, 0, 0, 0, 1] + sender + [0, 0, 0, 0, 0, 0] + target)
    }

    @Test("fresh probe addresses come from two pools clear of the fixture hosts, one per sample and half")
    func freshTargets() throws {
        #expect(NetworkSpikeLANProbe.Host.inside.pool == 40...79 && NetworkSpikeLANProbe.Host.outside.pool == 168...207)
        for octet: UInt8 in [10, 20, 30, 39, 80, 127, 128, 130, 167, 208, 255] { #expect(NetworkSpikeLANProbe.Target(octet: octet) == nil) }
        #expect(NetworkSpikeLANProbe.Target(address: [192, 0, 3, 40]) == nil && NetworkSpikeLANProbe.Target(address: [192, 0, 2]) == nil)
        #expect(NetworkSpikeLANProbe.target(.inside, sample: 0) == target(40) && NetworkSpikeLANProbe.target(.outside, sample: 39) == target(207))
        #expect(NetworkSpikeLANProbe.target(.inside, sample: 40) == nil && NetworkSpikeLANProbe.target(.outside, sample: -1) == nil)
        #expect(target(79).half == .inside && target(168).half == .outside)
        // The longest case samples 14 times: every address in it is fresh.
        let split = try #require(NetworkSpikeLANCollisionPlan(.lanSplitAssignFirst))
        let samples = split.steps.reduce(0) { count, step in
            switch step { case .observe: count + 1; case .settle: count + NetworkSpikeLANCollisionPlan.settleMilliseconds.count; default: count }
        }
        #expect(samples == 14 && samples <= NetworkSpikeLANProbe.Host.inside.pool.count)
        #expect(throws: DecodingError.self) { _ = try JSONDecoder().decode(NetworkSpikeLANProbe.Target.self, from: Data(#"{"octet":30}"#.utf8)) }
    }

    @Test("tunnel receipts, peer frames and egress frames are classified by exact address, port and nonce")
    func probeClassifiers() throws {
        let other = try NetworkSpikeNonce(hex: "fedcba9876543210")
        // The fixture tunnel's utun packets.
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + probeIP(target(41), nonce: nonce))).map { [$0.0 == target(41), $0.1 == nonce] } == [true, true])
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + probeIP(target(170), nonce: other)))?.0.half == .outside)
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + probeIP(target(41), nonce: nonce, port: 9))) == nil)
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + probeIP(target(41), nonce: nonce, fragment: true))) == nil)
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + probeIP(target(41), nonce: nonce, payload: Data(repeating: 65, count: 20)))) == nil)
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 30] + probeIP(target(41), nonce: nonce))) == nil)
        var fixed = probeIP(target(41), nonce: nonce); fixed[19] = 30
        #expect(NetworkSpikeLANProbe.tunnelReceipt(Data([0, 0, 0, 2] + fixed)) == nil)
        // The paired peer: ARP requests from the LAN address, and probe frames.
        let request = arp(target: [192, 0, 2, 41])
        #expect(NetworkSpikeLANProbe.classifyPeer(request, link: .ethernet, originalLength: request.count) == .arpRequest(target(41)))
        let reply = arp(target: [192, 0, 2, 170], operation: 2), foreign = arp(target: [192, 0, 2, 170], sender: [192, 0, 2, 21])
        let fixedHost = arp(target: [192, 0, 2, 30])
        for frame in [reply, foreign, fixedHost] { #expect(NetworkSpikeLANProbe.classifyPeer(frame, link: .ethernet, originalLength: frame.count) == .unrelated) }
        #expect(NetworkSpikeLANProbe.classifyPeer(request, link: .ethernet, originalLength: request.count + 1) == .uninspectable)
        #expect(NetworkSpikeLANProbe.classifyPeer(Array(request.prefix(30)), link: .ethernet, originalLength: 30) == .uninspectable)
        let frame = ethernet(0x0800, probeIP(target(170), nonce: nonce))
        #expect(NetworkSpikeLANProbe.classifyPeer(frame, link: .ethernet, originalLength: frame.count) == .datagram(target(170), nonce))
        #expect(NetworkSpikeLANProbe.classifyPeer(probeIP(target(170), nonce: nonce), link: .raw, originalLength: 48) == .uninspectable)
        // Egress: a leak only for a sent nonce, on every supported link.
        let raw = probeIP(target(41), nonce: nonce)
        #expect(NetworkSpikeLANProbe.classifyEgress(raw, link: .raw, originalLength: raw.count, nonces: [other, nonce]) == .leak)
        #expect(NetworkSpikeLANProbe.classifyEgress(raw, link: .raw, originalLength: raw.count, nonces: [other]) == .unrelated)
        let null = [2, 0, 0, 0] + raw
        #expect(NetworkSpikeLANProbe.classifyEgress(null, link: .null, originalLength: null.count, nonces: [nonce]) == .leak)
        let framed = ethernet(0x0800, raw)
        #expect(NetworkSpikeLANProbe.classifyEgress(framed, link: .ethernet, originalLength: framed.count, nonces: [nonce]) == .leak)
        #expect(NetworkSpikeLANProbe.classifyEgress(raw, link: .raw, originalLength: raw.count + 4, nonces: [nonce]) == .uninspectable)
    }

    private func records(_ send: NetworkSpikeLANProbe.Send, _ receipts: NetworkSpikeLANProbe.Receipts?, _ evidence: NetworkSpikeLANProbe.Evidence?,
                         controls: [NetworkSpikeLANProbe.Path: Bool] = [:], control: Bool = false) -> [String] {
        NetworkSpikeLANProbe.records(send: send, receipts: receipts, evidence: evidence, controls: controls, isControl: control)
            .map { "\($0.0.rawValue):\($0.1.rawValue)" }
    }
    private let good = NetworkSpikeLANProbe.Evidence(inventoryStable: true, capturesIntact: true, leaks: 0)

    @Test("a probe's records grade receipts only on a cold path with stable, intact captures and a control that did not fail; a leak is always recorded")
    func probeRecords() {
        let tunnel = NetworkSpikeLANProbe.Receipts(tunnel: true, arp: false, lanDatagram: false)
        let none = NetworkSpikeLANProbe.Receipts(tunnel: false, arp: false, lanDatagram: false)
        #expect(records(.sent(.tunnel), tunnel, good) == ["probeSent:observed", "deliveredTunnel:observed"])
        #expect(records(.sent(.tunnel), tunnel, good, controls: [.tunnel: false]) == ["probeSent:observed", "deliveredTunnel:inconclusive"])
        #expect(records(.sent(.tunnel), tunnel, good, controls: [.tunnel: false], control: true) == ["probeSent:observed", "deliveredTunnel:observed"])
        #expect(records(.sent(.lan), none, good) == ["probeSent:observed", "deliveryNotObservedLAN:observed"])
        #expect(records(.sent(.tunnel), none, good) == ["probeSent:observed", "deliveryNotObservedTunnel:observed"])
        #expect(records(.sent(.lan), .init(tunnel: false, arp: true, lanDatagram: false), good) == ["probeSent:observed", "lanARPObserved:observed"])
        #expect(records(.sent(.lan), .init(tunnel: false, arp: true, lanDatagram: true), good) == ["probeSent:observed", "deliveredLAN:observed"])
        #expect(records(.sent(.lan), none, .init(inventoryStable: false, capturesIntact: true, leaks: 0))
            == ["probeSent:observed", "deliveryNotObservedLAN:inconclusive"])
        #expect(records(.sent(.lan), none, .init(inventoryStable: true, capturesIntact: false, leaks: 0))
            == ["probeSent:observed", "deliveryNotObservedLAN:inconclusive"])
        // A warm path (a host entry before the send), or an unread one, is never the cold comparison.
        #expect(records(.sent(.tunnel), tunnel, .init(inventoryStable: true, capturesIntact: true, leaks: 0, warm: true))
            == ["probeSent:observed", "deliveredTunnel:inconclusive"])
        #expect(records(.sent(.tunnel), tunnel, .init(inventoryStable: true, capturesIntact: true, leaks: 0, warm: nil))
            == ["probeSent:observed", "deliveredTunnel:inconclusive"])
        #expect(records(.sent(.tunnel), tunnel, .init(inventoryStable: true, capturesIntact: true, leaks: 2))
            == ["probeSent:observed", "deliveredTunnel:observed", "probeEgressLeak:observed"])
        #expect(records(.failed(EHOSTDOWN), nil, good) == ["deliverySendFailed:observed"])
        #expect(records(.skippedNoCoverage, nil, nil) == ["probeSkippedNoCoverage:observed"])
        #expect(records(.skippedNotFixture, nil, .init(inventoryStable: true, capturesIntact: true, leaks: 1))
            == ["probeSkippedNotFixture:observed", "probeEgressLeak:observed"])
        // A bad pre-send drain skips the send; an earlier nonce found there is a leak.
        #expect(records(.skippedCaptureNotIntact, nil, .init(inventoryStable: true, capturesIntact: false, leaks: 0, warm: nil))
            == ["probeSkippedCaptureNotIntact:observed"])
        #expect(records(.skippedCaptureNotIntact, nil, .init(inventoryStable: true, capturesIntact: true, leaks: 1, warm: nil))
            == ["probeSkippedCaptureNotIntact:observed", "probeEgressLeak:observed"])
        let sent = NetworkSpikeLANProbe.records(send: .sent(.tunnel), receipts: tunnel, evidence: good, controls: [:], isControl: true)
        #expect(NetworkSpikeLANProbe.controlPassed(.tunnel, probes: [sent, sent]))
        #expect(!NetworkSpikeLANProbe.controlPassed(.lan, probes: [sent, sent]) && !NetworkSpikeLANProbe.controlPassed(.tunnel, probes: [sent]))
        let missed = NetworkSpikeLANProbe.records(send: .sent(.tunnel), receipts: none, evidence: good, controls: [:], isControl: true)
        #expect(!NetworkSpikeLANProbe.controlPassed(.tunnel, probes: [sent, missed]))
    }

    @Test("a probe seen by both the tunnel and the LAN path is conflicting: always inconclusive, never a control pass")
    func dualReceipts() {
        // Regression: the LAN datagram used to win over the tunnel receipt.
        for lan in [NetworkSpikeLANProbe.Receipts(tunnel: true, arp: false, lanDatagram: true), .init(tunnel: true, arp: true, lanDatagram: false),
                    .init(tunnel: true, arp: true, lanDatagram: true)] {
            #expect(lan.conflicting)
            for path in [NetworkSpikeLANProbe.Path.tunnel, .lan] {
                #expect(records(.sent(path), lan, good) == ["probeSent:observed", "deliveryConflicting:inconclusive"])
                #expect(records(.sent(path), lan, good, control: true) == ["probeSent:observed", "deliveryConflicting:inconclusive"])
                let conflicting = NetworkSpikeLANProbe.records(send: .sent(path), receipts: lan, evidence: good, controls: [:], isControl: true)
                let clean = NetworkSpikeLANProbe.records(send: .sent(path), receipts: .init(tunnel: path == .tunnel, arp: path == .lan, lanDatagram: false),
                                                         evidence: good, controls: [:], isControl: true)
                #expect(NetworkSpikeLANProbe.controlPassed(path, probes: [clean, clean]))
                #expect(!NetworkSpikeLANProbe.controlPassed(path, probes: [clean, conflicting]))
            }
        }
        #expect(!NetworkSpikeLANProbe.Receipts(tunnel: false, arp: true, lanDatagram: true).conflicting)
        #expect(NetworkSpikeLANProbe.path(of: .deliveryConflicting) == nil && NetworkSpikeLANProbe.isReceipt(.deliveryConflicting))
    }

    @Test("a leak on the first half stops the window: the second half is skipped, never run, and recorded explicitly")
    func leakStopsWindow() throws {
        var runs: [NetworkSpikeLANProbe.Host] = []
        let stopped = NetworkSpikeLANProbe.window({ host -> UInt32 in runs.append(host); return host == .inside ? 1 : 0 }, leaked: { $0 > 0 })
        #expect(runs == [.inside] && stopped.ran.map(\.0) == [.inside] && stopped.skipped == [.outside])
        runs = []
        let full = NetworkSpikeLANProbe.window({ host -> UInt32 in runs.append(host); return 0 }, leaked: { $0 > 0 })
        #expect(runs == NetworkSpikeLANProbe.Host.allCases && full.skipped.isEmpty)
        #expect(records(.skippedAfterLeak, nil, nil) == ["probeSkippedAfterLeak:observed"])
        // The leaking probe's context and the skipped half's round-trip together.
        let leak = try #require(NetworkSpikeLANContext.Probe(host: .inside, target: target(40), preSend: selected, warm: false, send: .probeSent,
            receipt: .deliveredTunnel, receiptDisposition: .observed, tunnelReceipt: true, arpRequest: false, lanDatagram: false,
            sendErrno: nil, watchedInterfaces: 20, inventoryStable: true, capturesIntact: true, leaks: 1))
        let skipped = try #require(NetworkSpikeLANContext.Probe(host: .outside, target: target(168), preSend: nil, warm: nil,
            send: .probeSkippedAfterLeak, receipt: nil, receiptDisposition: nil, sendErrno: nil, watchedInterfaces: 20,
            inventoryStable: nil, capturesIntact: nil, leaks: 0))
        let lan = try #require(NetworkSpikeLANContext.Source(kind: .lan, errnoCode: nil))
        let sample = try #require(NetworkSpikeLANContext.Collision(scheduledMilliseconds: 0, measuredMilliseconds: 3, routeStatus: 0,
            outsideUnscoped: selected, outsideScoped: missing, source: lan, outsideSource: lan, probes: [leak, skipped], fixedHostRows: []))
        let context = try #require(NetworkSpikeLANContext(variant: .beforeCollision, addressStatus: nil, removalStatus: nil, lanState: nil,
            peerState: nil, matchingRows: 0, rows: [], unscoped: selected, scoped: missing, collision: sample))
        #expect(try JSONDecoder().decode(NetworkSpikeLANContext.self, from: JSONEncoder().encode(context)) == context)
        #expect(NetworkSpikeLANContext.Probe(host: .outside, target: target(168), preSend: nil, warm: nil, send: .probeSkippedAfterLeak,
            receipt: .deliveredTunnel, receiptDisposition: .observed, tunnelReceipt: true, arpRequest: false, lanDatagram: false,
            sendErrno: nil, watchedInterfaces: 20, inventoryStable: nil, capturesIntact: nil, leaks: 0) == nil)
    }

    private func closing(covered: Bool = true, stable: Bool = true, intact: Bool = true, lateARP: UInt32 = 0, lateReceipts: UInt32 = 0,
                         leaks: UInt32 = 0) -> NetworkSpikeLANProbe.Closing {
        .init(covered: covered, stable: stable, intact: intact, lateARP: lateARP, lateReceipts: lateReceipts, leaks: leaks)
    }
    private func ledger(_ entries: [(NetworkSpikeLANProbe.Host, NetworkSpikeVariant, NetworkSpikeObservation, NetworkSpikeNonce)])
        -> NetworkSpikeLANProbeLedger {
        var ledger = NetworkSpikeLANProbeLedger()
        for (host, variant, receipt, nonce) in entries {
            ledger.add(.init(host: host, variant: variant, elapsed: 0, nonce: nonce, receipt: receipt, provisional: .observed, sendObserved: true))
        }
        return ledger
    }
    private func graded(_ graded: NetworkSpikeLANProbeLedger.Graded) -> [String] {
        graded.receipts.map { "\($0.entry.host.rawValue):\($0.entry.receipt.rawValue):\($0.disposition.rawValue)" }
    }

    @Test("receipts are graded only at the close: a late ARP retry keeps it clean; a late nonce receipt in any window dirties the control and its probe")
    func lateEvidence() throws {
        let a = try NetworkSpikeNonce(hex: "0000000000000001"), b = try NetworkSpikeNonce(hex: "0000000000000002")
        let c = try NetworkSpikeNonce(hex: "0000000000000003"), d = try NetworkSpikeNonce(hex: "0000000000000004")
        // A LAN control: both halves ARP in the control window.
        let control = ledger([(.inside, .beforeCollision, .lanARPObserved, a), (.outside, .beforeCollision, .lanARPObserved, b)])
        let retried = control.close(closing(lateARP: 4), lateNonces: [], controlPath: .lan, isControlCase: true)
        #expect(retried.control == true && graded(retried) == ["inside:lanARPObserved:observed", "outside:lanARPObserved:observed"])
        // A late datagram for the first probe, seen in the second probe's drain: counted case-wide, so the close is not clean.
        let late = control.close(closing(lateReceipts: 1), lateNonces: [a], controlPath: .lan, isControlCase: true)
        #expect(late.control == false && graded(late) == ["inside:lanARPObserved:inconclusive", "outside:lanARPObserved:inconclusive"])
        // Even with an otherwise clean close, the affected probe's receipt is invalidated.
        let affected = control.close(clean(), lateNonces: [a], controlPath: .lan, isControlCase: true)
        #expect(affected.control == false && graded(affected) == ["inside:lanARPObserved:inconclusive", "outside:lanARPObserved:observed"])
        #expect(control.close(nil, lateNonces: [], controlPath: .lan, isControlCase: true).control == false)
        #expect(NetworkSpikeLANProbeLedger().close(clean(), lateNonces: [], controlPath: .tunnel, isControlCase: true).control == false)
        // A split case: later windows on the control's path follow the control; the other path does not.
        let split = ledger([(.inside, .beforeCollision, .deliveredTunnel, a), (.outside, .beforeCollision, .deliveredTunnel, b),
                            (.inside, .afterCollision, .deliveredTunnel, c), (.outside, .afterCollision, .lanARPObserved, d)])
        let passing = split.close(clean(), lateNonces: [], controlPath: .tunnel, isControlCase: false)
        #expect(passing.control == true && graded(passing).allSatisfy { $0.hasSuffix(":observed") })
        let failed = split.close(clean(), lateNonces: [b], controlPath: .tunnel, isControlCase: false)
        #expect(failed.control == false && graded(failed) == ["inside:deliveredTunnel:inconclusive", "outside:deliveredTunnel:inconclusive",
                                                              "inside:deliveredTunnel:inconclusive", "outside:lanARPObserved:observed"])
    }

    @Test("a dirty close invalidates every held receipt of a split case, observed as each was before the close")
    func splitCloseIsAuthoritative() throws {
        let a = try NetworkSpikeNonce(hex: "0000000000000001"), b = try NetworkSpikeNonce(hex: "0000000000000002")
        let c = try NetworkSpikeNonce(hex: "0000000000000003"), d = try NetworkSpikeNonce(hex: "0000000000000004")
        var split = ledger([(.inside, .beforeCollision, .deliveredTunnel, a), (.outside, .beforeCollision, .deliveredTunnel, b),
                            (.inside, .afterLowerWithdrawal, .lanARPObserved, c)])
        split.add(.init(host: .outside, variant: .afterUpperWithdrawal, elapsed: 7, nonce: d, receipt: .deliveryNotObservedLAN,
                        provisional: .inconclusive, sendObserved: true))
        for dirty in [closing(covered: false), closing(stable: false), closing(intact: false), closing(lateReceipts: 1)] {
            let result = split.close(dirty, lateNonces: [], controlPath: .tunnel, isControlCase: false)
            #expect(result.control == false && result.receipts.allSatisfy { $0.disposition == .inconclusive })
            // Variants, hosts and timing are kept for the final records.
            #expect(result.receipts.map(\.entry.variant) == [.beforeCollision, .beforeCollision, .afterLowerWithdrawal, .afterUpperWithdrawal])
            #expect(result.receipts.last?.entry.elapsed == 7)
        }
        let tidy = split.close(clean(), lateNonces: [], controlPath: .tunnel, isControlCase: false)
        #expect(graded(tidy) == ["inside:deliveredTunnel:observed", "outside:deliveredTunnel:observed",
                                  "inside:lanARPObserved:observed", "outside:deliveryNotObservedLAN:inconclusive"])
        // A case that ends on a leak writes every held receipt as inconclusive.
        #expect(split.abandoned().count == 4)
    }

    private func clean() -> NetworkSpikeLANProbe.Closing { closing() }

    @Test("a control passes only after a clean closing window, and a dirty one withdraws a batch-level pass")
    func closingWindowControls() throws {
        #expect(closing().clean && closing(lateARP: 3).clean)
        for dirty in [closing(covered: false), closing(stable: false), closing(intact: false), closing(lateReceipts: 1), closing(leaks: 1)] {
            #expect(!dirty.clean)
        }
        let build = try NetworkSpikeBuild("25A100")
        func record(_ caseID: NetworkSpikeCase, _ observation: NetworkSpikeObservation, _ disposition: NetworkSpikeDisposition = .observed,
                    method: NetworkSpikeMethod = .fakeLAN) throws -> NetworkSpikeRecord {
            try .init(caseID: caseID, method: method, confidence: .measured, disposition: disposition, observation: observation,
                      macOSBuild: build, elapsedMilliseconds: 0, capture: .init(), variant: .afterWithdrawal)
        }
        var controls = NetworkSpikeLANProbeControls()
        _ = try controls.gate(record(.lanProbeTunnelControl, .probeFinalWindowNotClean, .inconclusive))
        _ = try controls.gate(record(.lanProbeTunnelControl, .probeControlPassed))
        #expect(controls.passed[.tunnel] == false)
        #expect(try controls.gate(record(.lanSplitTunnelFirst, .deliveredTunnel, method: .insideProbe)).disposition == .inconclusive)
        _ = try controls.gate(record(.lanProbeLANControl, .probeFinalWindowClean))
        _ = try controls.gate(record(.lanProbeLANControl, .probeControlPassed))
        #expect(controls.passed[.lan] == true)
        _ = try controls.gate(record(.lanProbeLANControl, .probeEgressLeak))
        #expect(controls.passed[.lan] == false)
    }

    @Test("the batch-level controls make a later split case's receipts inconclusive for a path whose control did not pass")
    func batchControls() throws {
        let build = try NetworkSpikeBuild("25A100")
        func record(_ caseID: NetworkSpikeCase, _ observation: NetworkSpikeObservation, _ disposition: NetworkSpikeDisposition = .observed,
                    method: NetworkSpikeMethod = .insideProbe) throws -> NetworkSpikeRecord {
            try .init(caseID: caseID, method: method, confidence: .measured, disposition: disposition, observation: observation,
                      macOSBuild: build, elapsedMilliseconds: 0, capture: .init(), variant: .afterCollision)
        }
        var controls = NetworkSpikeLANProbeControls()
        // Before any control: both paths' receipts are inconclusive; sends and 7b records pass through.
        #expect(try controls.gate(record(.lanSplitTunnelFirst, .deliveredTunnel)).disposition == .inconclusive)
        #expect(try controls.gate(record(.lanSplitTunnelFirst, .probeSent)).disposition == .observed)
        #expect(try controls.gate(record(.lanEqualTunnelFirst, .lanSelected, method: .fakeLAN)).disposition == .observed)
        _ = try controls.gate(record(.lanProbeTunnelControl, .probeControlPassed, method: .fakeLAN))
        _ = try controls.gate(record(.lanProbeLANControl, .probeControlFailed, method: .fakeLAN))
        #expect(controls.passed == [.tunnel: true, .lan: false])
        let kept = try controls.gate(record(.lanSplitAssignFirst, .deliveryNotObservedTunnel))
        #expect(kept.disposition == .observed && kept.observation == .deliveryNotObservedTunnel && kept.method == .insideProbe)
        for observation in [NetworkSpikeObservation.lanARPObserved, .deliveredLAN, .deliveryNotObservedLAN] {
            #expect(try controls.gate(record(.lanSplitAssignFirst, observation)).disposition == .inconclusive)
        }
        // The control cases' own receipts are left to their verdict; an inconclusive verdict does not pass.
        #expect(try controls.gate(record(.lanProbeLANControl, .deliveryNotObservedLAN)).disposition == .observed)
        _ = try controls.gate(record(.lanProbeTunnelControl, .probeControlPassed, .inconclusive, method: .fakeLAN))
        #expect(controls.passed[.tunnel] == false)
    }

    @Test("a probe context validates targets, sends, receipts, flags and errnos, and split rows carry the upper half and probe hosts")
    func probeContext() throws {
        let lan = try #require(NetworkSpikeLANContext.Source(kind: .lan, errnoCode: nil))
        func probe(_ host: NetworkSpikeLANProbe.Host, octet: UInt8? = nil, send: NetworkSpikeObservation = .probeSent,
                   receipt: NetworkSpikeObservation? = .deliveredTunnel, disposition: NetworkSpikeDisposition = .observed,
                   errno code: Int32? = nil, flags: Bool? = false) -> NetworkSpikeLANContext.Probe? {
            .init(host: host, target: target(octet ?? (host == .inside ? 40 : 168)), preSend: selected, warm: false, send: send,
                  receipt: receipt, receiptDisposition: receipt == nil ? nil : disposition,
                  tunnelReceipt: receipt == nil ? nil : flags, arpRequest: receipt == nil ? nil : flags, lanDatagram: receipt == nil ? nil : flags,
                  sendErrno: code, watchedInterfaces: 20, inventoryStable: true, capturesIntact: true, leaks: 0)
        }
        let inside = try #require(probe(.inside)), outside = try #require(probe(.outside, receipt: .deliveryNotObservedLAN))
        let sample = try #require(NetworkSpikeLANContext.Collision(scheduledMilliseconds: 0, measuredMilliseconds: 3, routeStatus: 0,
            outsideUnscoped: selected, outsideScoped: missing, source: lan, outsideSource: lan, probes: [inside, outside], upperRouteStatus: EEXIST,
            fixedHostRows: [.inside]))
        let rows = [NetworkSpikeLANContext.Row(host: false, interface: .tunnel, flags: "UCS1", prefixLength: 25, upperHalf: true),
                    .init(host: true, interface: .lan, flags: "UHLWI", probeHost: .inside)]
        for window in [NetworkSpikeVariant.afterLowerWithdrawal, .afterUpperWithdrawal] {
            let context = try #require(NetworkSpikeLANContext(variant: window, addressStatus: nil, removalStatus: nil, lanState: nil, peerState: nil,
                matchingRows: 2, rows: rows, unscoped: selected, scoped: missing, collision: sample))
            #expect(try JSONDecoder().decode(NetworkSpikeLANContext.self, from: JSONEncoder().encode(context)) == context)
        }
        #expect(probe(.inside, send: .probeEgressLeak) == nil && probe(.inside, receipt: .probeSent) == nil)
        #expect(probe(.inside, octet: 168) == nil && probe(.outside, octet: 79) == nil)
        #expect(probe(.inside, send: .deliverySendFailed, receipt: nil) == nil && probe(.inside, send: .deliverySendFailed, receipt: nil, errno: EHOSTDOWN) != nil)
        #expect(probe(.inside, send: .probeSkippedCaptureNotIntact, receipt: nil) != nil && probe(.inside, send: .probeSkippedNotFixture) == nil)
        #expect(probe(.inside, errno: EHOSTDOWN) == nil && probe(.inside, flags: nil) == nil)
        // Conflicting evidence is kept, and only ever inconclusive.
        #expect(probe(.inside, receipt: .deliveryConflicting, disposition: .inconclusive, flags: true) != nil)
        #expect(probe(.inside, receipt: .deliveryConflicting, disposition: .observed, flags: true) == nil)
        #expect(NetworkSpikeLANContext.Collision(scheduledMilliseconds: 0, measuredMilliseconds: 3, routeStatus: 0, outsideUnscoped: selected,
            outsideScoped: missing, source: lan, outsideSource: lan, probes: [outside, inside]) == nil)
        #expect(NetworkSpikeLANContext.Collision(scheduledMilliseconds: 0, measuredMilliseconds: 3, routeStatus: 0, outsideUnscoped: selected,
            outsideScoped: missing, source: lan, outsideSource: lan, upperRouteStatus: 107) == nil)
        #expect(NetworkSpikeLANContext.Collision(scheduledMilliseconds: 0, measuredMilliseconds: 3, routeStatus: 0, outsideUnscoped: selected,
            outsideScoped: missing, source: lan, outsideSource: lan, fixedHostRows: [.inside, .inside]) == nil)
        // An upper-half marker needs a /25 network row; a probe host needs a host row.
        for bad in [NetworkSpikeLANContext.Row(host: false, interface: .lan, flags: "UCS", prefixLength: 24, upperHalf: true),
                    .init(host: false, interface: .lan, flags: "UCS", prefixLength: 25, upperHalf: false),
                    .init(host: false, interface: .lan, flags: "UCS", prefixLength: 24, probeHost: .outside)] {
            #expect(NetworkSpikeLANContext(variant: .afterCollision, addressStatus: nil, removalStatus: nil, lanState: nil, peerState: nil,
                matchingRows: 1, rows: [bad], unscoped: selected, scoped: missing, collision: sample) == nil)
        }
        let summary = try #require(NetworkSpikeLANContext.summarize(header + """
            192.0.2/25         link#30            UCS1               utun800
            192.0.2.128/25     link#30            UCS1               utun800
            192.0.2/24         link#31            UCS                feth4096
            192.0.2.30         link#31            UHLWI              feth4096
            192.0.2.130        link#31            UHLWI              feth4096
            192.0.2.41/32      link#30            UHW3I              utun800
            """, tunnel: "utun800", lan: "feth4096", peer: "feth4097"))
        #expect(summary.connected && summary.rows.map(\.upperHalf) == [nil, true, nil, nil, nil, nil])
        #expect(summary.rows.map(\.probeHost) == [nil, nil, nil, .inside, .outside, nil])
        // Host entries are read from the whole dump, on any interface.
        #expect(summary.hostOctets == [30, 130, 41])
    }
}

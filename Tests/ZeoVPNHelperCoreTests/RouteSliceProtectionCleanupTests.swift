import Darwin
import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Guarded protection-route removal (route slice S5b-1). Values are synthetic
// documentation addresses.

private typealias Route = LeaseJournalSnapshot.ProtectionRoute

private func route(_ destination: String = "203.0.113.9/32", phase: Route.Phase = .applied, scoped: Bool = true,
                   interface: UInt32 = 4) -> Route {
    Route(destination: destination, gatewayKind: .address, gateway: "192.0.2.1", gatewayIndex: nil, gatewayScope: 0,
          interfaceIndex: interface, scoped: scoped, phase: phase)
}

private func linkRoute(_ destination: String = "198.51.100.9/32", phase: Route.Phase = .applied) -> Route {
    Route(destination: destination, gatewayKind: .link, gateway: nil, gatewayIndex: 9, gatewayScope: 0,
          interfaceIndex: 9, scoped: false, phase: phase)
}

private func installed(_ routes: [Route]) throws -> RouteTableDouble {
    let table = RouteTableDouble()
    for route in routes { try table.add(try #require(route.request)) }
    return table
}

/// Records every commit with the number of table operations before it.
private final class Journal: @unchecked Sendable {
    var commits: [(routes: [Route], operationsBefore: Int)] = []
    var failAt: Int?
    let table: RouteTableDouble
    init(_ table: RouteTableDouble) { self.table = table }
    func persist(_ routes: [Route]) -> Bool {
        if commits.count == failAt { return false }
        commits.append((routes, table.operations.count))
        return true
    }
}

private func run(_ routes: [Route], _ table: RouteTableDouble, failAt: Int? = nil) -> (ProtectionCleanup.Outcome, Journal) {
    let journal = Journal(table)
    journal.failAt = failAt
    return (ProtectionCleanup.run(routes, table: table, persist: journal.persist), journal)
}

@Suite("Route slice: guarded protection-route cleanup")
struct RouteSliceProtectionCleanupTests {
    @Test("an applied matching route is journaled removing, re-observed, deleted, verified absent, then pruned")
    func appliedRemoval() throws {
        let protected = route()
        let table = try installed([protected])
        let (outcome, journal) = run([protected], table)
        #expect(outcome.isClean && outcome.holds.isEmpty && table.rows.isEmpty)
        #expect(journal.commits.map { $0.routes.map(\.phase) } == [[.removing], []])
        let request = try #require(protected.request)
        // add, then: dump, commit removing, dump, delete, dump, commit pruned.
        #expect(Array(table.operations.dropFirst()) == [.routes, .routes, .delete(request), .routes])
        #expect(journal.commits[0].operationsBefore == 2 && journal.commits[1].operationsBefore == 5)
    }

    @Test("an absent route is pruned in every phase without a kernel write", arguments: [LeaseJournalSnapshot.ProtectionRoute.Phase.intent, .applied, .removing])
    func absentPruned(phase: LeaseJournalSnapshot.ProtectionRoute.Phase) {
        let table = RouteTableDouble()
        let (outcome, journal) = run([route(phase: phase)], table)
        #expect(outcome.isClean && journal.commits.map(\.routes) == [[]])
        #expect(table.operations == [.routes])
    }

    @Test("a crash after the add or the delete leaves an ambiguous record that is held while anything is at its key",
          arguments: [LeaseJournalSnapshot.ProtectionRoute.Phase.intent, .removing])
    func ambiguousHeld(phase: LeaseJournalSnapshot.ProtectionRoute.Phase) throws {
        // A matching route may be the helper's own or a replacement.
        let table = try installed([route()])
        let (outcome, journal) = run([route(phase: phase)], table)
        #expect(outcome.remaining == [route(phase: phase)] && outcome.holds == [route().key: .ambiguous])
        #expect(journal.commits.isEmpty && table.rows.count == 1)
        #expect(!table.operations.contains { if case .delete = $0 { true } else { false } })
    }

    @Test("an applied record whose key holds another route is held, never deleted")
    func foreignHeld() throws {
        let foreign = Route(destination: "203.0.113.9/32", gatewayKind: .address, gateway: "192.0.2.254", gatewayIndex: nil,
                            gatewayScope: 0, interfaceIndex: 4, scoped: true, phase: .applied)
        let table = try installed([foreign])
        let (outcome, journal) = run([route()], table)
        #expect(outcome.holds == [route().key: .foreign] && journal.commits.isEmpty && table.rows.count == 1)
    }

    @Test("flags, interface and duplicate rows at the key decide matching; other keys and covering routes do not count")
    func matcher() throws {
        let request = try #require(route().request)
        let own = RouteTableDouble.row(for: request)
        #expect(ProtectionRouteMatcher.observe(request, in: [own]) == .matching)
        for extra in [RTF_REJECT, RTF_BLACKHOLE, RTF_DYNAMIC, RTF_MODIFIED, RTF_LOCAL, RTF_WASCLONED, RTF_CLONING, RTF_PRCLONING] {
            let changed = KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: own.interfaceIndex, flags: own.flags | UInt32(extra))
            #expect(ProtectionRouteMatcher.observe(request, in: [changed]) == .foreign)
        }
        let unmarked = KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: own.interfaceIndex, flags: own.flags & ~UInt32(RTF_PROTO1))
        #expect(ProtectionRouteMatcher.observe(request, in: [unmarked]) == .foreign)
        #expect(ProtectionRouteMatcher.observe(request, in: [own, own]) == .foreign)
        // The same prefix in another scope, unscoped, or a covering route is a different key.
        let otherScope = KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: 5, flags: own.flags)
        let unscoped = KernelRoute(prefix: own.prefix, gateway: own.gateway, interfaceIndex: 4, flags: own.flags & ~UInt32(RTF_IFSCOPE))
        let covering = KernelRoute(prefix: try #require(IPPrefix(rawValue: "203.0.113.0/24")), gateway: own.gateway,
                                   interfaceIndex: 4, flags: own.flags & ~UInt32(RTF_HOST))
        #expect(ProtectionRouteMatcher.observe(request, in: [otherScope, unscoped, covering]) == .absent)
        let link = try #require(linkRoute().request)
        #expect(ProtectionRouteMatcher.observe(link, in: [RouteTableDouble.row(for: link)]) == .matching)
        let otherLink = KernelRoute(prefix: link.prefix, gateway: .link(index: 10), interfaceIndex: 9, flags: RouteTableDouble.row(for: link).flags)
        #expect(ProtectionRouteMatcher.observe(link, in: [otherLink]) == .foreign)
    }

    @Test("an unreadable dump holds the route and writes nothing")
    func unreadableDump() throws {
        let table = try installed([route()])
        table.failures[.routes] = .malformed
        let (outcome, journal) = run([route()], table)
        #expect(outcome.holds == [route().key: .unobservable] && journal.commits.isEmpty && table.rows.count == 1)
    }

    @Test("a refused delete holds the route as removing; ESRCH defers to the post-delete dump")
    func deleteErrors() throws {
        let protected = route()
        let request = try #require(protected.request)
        let refused = try installed([protected])
        refused.failures[.delete(request)] = .unavailable(errno: EPERM)
        let (held, _) = run([protected], refused)
        #expect(held.remaining.map(\.phase) == [.removing] && held.holds == [protected.key: .notRemoved])
        // ESRCH with the route still present after it: not removed.
        let racing = try installed([protected])
        racing.failures[.delete(request)] = .notFound
        let (raced, _) = run([protected], racing)
        #expect(raced.holds == [protected.key: .notRemoved] && raced.remaining.map(\.phase) == [.removing])
    }

    @Test("a failed commit returns the last committed list and stops further kernel writes", arguments: [0, 1])
    func commitFailure(failAt: Int) throws {
        let first = route(), second = route("203.0.113.10/32")
        let table = try installed([first, second])
        let (outcome, journal) = run([first, second], table, failAt: failAt)
        let expected: [Route] = failAt == 0 ? [first, second] : [{ var r = first; r.phase = .removing; return r }(), second]
        #expect(outcome.remaining == expected && journal.commits.count == failAt)
        #expect(outcome.holds[first.key] == .notPersisted && outcome.holds[second.key] == .notAttempted)
        let deletes = table.operations.filter { if case .delete = $0 { true } else { false } }
        #expect(deletes.count == (failAt == 0 ? 0 : 1))
    }

    @Test("routes are cleaned independently; held ones stay and the rest are pruned")
    func mixed() throws {
        let gone = route("203.0.113.11/32", phase: .intent), owned = route(), ambiguous = route("203.0.113.12/32", phase: .removing)
        let table = try installed([owned, ambiguous])
        let (outcome, journal) = run([gone, owned, ambiguous], table)
        #expect(outcome.remaining == [ambiguous] && outcome.holds == [ambiguous.key: .ambiguous])
        #expect(journal.commits.last?.routes == [ambiguous] && table.rows.count == 1)
    }

    @Test("a list the journal would refuse is held whole before any kernel call")
    func invalidLists() throws {
        let table = try installed([route()])
        let notHost = route("203.0.113.0/24")
        let duplicate = [route(), route()]
        let tooMany = (1...17).map { route("203.0.113.\($0)/32") }
        var mixedGateway = route(); mixedGateway.gatewayIndex = 4
        for list in [[notHost], duplicate, tooMany, [mixedGateway]] {
            let (outcome, journal) = run(list, table)
            #expect(outcome.remaining == list && Set(outcome.holds.values) == [.invalid] && journal.commits.isEmpty)
        }
        #expect(table.operations.count == 1)
    }

    @Test("an operational error on one route stops the run before any write to the next", arguments: ["dump", "delete", "after"])
    func operationalErrorStops(failure: String) throws {
        let first = route(), second = route("203.0.113.10/32")
        let table = try installed([first, second])
        let request = try #require(first.request)
        let journal = Journal(table)
        var dumps = 0
        let failing = FailingTable(table) { operation in
            switch (failure, operation) {
            case ("dump", .routes): return .malformed
            case ("delete", .delete(request)): return .unavailable(errno: EPERM)
            case ("after", .routes):
                dumps += 1
                return dumps == 3 ? .malformed : nil
            default: return nil
            }
        }
        let outcome = ProtectionCleanup.run([first, second], table: failing, persist: journal.persist)
        #expect(outcome.remaining.map(\.key) == [first.key, second.key])
        #expect(outcome.holds[second.key] == .notAttempted)
        #expect(outcome.holds[first.key] == (failure == "delete" ? .notRemoved : .unobservable))
        #expect(table.rows.count == (failure == "after" ? 1 : 2))
        // Nothing touched the second route, in the journal or the kernel.
        #expect(journal.commits.allSatisfy { $0.routes.last == second })
        #expect(!table.operations.contains(.delete(try #require(second.request))))
    }

    @Test("a replacement installed after removing is committed is caught by the recheck and never deleted")
    func replacementBeforeDelete() throws {
        let protected = route()
        let request = try #require(protected.request)
        let table = try installed([protected])
        let replacement = RouteRequest(prefix: request.prefix, gateway: .address(try #require(IPAddressLiteral(rawValue: "192.0.2.254"))),
                                       interfaceIndex: 4, scoped: true)
        let outcome = ProtectionCleanup.run([protected], table: table) { routes in
            if routes.first?.phase == .removing {
                try? table.delete(request)
                try? table.add(replacement)
            }
            return true
        }
        #expect(outcome.remaining.map(\.phase) == [.removing] && outcome.holds == [protected.key: .unobservable])
        #expect(table.rows == [RouteTableDouble.row(for: replacement)])
        #expect(table.operations.filter { $0 == .delete(request) }.count == 1)  // only the test's own swap
    }

    @Test("the coordinator refuses to clear an engine that still holds protection routes")
    func ledgerRefusesClear() async throws {
        let fixture = try EngineFixture()
        let lease = try fixture.lease(profileA, 1)
        let intent = EngineIntent(leaseID: lease.leaseID, attemptID: attempt(1), interfaceUnit: 256, uid: 34_000, gid: 34_000)
        #expect(fixture.coordinator.reserveEngine(intent) == .reserved)
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(2), routes: [route()]))
        // An invalid list is refused without changing state, in every build.
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [route(), route()]))
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [route("203.0.113.0/24")]))
        #if ZEOVPN_ROUTE_SLICE
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [route()]))
        #expect(!fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attempt(1), quarantining: nil))
        #expect(fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: []))
        #else
        // Other builds cannot journal network state: the write is refused and nothing changes.
        #expect(!fixture.coordinator.updateProtectionRoutes(leaseID: lease.leaseID, attemptID: attempt(1), routes: [route()]))
        #endif
        #expect(fixture.coordinator.clearEngine(leaseID: lease.leaseID, attemptID: attempt(1), quarantining: nil))
    }
}

/// Wraps a table and fails chosen operations; everything else passes through.
private final class FailingTable: RouteTable, @unchecked Sendable {
    let base: RouteTableDouble
    let failure: (RouteTableDouble.Operation) -> RouteTableError?
    init(_ base: RouteTableDouble, failure: @escaping (RouteTableDouble.Operation) -> RouteTableError?) {
        self.base = base; self.failure = failure
    }
    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
        if let error = failure(.routes) { throw error }
        return try base.routes(of: family)
    }
    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? { try base.get(prefix, scope: scope) }
    func add(_ request: RouteRequest) throws { try base.add(request) }
    func change(_ request: RouteRequest) throws { try base.change(request) }
    func delete(_ request: RouteRequest) throws {
        if let error = failure(.delete(request)) { throw error }
        try base.delete(request)
    }
}

// M2 step 4: a `changing` record (a re-point that did not finish) names
// both identities the helper wrote at its key; the cleanup runs only once
// every covering tunnel route is gone (the callers' barrier).

/// The re-point of `route(scoped: false)` (via 192.0.2.1 on interface 4) to
/// 192.0.2.254 on interface 5, as journaled before the change.
private func changing(_ destination: String = "203.0.113.9/32") -> (record: Route, previous: RouteRequest, target: RouteRequest) {
    let current = route(destination, scoped: false)
    let target = Route(destination: destination, gatewayKind: .address, gateway: "192.0.2.254", gatewayIndex: nil, gatewayScope: 0,
                       interfaceIndex: 5, scoped: false, phase: .intent)
    let record = target.changing(from: current)
    return (record, current.request!, target.request!)
}

@Suite("Route slice: guarded cleanup of a changing record")
struct RouteSliceChangingCleanupTests {
    @Test("an empty key prunes the record with no kernel write")
    func absentPruned() throws {
        let (record, _, _) = changing()
        let table = RouteTableDouble()
        let (outcome, journal) = run([record], table)
        #expect(outcome.isClean && journal.commits.map(\.routes) == [[]])
        #expect(table.operations == [.routes])
    }

    @Test("exactly one row matching either identity is journaled removing as that identity, deleted, verified absent and pruned",
          arguments: [false, true])
    func eitherIdentityDeleted(targetWritten: Bool) throws {
        let (record, previous, target) = changing()
        let standing = targetWritten ? target : previous
        let table = RouteTableDouble()
        try table.add(standing)
        let (outcome, journal) = run([record], table)
        #expect(outcome.isClean && table.rows.isEmpty)
        #expect(journal.commits.map { $0.routes.map(\.phase) } == [[.removing], []])
        // The removing record names only the identity that stood, with no previous member.
        let removing = try #require(journal.commits.first?.routes.first)
        #expect(removing.request == standing && !removing.hasPreviousMembers)
        #expect(table.operations.filter { if case .delete = $0 { true } else { false } } == [.delete(standing)])
    }

    @Test("a conflicting, duplicated or foreign-looking row is held and nothing is deleted",
          arguments: ["conflicting", "duplicated", "unmarked"])
    func ambiguousHeld(kind: String) throws {
        let (record, previous, target) = changing()
        let rows: [KernelRoute]
        switch kind {
        case "conflicting":
            let other = RouteRequest(prefix: previous.prefix, gateway: .address(IPAddressLiteral(rawValue: "192.0.2.77")!), interfaceIndex: 4,
                                     scoped: false)
            rows = [RouteTableDouble.row(for: other)]
        case "duplicated":
            rows = [RouteTableDouble.row(for: previous), RouteTableDouble.row(for: target)]
        default:
            // The target's next hop without the helper's marker.
            let row = RouteTableDouble.row(for: target)
            rows = [KernelRoute(prefix: row.prefix, gateway: row.gateway, interfaceIndex: row.interfaceIndex, flags: row.flags & ~UInt32(RTF_PROTO1))]
        }
        let table = RouteTableDouble(rows: rows)
        let (outcome, journal) = run([record], table)
        #expect(outcome.remaining == [record] && outcome.holds == [record.key: .foreign])
        #expect(journal.commits.isEmpty && table.rows == rows)
        #expect(table.operations == [.routes])
    }

    @Test("an unreadable dump stops the run with the record kept")
    func unreadableKept() throws {
        let (record, previous, _) = changing()
        let table = RouteTableDouble()
        try table.add(previous)
        table.failures[.routes] = .malformed
        let (outcome, journal) = run([record], table)
        #expect(outcome.remaining == [record] && outcome.holds == [record.key: .unobservable])
        #expect(journal.commits.isEmpty && table.rows.count == 1)
    }

    @Test("an invalid changing record (a gateway kind change) is held as invalid before any kernel call")
    func kindChangeInvalid() throws {
        var (record, previous, _) = changing()
        record.previousGatewayKind = .link
        record.previousGateway = nil
        record.previousGatewayIndex = 4
        let table = RouteTableDouble()
        try table.add(previous)
        let (outcome, _) = run([record], table)
        #expect(outcome.holds == [record.key: .invalid] && table.operations.count == 1)
    }
}

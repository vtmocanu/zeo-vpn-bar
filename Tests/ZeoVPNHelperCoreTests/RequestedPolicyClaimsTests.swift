import PrivilegedIPC
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

@Suite("Helper: provisional requested policy claims")
struct RequestedPolicyClaimsTests {
    @Test
    func earliestLeaseWinsIdenticalRequestsAndLaterLeaseTakesOver() throws {
        let first = try request(1, routes: ["198.51.100.0/24"], domains: ["work.test"])
        let second = try request(2, routes: ["198.51.100.0/24", "192.0.2.0/24"], domains: ["work.test", "other.test"])
        let result = try resolve([first, second])
        #expect(result.selections[0].routes == first.routes)
        #expect(result.selections[0].domains == first.domains)
        #expect(result.selections[1].routes == [try prefix("192.0.2.0/24")])
        #expect(result.selections[1].routeConflicts == [.init(prefix: try prefix("198.51.100.0/24"), earlierLease: first.leaseID)])
        #expect(result.selections[1].domainSkips == [.init(domain: try domain("work.test"), reason: .ownedByOtherProfile(first.leaseID))])
        let takeover = try resolve([second])
        #expect(takeover.selections[0].routes == second.routes)
        #expect(takeover.selections[0].domains == second.domains)
        #expect(takeover.selections[0].routeConflicts.isEmpty && takeover.selections[0].domainSkips.isEmpty)
        #expect(try resolve([second, first]).selections[0].routes == second.routes)
    }

    @Test
    func nestedRequestsRemainSelectedWithoutClaimingResolverPrecedence() throws {
        let first = try request(1, routes: ["198.51.100.0/24"], domains: ["work.test"])
        let second = try request(2, routes: ["198.51.100.128/25"], domains: ["nested.work.test", "notwork.test"])
        let result = try resolve([first, second])
        #expect(result.selections[1].routes == second.routes)
        #expect(result.selections[1].domains == second.domains)
        #expect(result.nested == [
            .route(first.leaseID, first.routes[0], second.leaseID, second.routes[0]),
            .domain(first.leaseID, first.domains[0], second.leaseID, second.domains[0]),
        ])
        #expect(result.selections[1].routeConflicts.isEmpty && result.selections[1].domainSkips.isEmpty)
    }

    @Test
    func releaseRecomputationDoesNotChangeEarlierSelections() throws {
        let requests = try (1...3).map { index in
            try request(index, routes: ["198.51.100.0/24", "192.0.2.\(index)/32"], domains: ["shared.test", "lease\(index).test"])
        }
        let baseline = try resolve(requests)
        for removed in requests.indices {
            var remaining = requests
            remaining.remove(at: removed)
            let result = try resolve(remaining)
            #expect(Array(result.selections.prefix(removed)) == Array(baseline.selections.prefix(removed)))
            #expect(result.selections.map(\.leaseID) == remaining.map(\.leaseID))
            let first = try #require(result.selections.first)
            #expect(first.routes.contains(try prefix("198.51.100.0/24")))
            #expect(first.domains.contains(try domain("shared.test")))
        }
        #expect(try resolve(requests) == baseline)
    }

    @Test
    func duplicateValuesDoNotConflictWithTheirOwnLease() throws {
        let first = try request(1, routes: ["192.0.2.0/24", "192.0.2.0/24"], domains: ["work.test", "work.test"])
        let result = try resolve([first])
        #expect(result.selections[0].routes == [first.routes[0]])
        #expect(result.selections[0].domains == [first.domains[0]])
        #expect(result.selections[0].routeConflicts.isEmpty && result.selections[0].domainSkips.isEmpty)
    }

    @Test(arguments: [
        ("work", RequestedPolicyClaims.DomainReason.requiresVPNWideDNS),
        ("local", .specialPurpose), ("host.local", .specialPurpose),
        ("deep.host.local", .specialPurpose), ("localhost", .specialPurpose),
        ("host.localhost", .specialPurpose), ("deep.host.localhost", .specialPurpose),
        ("home.arpa", .specialPurpose), ("printer.home.arpa", .specialPurpose), ("deep.printer.home.arpa", .specialPurpose),
        ("arpa", .specialPurpose), ("in-addr.arpa", .specialPurpose), ("ip6.arpa", .specialPurpose),
    ])
    func specialDomainsAreNotRequestedClaims(name: String, reason: RequestedPolicyClaims.DomainReason) throws {
        let result = try resolve([request(1, domains: [name])])
        #expect(result.selections[0].domains.isEmpty)
        #expect(result.selections[0].domainSkips == [.init(domain: try domain(name), reason: reason)])
    }

    @Test
    func deeperReverseZonesAndNonLocalSuffixesRemainRequests() throws {
        let names = ["2.0.192.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa", "nothome.arpa", "home.arpa.test", "local.test", "notlocal.test", "localhost.test", "notlocalhost.test"]
        let input = try request(1, domains: names)
        let result = try resolve([input])
        #expect(result.selections[0].domains == input.domains)
        #expect(result.selections[0].domainSkips.isEmpty)
    }

    @Test
    func domainLimitSkipsExcessWithoutReservingIt() throws {
        let names = (0..<65).map { "d\($0).example.test" }
        let first = try request(1, domains: names)
        let second = try request(2, domains: [names[64]])
        let result = try resolve([first, second])
        #expect(result.selections[0].domains == Array(first.domains.prefix(64)))
        #expect(result.selections[0].domainSkips == [.init(domain: first.domains[64], reason: .tooMany)])
        #expect(result.selections[1].domains == second.domains)
        #expect(result.selections[1].domainSkips.isEmpty)
    }

    @Test
    func ownershipConflictsAndSpecialsDoNotConsumeDomainCapacity() throws {
        let first = try request(1, domains: ["shared.test"])
        let names = ["local", "shared.test"] + (0..<64).map { "b\($0).example.test" }
        let second = try request(2, domains: names)
        let result = try resolve([first, second])
        #expect(result.selections[1].domains == Array(second.domains.dropFirst(2)))
        #expect(result.selections[1].domainSkips == [
            .init(domain: second.domains[0], reason: .specialPurpose),
            .init(domain: second.domains[1], reason: .ownedByOtherProfile(first.leaseID)),
        ])
    }

    @Test
    func searchDomainsAreExplicitAndCountsAreNeverTruncated() throws {
        let search = (0..<8).map { "s\($0).example.test" }
        let first = try request(1, domains: ["match.test"], search: search)
        let result = try resolve([first, request(2, domains: ["another.test"])])
        #expect(result.selections[0].searchDomains == first.searchDomains)
        #expect(result.selections[0].domains == first.domains)
        #expect(result.selections[1].searchDomains.isEmpty)
        let tooMany = try request(1, search: search + ["extra.test"])
        let failed = try RequestedPolicyClaims.resolve([tooMany], operationLimit: 100)
        #expect(failed.selections.isEmpty)
        #expect(failed.failure == .init(leaseID: tooMany.leaseID, requestIndex: 0, reason: .tooManySearchDomains))
        let duplicates = try request(1, search: [String](repeating: "same.test", count: 9))
        #expect(try RequestedPolicyClaims.resolve([duplicates], operationLimit: 100).failure?.reason == .tooManySearchDomains)
    }

    @Test
    func exactOperationBoundsCoverRowsValuesAndRelationships() throws {
        #expect(try resolve([], limit: 0) == .init(selections: [], nested: []))
        #expect(throws: RequestedPolicyClaims.Failure.invalidOperationLimit) { try resolve([], limit: -1) }
        let first = try request(1, routes: ["198.51.100.0/24"], domains: ["work.test"])
        let second = try request(2, routes: ["198.51.100.128/25"], domains: ["nested.work.test"])
        // Six raw row/values + two relationship checks + two info records.
        #expect(try resolve([first, second], limit: 10).nested.count == 2)
        #expect(try RequestedPolicyClaims.resolve([first, second], operationLimit: 9).failure?.reason == .operationLimitExceeded)
        #expect(throws: RequestedPolicyClaims.Failure.duplicateLease) { try resolve([first, first]) }
        let manyFirst = try request(1, routes: (0..<32).map { "192.0.2.\($0)/32" })
        let manySecond = try request(2, routes: (0..<32).map { "198.51.100.\($0)/32" })
        // 2 lease rows + 64 raw routes + 32*32 comparison operations.
        #expect(try resolve([manyFirst, manySecond], limit: 1_090).nested.isEmpty)
        #expect(try RequestedPolicyClaims.resolve([manyFirst, manySecond], operationLimit: 1_089).failure?.reason == .operationLimitExceeded)
    }

    @Test
    func laterInvalidSearchPreservesEarlierSelectionsAndStops() throws {
        let first = try request(1, routes: ["192.0.2.0/24"], domains: ["first.test"])
        let bad = try request(2, routes: ["198.51.100.0/24"], search: [String](repeating: "same.test", count: 9))
        let later = try request(3, domains: ["later.test"])
        let baseline = try resolve([first])
        let result = try RequestedPolicyClaims.resolve([first, bad, later], operationLimit: 100)
        #expect(result.selections == baseline.selections)
        #expect(result.nested == baseline.nested)
        #expect(result.failure == .init(leaseID: bad.leaseID, requestIndex: 1, reason: .tooManySearchDomains))
        #expect(result.notEvaluatedFrom == 2)
    }

    @Test
    func laterBudgetFailureDiscardsPartialClaimsAndInformation() throws {
        let first = try request(1, routes: ["198.51.100.0/24"], domains: ["work.test"])
        let bad = try request(2, routes: ["198.51.100.128/25"], domains: ["nested.work.test"])
        let later = try request(3, domains: ["later.test"])
        let baseline = try resolve([first])
        // At 9 operations the second route/info is staged, then the domain
        // relationship cannot publish its info. No part of lease 2 may escape.
        let result = try RequestedPolicyClaims.resolve([first, bad, later], operationLimit: 9)
        #expect(result.selections == baseline.selections)
        #expect(result.nested == baseline.nested)
        #expect(result.failure == .init(leaseID: bad.leaseID, requestIndex: 1, reason: .operationLimitExceeded))
        #expect(result.notEvaluatedFrom == 2)
    }

    @Test
    func firstFailureLeavesLaterInputExplicitlyUnevaluated() throws {
        let first = try request(1, domains: ["work.test"])
        // The duplicate would be a caller error if evaluated, but the zero
        // budget stops at row 0; no unbounded look-ahead validation is claimed.
        let result = try RequestedPolicyClaims.resolve([first, first], operationLimit: 0)
        #expect(result.selections.isEmpty && result.nested.isEmpty)
        #expect(result.failure == .init(leaseID: first.leaseID, requestIndex: 0, reason: .operationLimitExceeded))
        #expect(result.notEvaluatedFrom == 1)
    }

    @Test
    func meteredEntryPreservesResultsAndReportsTheSharedRemainder() throws {
        let input = try request(1, routes: ["192.0.2.0/24"], domains: ["work.test"])
        let metered = try RequestedPolicyClaims.resolveMetered([input], operationLimit: 100)
        #expect(metered.result == (try RequestedPolicyClaims.resolve([input], operationLimit: 100)))
        #expect(metered.remainingOperations == 97)
        let failed = try RequestedPolicyClaims.resolveMetered([input], operationLimit: 2)
        #expect(failed.result.failure?.reason == .operationLimitExceeded)
        #expect(failed.remainingOperations <= 2)
    }

    private func resolve(_ requests: [RequestedPolicyClaims.Request], limit: Int = 100_000) throws -> RequestedPolicyClaims.Result {
        let result = try RequestedPolicyClaims.resolve(requests, operationLimit: limit)
        #expect(result.failure == nil && result.notEvaluatedFrom == nil)
        return result
    }

    private func request(_ number: Int, routes: [String] = [], domains: [String] = [], search: [String] = []) throws -> RequestedPolicyClaims.Request {
        let id = try #require(LeaseID(rawValue: "00000000-0000-0000-0000-" + String(repeating: "0", count: 11) + String(number)))
        return .init(leaseID: id, routes: try routes.map(prefix), domains: try domains.map(domain), searchDomains: try search.map(domain))
    }

    private func prefix(_ text: String) throws -> IPPrefix { try #require(IPPrefix(rawValue: text)) }
    private func domain(_ text: String) throws -> DNSDomain { try #require(DNSDomain(rawValue: text)) }
}

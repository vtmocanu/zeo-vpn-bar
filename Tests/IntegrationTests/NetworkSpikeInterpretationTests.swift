import Foundation
import Darwin
import PrivilegedLaneProtocol
import Testing

struct NetworkSpikeInterpretationTests {
    @Test("a visible control cannot turn an invisible failed query into routing evidence")
    func blindCapture() {
        for outcome in [NetworkSpikeLookupOutcome.noSuchHost, .temporaryFailure, .serverFailure, .negativeAnswer, .noAnswer, .otherFailure, .deadline] {
            #expect(NetworkSpikeInterpretation.disposition(outcome: outcome, receipts: 0, matched: 0,
                prerequisites: true, captureCovered: true, requiresCoverage: true) == .inconclusive)
        }
        #expect(NetworkSpikeInterpretation.disposition(outcome: .firstAnswer, receipts: 1, matched: 0,
            prerequisites: true, captureCovered: false, requiresCoverage: true) == .inconclusive)
        #expect(NetworkSpikeInterpretation.disposition(outcome: .serverFailure, receipts: 1, matched: 0,
            prerequisites: true, captureCovered: true, requiresCoverage: true) == .observed)
        #expect(NetworkSpikeInterpretation.disposition(outcome: .noSuchHost, receipts: 0, matched: 1,
            prerequisites: true, captureCovered: true, requiresCoverage: true) == .observed)
    }
    @Test("specificity opposes order and tie reversal changes only supplemental match order")
    func unconfoundedSelection() throws {
        let nonce = try NetworkSpikeNonce(hex: "0123456789abcdef")
        let base = try NetworkSpikeDNSConfiguration()
        let nested = try NetworkSpikeSelectionPlan.nested()
        #expect(nested.order > base.order && nested.matchOrder > base.matchOrder)
        #expect(nested.domain(nonce: nonce) == "lab." + base.domain(nonce: nonce))
        var first = try NetworkSpikeSelectionPlan.equal(reversed: false).dictionary(nonce: nonce)
        var reversed = try NetworkSpikeSelectionPlan.equal(reversed: true).dictionary(nonce: nonce)
        #expect((first["SupplementalMatchOrders"] as? [UInt32]) == [10_000])
        #expect((reversed["SupplementalMatchOrders"] as? [UInt32]) == [30_000])
        first.removeValue(forKey: "SupplementalMatchOrders"); reversed.removeValue(forKey: "SupplementalMatchOrders")
        #expect(try JSONSerialization.data(withJSONObject: first, options: .sortedKeys) == JSONSerialization.data(withJSONObject: reversed, options: .sortedKeys))
    }
    @Test("an interface that remains invalidates detach even if its exact route is absent")
    func detach() {
        let live = NetworkSpikeInterpretation.detach(state: .absent, interfaceGone: false)
        #expect(live.0 == .routeObservationUnavailable && live.1 == .inconclusive)
        let gone = NetworkSpikeInterpretation.detach(state: .absent, interfaceGone: true)
        #expect(gone.0 == .routePurged && gone.1 == .observed)
    }
    @Test("interface absence requires ENXIO; lookup errors cannot authorize cleanup")
    func interfaceErrors() {
        #expect(NetworkSpikeInterpretation.interfaceState(index: 0, error: ENXIO, expected: 8) == .absent)
        for error in [Int32(0), EIO, ENOMEM] {
            #expect(NetworkSpikeInterpretation.interfaceState(index: 0, error: error, expected: 8) == .unavailable)
        }
        #expect(NetworkSpikeInterpretation.interfaceState(index: 9, error: 0, expected: 8) == .changed)
    }
    @Test("direct dscacheutil outcomes distinguish empty success and child failure")
    func cacheOutput() {
        #expect(NetworkSpikeInterpretation.dscacheutil(output: Data(), success: true) == .noAnswer)
        #expect(NetworkSpikeInterpretation.dscacheutil(output: Data(), success: false) == .otherFailure)
        #expect(NetworkSpikeInterpretation.dscacheutil(output: Data("ip_address: 198.51.100.80".utf8), success: true) == .firstAnswer)
    }

    @Test("foreign resolver continuation never accepts changed protected state")
    func baselineDifference() throws {
        let a = try NetworkSpikeDigest(String(repeating: "a", count: 64))
        let b = try NetworkSpikeDigest(String(repeating: "b", count: 64))
        let baseline = try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: a)
        let foreign = try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: b)
        #expect(NetworkSpikeInterpretation.baselineDifference(current: foreign, expected: baseline, ownedStateAbsent: true, nonceResolverAbsent: true) == .foreignResolverOnly)
        #expect(NetworkSpikeInterpretation.baselineDifference(current: foreign, expected: baseline, ownedStateAbsent: false, nonceResolverAbsent: true) == .protectedStateChanged)
        #expect(NetworkSpikeInterpretation.baselineDifference(current: foreign, expected: baseline, ownedStateAbsent: true, nonceResolverAbsent: false) == .protectedStateChanged)
        let routeChanged = try NetworkSpikeBaseline(markedRoutes: b, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: b)
        #expect(NetworkSpikeInterpretation.baselineDifference(current: routeChanged, expected: baseline, ownedStateAbsent: true, nonceResolverAbsent: true) == .protectedStateChanged)
    }

    @Test("a fresh classification after the settle deadline can establish restoration without hiding residue")
    func afterSettleDeadline() throws {
        enum WaitFailure: Error, Equatable { case observation }
        for difference in [NetworkSpikeBaselineDifference.unchanged, .foreignResolverOnly, .protectedStateChanged] {
            var classified = false
            let result = try NetworkSpikeInterpretation.baselineAfterSettle(
                wait: { .settleExpired },
                classify: { classified = true; return difference })
            #expect(classified)
            #expect(result == difference)
        }
        var classified = false
        let restored = try NetworkSpikeInterpretation.baselineAfterSettle(
            wait: { .restored }, classify: { classified = true; throw WaitFailure.observation })
        #expect(restored == .unchanged && !classified)
        #expect(throws: WaitFailure.observation) {
            try NetworkSpikeInterpretation.baselineAfterSettle(
                wait: { .settleExpired }, classify: { throw WaitFailure.observation })
        }
    }

    @Test("a baseline observation failure never reaches the post-deadline classifier")
    func observationFailureCannotRestore() {
        enum ObservationFailure: Error, Equatable { case readFailed }
        for difference in [NetworkSpikeBaselineDifference.unchanged, .foreignResolverOnly] {
            var classified = false
            #expect(throws: ObservationFailure.readFailed) {
                try NetworkSpikeInterpretation.baselineAfterSettle(
                    wait: { throw ObservationFailure.readFailed },
                    classify: { classified = true; return difference })
            }
            #expect(!classified)
        }
    }

    @Test("unchanged resolver configuration cannot hide owned residue or protected-field changes")
    func unchangedGuards() throws {
        let a = try NetworkSpikeDigest(String(repeating: "a", count: 64))
        let b = try NetworkSpikeDigest(String(repeating: "b", count: 64))
        let baseline = try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: a)
        #expect(NetworkSpikeInterpretation.baselineDifference(current: baseline, expected: baseline,
            ownedStateAbsent: true, nonceResolverAbsent: true) == .unchanged)
        for (ownedAbsent, resolverAbsent) in [(false, true), (true, false), (false, false)] {
            #expect(NetworkSpikeInterpretation.baselineDifference(current: baseline, expected: baseline,
                ownedStateAbsent: ownedAbsent, nonceResolverAbsent: resolverAbsent) == .protectedStateChanged)
        }
        for current in [
            try NetworkSpikeBaseline(markedRoutes: b, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: a),
            try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: b, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: a),
            try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: b, physicalInterfaces: a, ownedStoreKeyCount: 0, resolverConfiguration: a),
            try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: b, ownedStoreKeyCount: 0, resolverConfiguration: a),
            try NetworkSpikeBaseline(markedRoutes: a, defaultRoutes: a, primaryIdentity: a, physicalInterfaces: a, ownedStoreKeyCount: 1, resolverConfiguration: a)
        ] {
            #expect(NetworkSpikeInterpretation.baselineDifference(current: current, expected: baseline,
                ownedStateAbsent: true, nonceResolverAbsent: true) == .protectedStateChanged)
        }
    }

    @Test("changed, present or unavailable owned entries block foreign-only classification")
    func ownedStateGuard() {
        #expect(NetworkSpikeInterpretation.ownedStateAbsent([.absent, .absent]))
        for state in [NetworkSpikeResourceState.matches, .changed, .unavailable] {
            #expect(!NetworkSpikeInterpretation.ownedStateAbsent([.absent, state]))
        }
    }
    @Test("default candidate servers and owned tunnel names remain spike state without a nonce")
    func resolverResidue() throws {
        let nonce = try NetworkSpikeNonce(hex: "0123456789abcdef")
        for address in ["198.51.100.53", "203.0.113.53", "2001:db8::53", "2001:db8::54", "2001:0db8:0:0:0:0:0:0054"] {
            let snapshot = NetworkSpikeResolverSnapshot("resolver #1\n nameserver[0] : " + address)
            #expect(snapshot.containsSpikeState(nonces: [nonce], interfaces: []))
        }
        #expect(NetworkSpikeResolverSnapshot("resolver #1\n if_index : 8 (utun256)").containsSpikeState(nonces: [nonce], interfaces: ["utun256"]))
        #expect(!NetworkSpikeResolverSnapshot("resolver #1\n nameserver[0] : 192.0.2.53\n if_index : 8 (utun2569)").containsSpikeState(nonces: [nonce], interfaces: ["utun256"]))
        #expect(NetworkSpikeResolverSnapshot("resolver #1\n domain : lab." + nonce.label + ".a.test").containsSpikeState(nonces: [nonce], interfaces: []))
    }
    @Test("resolver baseline events belong to the session, never to a default candidate case")
    func sessionEvent() throws {
        let bytes = try JSONEncoder().encode(NetworkSpikeSessionRecord(macOSBuild: .init("25G229")))
        let fields = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        #expect(fields["scope"] as? String == "session")
        #expect(fields["observation"] as? String == "resolverBaselineChanged")
        #expect(fields["caseID"] == nil && fields["measurement"] == nil)
    }

    @Test("publication route attribution excludes foreign neighbour churn but retains defaults and tunnel rows")
    func routeProjection() {
        let before: Set<String> = ["default 192.0.2.1 UG en0", "198.51.100.53 link#8 UH utun256", "192.0.2.3 link#2 UHL en0"]
        let after = before.subtracting(["192.0.2.3 link#2 UHL en0"]).union(["192.0.2.4 link#2 UHL en0"])
        #expect(NetworkSpikeInterpretation.publicationRows(before, interface: "utun256") == NetworkSpikeInterpretation.publicationRows(after, interface: "utun256"))
        #expect(NetworkSpikeInterpretation.publicationRows(before, interface: "utun256").count == 2)
    }
}

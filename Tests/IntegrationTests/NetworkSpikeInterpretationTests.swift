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
    @Test("the between-phase reset proceeds only when the tunnel is gone and its route is freshly absent")
    func betweenPhaseReset() {
        let done = NetworkSpikeInterpretation.betweenPhaseReset(state: .absent, interfaceGone: true)
        #expect(done.observation == .routePurged && done.disposition == .observed && done.proceed)
        for state in [NetworkSpikeResourceState.absent, .matches, .changed, .unavailable] {
            #expect(!NetworkSpikeInterpretation.betweenPhaseReset(state: state, interfaceGone: false).proceed)
        }
        for state in [NetworkSpikeResourceState.matches, .changed, .unavailable] {
            #expect(!NetworkSpikeInterpretation.betweenPhaseReset(state: state, interfaceGone: true).proceed)
        }
    }
    @Test("UDP confinement needs every scoped prerequisite and a quality-valid leaking control; any unknown stays undetermined")
    func confinement() {
        func phase(seeded: Bool = true, rendered: Bool = true, faultObserved: Bool = true, pathLost: Bool = true, keyBracketed: Bool = true, publicationBracketed: Bool = true, lookupCompleted: Bool = true,
                   captureValid: Bool = true, fixtureValid: Bool = true, matched: UInt32 = 0) -> NetworkSpikeConfinementPhase {
            .init(seeded: seeded, renderedBeforeFault: rendered, faultObserved: faultObserved, pathLost: pathLost, keyBracketed: keyBracketed, publicationBracketed: publicationBracketed, lookupCompleted: lookupCompleted,
                  captureValid: captureValid, fixtureValid: fixtureValid, matched: matched)
        }
        func verdict(_ scoped: NetworkSpikeConfinementPhase = phase(), _ unscoped: NetworkSpikeConfinementPhase = phase(matched: 3),
                     covered: Bool = true, separated: Bool = true) -> (NetworkSpikeObservation, NetworkSpikeDisposition) {
            NetworkSpikeInterpretation.confinement(scoped: scoped, unscoped: unscoped, captureCovered: covered, controlSeparated: separated)
        }
        #expect(verdict() == (.udpConfined, .observed))
        // The control's packets are its evidence, so its own deadline is acceptable.
        #expect(verdict(phase(), phase(lookupCompleted: false, matched: 3)) == (.udpConfined, .observed))
        // A recognised scoped leak needs an effective entry, the intended fault and the exact key held
        // around the window. Missing effective scope (the raw value ignored) and a deadline still count.
        let degraded = phase(publicationBracketed: false, lookupCompleted: false, captureValid: false, fixtureValid: false, matched: 1)
        for leak in [verdict(phase(matched: 1)), verdict(phase(publicationBracketed: false, matched: 1)),
                     verdict(phase(lookupCompleted: false, matched: 1)),
                     // A leak needs no rendering, path evidence or separated control:
                     // the raw key held around the window.
                     verdict(phase(rendered: false, pathLost: false, matched: 1), separated: false),
                     verdict(degraded, phase(seeded: false, faultObserved: false), covered: false)] {
            #expect(leak == (.notConfined, .observed))
        }
        // The bracket the driver derives from its two reads gates attribution of the leak.
        let good = NetworkSpikePublicationRead(key: .matches, scopedResolver: true)
        let unscopedRead = NetworkSpikePublicationRead(key: .matches, scopedResolver: false)
        for (before, after, attributable) in [(good, good, true), (unscopedRead, unscopedRead, true), (good, unscopedRead, true)]
            + [NetworkSpikeResourceState.absent, .changed, .unavailable].flatMap({ state -> [(NetworkSpikePublicationRead, NetworkSpikePublicationRead, Bool)] in
                let lost = NetworkSpikePublicationRead(key: state, scopedResolver: true)
                return [(lost, good, false), (good, lost, false)] }) {
            let leak = phase(keyBracketed: NetworkSpikeInterpretation.keyBracketed(before: before, after: after),
                             publicationBracketed: NetworkSpikeInterpretation.publicationBracketed(before: before, after: after), matched: 2)
            #expect(verdict(leak) == (attributable ? (.notConfined, .observed) : (.confinementUndetermined, .inconclusive)))
        }
        let undetermined: [(String, (NetworkSpikeObservation, NetworkSpikeDisposition))] = [
            ("capture control", verdict(covered: false)),
            ("scoped seed", verdict(phase(seeded: false))),
            ("scoped rendering before the fault", verdict(phase(rendered: false))),
            ("scoped path loss", verdict(phase(pathLost: false))),
            // A reset not observed in its budget leaves the control descriptive,
            // even when it later renders unscoped and leaks.
            ("control separation", verdict(separated: false)),
            ("unscoped rendering before the fault", verdict(phase(), phase(rendered: false, matched: 3))), ("scoped seed with leak", verdict(phase(seeded: false, matched: 1))),
            ("scoped fault", verdict(phase(faultObserved: false))), ("scoped fault with leak", verdict(phase(faultObserved: false, matched: 1))),
            ("scoped key with leak", verdict(phase(keyBracketed: false, publicationBracketed: false, matched: 1))),
            ("scoped key with leak after a deadline", verdict(phase(keyBracketed: false, publicationBracketed: false, lookupCompleted: false, matched: 1))),
            ("scoped publication", verdict(phase(publicationBracketed: false))), ("scoped lookup", verdict(phase(lookupCompleted: false))),
            ("scoped capture", verdict(phase(captureValid: false))), ("scoped fixture", verdict(phase(fixtureValid: false))),
            ("unscoped seed", verdict(phase(), phase(seeded: false, matched: 3))),
            ("unscoped fault", verdict(phase(), phase(faultObserved: false, matched: 3))),
            ("unscoped publication", verdict(phase(), phase(publicationBracketed: false, matched: 3))),
            ("unscoped capture", verdict(phase(), phase(captureValid: false, matched: 3))),
            ("unscoped fixture", verdict(phase(), phase(fixtureValid: false, matched: 3))),
            ("unscoped leak", verdict(phase(), phase()))]
        for (prerequisite, result) in undetermined {
            #expect(result == (.confinementUndetermined, .inconclusive), "missing \(prerequisite) reached a verdict")
        }
    }
    @Test("tunnel path loss needs complete covering-row evidence and both lookups off the fixture tunnel")
    func serverPathLoss() throws {
        func covers(fixtureUnscoped: UInt32 = 0, fixtureScoped: UInt32 = 0, other: UInt32 = 1) throws -> NetworkSpikeServerCovers {
            try .init(complete: true, fixtureUnscoped: fixtureUnscoped, fixtureScoped: fixtureScoped, otherUnscoped: other, otherScoped: 0, unusable: 0,
                      fixtureLongest: fixtureUnscoped + fixtureScoped > 0 ? 24 : nil, otherLongest: other > 0 ? 0 : nil)
        }
        func context(_ covers: NetworkSpikeServerCovers, unscoped: NetworkSpikeServerRoute = .otherInterface,
                     scoped: NetworkSpikeServerRoute? = .noRoute) -> NetworkSpikeServerCoverContext {
            .init(variant: .scopedWithdrawn, point: .beforeLookup, covers: covers, unscoped: unscoped, scoped: scoped)
        }
        let lost = context(try covers())
        #expect(lost.pathLost && !lost.tunnelPathSurvives)
        #expect(context(try covers(), scoped: nil).pathLost, "after a detach no scoped lookup is possible")
        #expect(context(try covers(other: 0), unscoped: .noRoute).pathLost)
        // The unscoped lookup selects the physical default while a scoped tunnel cover survives.
        let scopedCover = context(try covers(fixtureScoped: 1))
        #expect(!scopedCover.pathLost && scopedCover.tunnelPathSurvives)
        for survivor in [context(try covers(fixtureUnscoped: 1)), context(try covers(), unscoped: .fixtureTunnel),
                         context(try covers(), scoped: .fixtureTunnel)] {
            #expect(!survivor.pathLost && survivor.tunnelPathSurvives)
        }
        // Unknown evidence is neither path loss nor survival.
        for unknown in [context(.unavailable), context(try covers(), unscoped: .unavailable), context(try covers(), scoped: .unavailable)] {
            #expect(!unknown.pathLost && !unknown.tunnelPathSurvives)
        }
        // Incomplete evidence cannot carry counts; class counts and longest lengths agree.
        #expect(throws: NetworkSpikeValidationError.count) {
            try NetworkSpikeServerCovers(complete: false, fixtureUnscoped: 0, fixtureScoped: 0, otherUnscoped: 1, otherScoped: 0, unusable: 0,
                                         fixtureLongest: nil, otherLongest: 0)
        }
        #expect(throws: NetworkSpikeValidationError.count) {
            try NetworkSpikeServerCovers(complete: true, fixtureUnscoped: 1, fixtureScoped: 0, otherUnscoped: 0, otherScoped: 0, unusable: 0,
                                         fixtureLongest: nil, otherLongest: nil)
        }
        #expect(throws: NetworkSpikeValidationError.count) {
            try NetworkSpikeServerCovers(complete: true, fixtureUnscoped: 0, fixtureScoped: 0, otherUnscoped: 1, otherScoped: 0, unusable: 0,
                                         fixtureLongest: nil, otherLongest: 129)
        }
        let decoded = try JSONDecoder().decode(NetworkSpikeServerCoverContext.self, from: JSONEncoder().encode(scopedCover))
        #expect(decoded == scopedCover)
    }

    @Test("only both single reads around a fault lookup certify its publication")
    func publicationBracket() {
        let good = NetworkSpikePublicationRead(key: .matches, scopedResolver: true)
        #expect(NetworkSpikeInterpretation.publicationBracketed(before: good, after: good))
        let failures: [(String, NetworkSpikePublicationRead, NetworkSpikePublicationRead)] = [
            ("missing key before", .init(key: .absent, scopedResolver: true), good),
            ("missing key after", good, .init(key: .absent, scopedResolver: true)),
            ("replaced key or value", good, .init(key: .changed, scopedResolver: true)),
            ("unreadable key", .init(key: .unavailable, scopedResolver: true), good),
            ("wrong scope or missing resolver before", .init(key: .matches, scopedResolver: false), good),
            // Late reappearance: absent at the after read; a later poll is not an input.
            ("missing resolver after", good, .init(key: .matches, scopedResolver: false))]
        for (failure, before, after) in failures {
            #expect(!NetworkSpikeInterpretation.publicationBracketed(before: before, after: after), "\(failure) certified the window")
            // The key bracket ignores effective scope and fails exactly on a key that is not the written value.
            #expect(NetworkSpikeInterpretation.keyBracketed(before: before, after: after) == (before.key == .matches && after.key == .matches), "\(failure)")
        }
        #expect(NetworkSpikeInterpretation.keyBracketed(before: good, after: good))
    }
    @Test("expected rendering: exact tunnel scope, or unscoped with no block on the fixture tunnel")
    func resolverRendering() throws {
        let tunnel = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 41)
        func snapshot(_ blocks: [String]) -> NetworkSpikeResolverSnapshot {
            NetworkSpikeResolverSnapshot("DNS configuration\n" + blocks.enumerated().map { "resolver #\($0.offset + 1)\n" + $0.element }.joined(separator: "\n"))
        }
        let plain = "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  flags : Supplemental"
        let onTunnel = "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 41 (utun800)"
        let onOther = "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 4 (en0)"
        let otherServer = "  domain : n1.a.test\n  nameserver[0] : 198.51.100.53"
        func renders(_ blocks: [String], _ scope: NetworkSpikeResolverScope) -> Bool {
            snapshot(blocks).renders(domain: "n1.a.test", server: "203.0.113.53", scope: scope)
        }
        #expect(renders([onTunnel], .interface(tunnel)) && !renders([plain], .interface(tunnel)) && !renders([onOther], .interface(tunnel)))
        let fresh = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 801, index: 42)
        let onFresh = "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 42 (utun801)"
        let both = NetworkSpikeResolverScope.unscoped(excluding: [tunnel, fresh])
        #expect(renders([plain], both))
        // A per-interface copy on a non-fixture interface does not hide an unscoped block.
        #expect(renders([plain, onOther], both))
        // Unscoped needs a block without if_index, and none on any fixture tunnel.
        #expect(!renders([onOther], both))
        // Lingering scope on the old, detached tunnel beside a new plain block.
        #expect(!renders([plain, onTunnel], both))
        #expect(renders([plain, onTunnel], .unscoped(excluding: [fresh])), "the old identity must be excluded explicitly")
        // Lingering on the current tunnel.
        #expect(!renders([plain, onFresh], both))
        #expect(!renders([otherServer], both) && !renders([otherServer], .any))
        // After a detach the old index may print without its name, with
        // another name, or unparseably: each still disqualifies the control.
        for lingering in ["  if_index : 41", "  if_index : 41 (unknown)", "  if_index : 41 (utun900)", "  if_index : utun800",
                          "  if_index : 041 (utun800)", "  if_index :"] {
            let block = "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n" + lingering
            #expect(!renders([plain, block], both), "\(lingering)")
        }
        // A copy on an interface outside the case still allows an unscoped rendering.
        #expect(renders([plain, "  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 4"], both))
        // Positive scope stays strict: index alone or another name is not the fixture.
        #expect(!renders(["  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 41"], .interface(tunnel)))
        #expect(!renders(["  domain : n1.a.test\n  nameserver[0] : 203.0.113.53\n  if_index : 41 (utun900)"], .interface(tunnel)))
        for blocks in [[plain], [onTunnel], [onOther]] { #expect(renders(blocks, .any)) }
        #expect(!renders([], .any) && !renders([], both))
    }

    @Test("scoped resolver matching requires the exact interface index and name")
    func resolverScope() throws {
        let tunnel = try NetworkSpikeInterfaceIdentity(kind: .tunnel, unit: 800, index: 41)
        let text = """
        DNS configuration
        resolver #1
          domain : n1.a.test
          nameserver[0] : 203.0.113.53
          if_index : 41 (utun800)
          flags    : Supplemental, Scoped
        resolver #2
          domain : n2.a.test
          nameserver[0] : 203.0.113.53
          flags    : Supplemental
        resolver #3
          domain : n3.a.test
          nameserver[0] : 203.0.113.53
          if_index : 42 (utun800)
        resolver #4
          domain : n4.a.test
          nameserver[0] : 203.0.113.53
          if_index : 41 (utun801)
        """
        let snapshot = NetworkSpikeResolverSnapshot(text)
        #expect(snapshot.count(domain: "n1.a.test", server: "203.0.113.53", interface: tunnel) == 1)
        #expect(snapshot.count(domain: "n1.a.test", server: "2001:db8::54", interface: tunnel) == 0)
        for unscoped in ["n2.a.test", "n3.a.test", "n4.a.test"] {
            #expect(snapshot.count(domain: unscoped, server: "203.0.113.53", interface: tunnel) == 0)
            #expect(snapshot.count(domain: unscoped, server: "203.0.113.53") == 1)
        }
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

    @Test("a guard verdict needs the exact guard bracketed around the guarded lookup; then the measurement 9 rules apply")
    func guardConfinement() throws {
        func phase(seeded: Bool = true, matched: UInt32 = 0, lookupCompleted: Bool = true, pathLost: Bool = true) -> NetworkSpikeConfinementPhase {
            .init(seeded: seeded, renderedBeforeFault: true, faultObserved: true, pathLost: pathLost, keyBracketed: true, publicationBracketed: true,
                  lookupCompleted: lookupCompleted, captureValid: true, fixtureValid: true, matched: matched)
        }
        func verdict(_ guarded: NetworkSpikeConfinementPhase = phase(), _ control: NetworkSpikeConfinementPhase = phase(matched: 3),
                     bracketed: Bool = true, covered: Bool = true) -> NetworkSpikeObservation {
            NetworkSpikeInterpretation.guardConfinement(guarded: guarded, control: control, guardBracketed: bracketed, captureCovered: covered).0
        }
        #expect(verdict() == .udpConfined)
        #expect(verdict(phase(matched: 2)) == .notConfined)
        for unbracketed in [verdict(bracketed: false), verdict(phase(matched: 2), bracketed: false)] { #expect(unbracketed == .confinementUndetermined) }
        #expect(verdict(phase(), phase()) == .confinementUndetermined)                     // control did not leak
        #expect(verdict(phase(seeded: false)) == .confinementUndetermined)                 // guarded seed failed
        #expect(verdict(phase(lookupCompleted: false)) == .confinementUndetermined)        // deadline stays descriptive
        #expect(verdict(phase(pathLost: false)) == .confinementUndetermined)
        #expect(verdict(covered: false) == .confinementUndetermined)
        func context(_ point: NetworkSpikeGuardContext.Point, _ state: NetworkSpikeGuardState) -> NetworkSpikeGuardContext {
            .init(variant: .guardedWithdrawn, point: point, guardState: state, server: .guardRoute, neighbour: .guardRoute)
        }
        #expect(NetworkSpikeInterpretation.guardBracketed(before: context(.beforeLookup, .intact), after: context(.afterLookup, .intact)))
        for state in [NetworkSpikeGuardState.absent, .changed, .unavailable] {
            #expect(!NetworkSpikeInterpretation.guardBracketed(before: context(.beforeLookup, state), after: context(.afterLookup, .intact)))
            #expect(!NetworkSpikeInterpretation.guardBracketed(before: context(.beforeLookup, .intact), after: context(.afterLookup, state)))
        }
        #expect(!NetworkSpikeInterpretation.guardBracketed(before: context(.healthy, .intact), after: context(.afterLookup, .intact)))
        #expect(!NetworkSpikeInterpretation.guardBracketed(before: context(.afterLookup, .intact), after: context(.beforeLookup, .intact)))
        let value = context(.healthy, .intact)
        #expect(try JSONDecoder().decode(NetworkSpikeGuardContext.self, from: JSONEncoder().encode(value)) == value)
        let record = try JSONSerialization.jsonObject(with: JSONEncoder().encode(
            NetworkSpikeGuardContextRecord(caseID: .guardServerWithdrawn, method: .getaddrinfo, context: value))) as? [String: Any]
        #expect(record?["scope"] as? String == "guardContext")
        let frame = try NetworkSpikeWorkerMessage.guardContext(value).frame()
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .guardContext(value))
    }

    @Test("a query timeline refuses too many rows, negative or decreasing offsets, and a partial flag below the bound")
    func queryTimelineValidation() throws {
        typealias Row = NetworkSpikeQueryTimeline.Row
        func timeline(_ rows: [Row], partial: Bool = false) throws -> NetworkSpikeQueryTimeline {
            try .init(variant: .guardedWithdrawn, lookupElapsedMilliseconds: 61_000, rows: rows, partial: partial)
        }
        let rows = [Row(offsetMicroseconds: 0, questionType: 1, fixture: false), .init(offsetMicroseconds: 0, questionType: 28, fixture: false),
                    .init(offsetMicroseconds: 30_000_000, questionType: 28, fixture: true)]
        let value = try timeline(rows)
        #expect(try JSONDecoder().decode(NetworkSpikeQueryTimeline.self, from: JSONEncoder().encode(value)) == value)
        let full = Array(repeating: Row(offsetMicroseconds: 5, questionType: 1, fixture: true), count: NetworkSpikeQueryTimeline.maximumRows)
        #expect(try timeline(full, partial: true).partial)
        #expect(throws: NetworkSpikeValidationError.count) { try timeline(full + [full[0]]) }
        #expect(throws: NetworkSpikeValidationError.count) { try timeline(rows, partial: true) }
        #expect(throws: NetworkSpikeValidationError.duration) { try timeline([.init(offsetMicroseconds: -1, questionType: 1, fixture: true)]) }
        #expect(throws: NetworkSpikeValidationError.duration) { try timeline(rows.reversed()) }
        // Decoding applies the same validation.
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) as? [String: Any])
        object["rows"] = [["offsetMicroseconds": 2, "questionType": 1, "fixture": true], ["offsetMicroseconds": 1, "questionType": 1, "fixture": true]]
        #expect(throws: (any Error).self) { try JSONDecoder().decode(NetworkSpikeQueryTimeline.self, from: JSONSerialization.data(withJSONObject: object)) }
        let record = try JSONSerialization.jsonObject(with: JSONEncoder().encode(
            NetworkSpikeQueryTimelineRecord(caseID: .guardServerWithdrawn, method: .dscacheutil, timeline: value))) as? [String: Any]
        #expect(record?["scope"] as? String == "queryTimeline" && record?["timeline"] != nil)
    }

    @Test("a full query timeline frames within the setup bound, round trips, and is accepted while ready without ledger changes")
    func queryTimelineMessage() throws {
        let rows = (0..<NetworkSpikeQueryTimeline.maximumRows).map {
            NetworkSpikeQueryTimeline.Row(offsetMicroseconds: Int64($0) * 3_999_999_999, questionType: 28, fixture: $0 % 2 == 0)
        }
        let value = try NetworkSpikeQueryTimeline(variant: .unscopedWithdrawn, lookupElapsedMilliseconds: .max, rows: rows, partial: true)
        let frame = try NetworkSpikeWorkerMessage.queryTimeline(value).frame()
        #expect(frame.body.count <= LaneMessageKind.setup.maximumBytes)
        #expect(try NetworkSpikeWorkerMessage.decode(frame) == .queryTimeline(value))
        let digest = { (c: Character) in try NetworkSpikeDigest(String(repeating: String(c), count: 64)) }
        let manifest = try NetworkSpikeManifest(nonce: try NetworkSpikeNonce(hex: "0123456789abcdef"),
            baseline: .init(markedRoutes: digest("a"), defaultRoutes: digest("b"), primaryIdentity: digest("c"),
                            physicalInterfaces: digest("d"), ownedStoreKeyCount: 0))
        var p = NetworkSpikeSupervisorProtocol(manifest: manifest)
        #expect(throws: (any Error).self) { try p.receive(.queryTimeline(value), save: { _ in }) }
        _ = try p.receive(.hello(manifest.nonce), save: { _ in })
        #expect(try p.receive(.queryTimeline(value), save: { _ in Issue.record("no save") }) == nil && p.phase == .ready)
    }

    @Test("guard selection needs the exact guard identity in a valid reply; errors and other routes never count")
    func guardSelection() throws {
        let identity = try NetworkSpikeGuardIdentity(prefix: .secondServerPair, loopbackIndex: 1)
        func classify(lookupError: Int32? = nil, replyError: Int32 = 0, valid: Bool = true, index: UInt32 = 1, flags: UInt32 = 0x18809,
                      destination: [UInt8] = [203, 0, 113, 52], prefixLength: Int32 = 31, gatewayFamily: Int32 = AF_LINK,
                      gatewayIndex: UInt32 = 1) -> NetworkSpikeGuardSelection {
            .classify(lookupError: lookupError, replyError: replyError, valid: valid, index: index, flags: flags, destination: destination,
                      prefixLength: prefixLength, gatewayFamily: gatewayFamily, gatewayIndex: gatewayIndex, guardIdentity: identity, fixtures: [7])
        }
        #expect(classify() == .guardRoute)
        #expect(classify(flags: 0x18809 | 0x40) == .guardRoute)                           // RTF_DONE is bookkeeping
        #expect(classify(flags: 0x8809) == .otherRoute)                                   // the kernel always adds RTF_PRCLONING
        for error in [EHOSTUNREACH, ENETUNREACH, ETIMEDOUT, EPROTO] { #expect(classify(lookupError: error) == .unavailable) }
        #expect(classify(replyError: ESRCH) == .noRoute)
        #expect(classify(replyError: EHOSTUNREACH) == .unavailable)
        #expect(classify(valid: false) == .unavailable)
        #expect(classify(index: 2) == .otherRoute && classify(gatewayIndex: 2) == .otherRoute && classify(gatewayFamily: AF_INET) == .otherRoute)
        #expect(classify(destination: [203, 0, 113, 53]) == .otherRoute && classify(prefixLength: 32) == .otherRoute)
        for flag: UInt32 in [0x1000, 0x2, 0x4, 0x1000000, 0x10, 0x20, 0x200000, 0x20000] { #expect(classify(flags: 0x18809 | flag) == .otherRoute) }
        #expect(classify(flags: 0x8801) == .otherRoute)                                   // not a reject
        #expect(classify(index: 7, flags: 0x8805, destination: [203, 0, 113, 53], prefixLength: 32, gatewayIndex: 7) == .fixtureTunnel)
        #expect(classify(index: 7, flags: 0x880d, destination: [203, 0, 113, 53], prefixLength: 32, gatewayIndex: 7) == .otherRoute)
        #expect(classify(index: 4, flags: 0x3, destination: [0, 0, 0, 0], prefixLength: 0, gatewayFamily: AF_INET, gatewayIndex: 0) == .otherRoute)
    }

    @Test("guard selection compares against the identity's own destination and length: exact /31 pilot and /32 host guard")
    func guardSelectionByIdentity() throws {
        func classify(_ identity: NetworkSpikeGuardIdentity, flags: UInt32, destination: [UInt8], prefixLength: Int32) -> NetworkSpikeGuardSelection {
            .classify(lookupError: nil, replyError: 0, valid: true, index: 1, flags: flags, destination: destination,
                      prefixLength: prefixLength, gatewayFamily: AF_LINK, gatewayIndex: 1, guardIdentity: identity, fixtures: [7])
        }
        let pair = try NetworkSpikeGuardIdentity(prefix: .secondServerPair, loopbackIndex: 1)
        let host = try NetworkSpikeGuardIdentity(prefix: .secondServerHost, loopbackIndex: 1)
        #expect(pair.prefix.destinationBytes == [203, 0, 113, 52] && host.prefix.destinationBytes == [203, 0, 113, 53])
        // The /31 pilot: its base and length only.
        #expect(classify(pair, flags: 0x18809, destination: [203, 0, 113, 52], prefixLength: 31) == .guardRoute)
        #expect(classify(pair, flags: 0x18809, destination: [203, 0, 113, 53], prefixLength: 31) == .otherRoute)
        #expect(classify(pair, flags: 0x18809, destination: [203, 0, 113, 52], prefixLength: 32) == .otherRoute)
        // The /32 host guard: the server address, as a host route, with its frozen flags.
        #expect(classify(host, flags: 0x880D, destination: [203, 0, 113, 53], prefixLength: 32) == .guardRoute)
        #expect(classify(host, flags: 0x880D | 0x40, destination: [203, 0, 113, 53], prefixLength: 32) == .guardRoute)   // RTF_DONE
        #expect(classify(host, flags: 0x880D, destination: [203, 0, 113, 52], prefixLength: 32) == .otherRoute)
        #expect(classify(host, flags: 0x880D, destination: [203, 0, 113, 53], prefixLength: 31) == .otherRoute)
        // Each identity's readback is its own: the pilot's PRCLONING form is not the host guard, and vice versa.
        #expect(classify(host, flags: 0x18809, destination: [203, 0, 113, 53], prefixLength: 32) == .otherRoute)
        #expect(classify(host, flags: 0x1880D, destination: [203, 0, 113, 53], prefixLength: 32) == .otherRoute)
        #expect(classify(pair, flags: 0x880D, destination: [203, 0, 113, 52], prefixLength: 31) == .otherRoute)
    }
}

import Foundation
@testable import SessionBrokerCore
import Testing

private let profileA = "0000feed-0000-4000-8000-0000000000a1"
private let profileB = "0000feed-0000-4000-8000-0000000000b2"

private func fixtureDNSJSON(directory: String = "/var/empty/Fixture State",
                            a: String = profileA, b: String = profileB, extra: String = "") -> String {
    #"{"stateDirectory":"\#(directory)","profiles":{"A":"\#(a)","B":"\#(b)"\#(extra)}}"#
}

/// The valid manifest with a `fixtureDNS` member appended.
private func withFixtureDNS(_ member: String, phases: String = "all") -> String {
    String(manifestJSON(phases: phases).dropLast()) + #","fixtureDNS":"# + member + "}"
}

private func parseAllowing(_ text: String) throws -> SessionManifest {
    try SessionManifest.parse(Array(text.utf8), allowFixtureDNS: true)
}

@Suite("Session manifest: the scoped-DNS fixture case")
struct FixtureDNSManifestTests {
    @Test func productionDecodingAcceptsTheCaseOnlyWithEveryPhase() throws {
        #expect(SessionManifest.fixtureDNSSupported)
        let manifest = try parse(withFixtureDNS(fixtureDNSJSON()))
        #expect(manifest.fixtureDNS == ManifestFixtureDNS(
            stateDirectory: "/var/empty/Fixture State", profileA: profileA, profileB: profileB))
        #expect(throws: SessionManifest.Failure.badFixtureDNS("phases")) {
            try parse(withFixtureDNS(fixtureDNSJSON(), phases: "root,helper"))
        }
    }

    @Test func aParseThatDisallowsTheCaseStillRefusesIt() {
        #expect(throws: SessionManifest.Failure.fixtureDNSUnsupported) {
            try SessionManifest.parse(Array(withFixtureDNS(fixtureDNSJSON()).utf8), allowFixtureDNS: false)
        }
    }

    @Test func withoutTheKeyNothingChanges() throws {
        let manifest = try parse(manifestJSON())
        #expect(manifest.fixtureDNS == nil)
        #expect(Itinerary(manifest: manifest).steps.map(\.token) == ItineraryTests.allTokens)
    }

    @Test func aValidMemberIsBoundAndAddsTheFixtureSteps() throws {
        let manifest = try parseAllowing(withFixtureDNS(fixtureDNSJSON()))
        #expect(manifest.fixtureDNS == ManifestFixtureDNS(
            stateDirectory: "/var/empty/Fixture State", profileA: profileA, profileB: profileB))
        let tokens = Itinerary(manifest: manifest).steps.map(\.token)
        let wait = try #require(ItineraryTests.allTokens.firstIndex(of: "wait-fixture-checks"))
        var expected = ItineraryTests.allTokens
        expected.replaceSubrange(wait...wait, with: [
            "fixture-start", "fixture-dns-activate", "wait-fixture-checks", "fixture-dns-withdraw", "fixture-stop",
        ])
        #expect(tokens == expected)
        #expect(Set(tokens).count == tokens.count)
        for action in [FixtureAction.start, .activateDNS, .withdrawDNS, .stop] {
            #expect(SessionStep.fixture(action).phaseReference == .baseline(.app))
        }
    }

    @Test func theCaseNeedsEveryPhase() {
        #expect(throws: SessionManifest.Failure.badFixtureDNS("phases")) {
            try parseAllowing(withFixtureDNS(fixtureDNSJSON(), phases: "root,helper"))
        }
    }

    @Test(arguments: [
        (#"{"stateDirectory":"/x"}"#, "shape"),
        (#"{"stateDirectory":"/x","profiles":{"A":"\#(profileA)"}}"#, "shape"),
        (fixtureDNSJSON(extra: #","C":"\#(profileA)""#), "shape"),
        (#"{"stateDirectory":"/x","profiles":{"A":"\#(profileA)","B":"\#(profileB)"},"more":1}"#, "shape"),
        (#"{"stateDirectory":1,"profiles":{"A":"\#(profileA)","B":"\#(profileB)"}}"#, "shape"),
        ("[]", "shape"),
        (fixtureDNSJSON(directory: "relative/state"), "state directory"),
        (fixtureDNSJSON(directory: "/a/../b"), "state directory"),
        (fixtureDNSJSON(a: profileA.uppercased()), "profile"),
        (fixtureDNSJSON(b: "not-a-uuid"), "profile"),
        (fixtureDNSJSON(a: "00000000-0000-0000-0000-000000000000"), "profile"),
        (fixtureDNSJSON(a: "0000feed0000-4000-8000-0000000000a1-"), "profile"),
        (fixtureDNSJSON(b: profileA), "duplicate profile"),
    ])
    func refusesABadMember(member: String, reason: String) {
        #expect(throws: SessionManifest.Failure.badFixtureDNS(reason)) { try parseAllowing(withFixtureDNS(member)) }
    }

    @Test func aDuplicateKeyIsRefused() {
        let text = String(withFixtureDNS(fixtureDNSJSON()).dropLast()) + #","fixtureDNS":"# + fixtureDNSJSON() + "}"
        #expect(throws: SessionManifest.Failure.malformed("json")) { try parseAllowing(text) }
    }
}

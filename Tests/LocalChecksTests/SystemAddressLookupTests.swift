import Testing
import VPNCore
@testable import LocalChecks

@Suite("A server's addresses", .timeLimit(.minutes(1)))
struct SystemAddressLookupTests {
    private static let texts = ["198.51.100.9", "192.0.2.1", "198.51.100.2"]

    /// All of them, in the system's order, and only once it has said the last.
    @Test func itWaitsForAllAddressesAndKeepsTheirOrder() async {
        let lookup = FakeLookup()
        async let found = SystemAddressLookup.addresses(from: lookup)
        await lookup.isRead(upTo: .max)
        lookup.set([Self.texts[0]], .open)
        lookup.set(Self.texts, .settled)
        #expect(await found?.map(\.rawValue) == Self.texts)
        #expect(lookup.timesFinished == 1)
    }

    @Test(arguments: [LookupProgress.State.settled, .failed])
    func anAnswerWithoutAnAddressIsAnAnswer(state: LookupProgress.State) async {
        let lookup = FakeLookup()
        lookup.set([], state)
        #expect(await SystemAddressLookup.addresses(from: lookup)?.isEmpty == true)
    }

    @Test func anAddressIsItsOwnAnswerAndIPv6IsLeftOut() async {
        #expect(await SystemAddressLookup.ipv4Addresses(of: "192.0.2.7")?.map(\.rawValue) == ["192.0.2.7"])
        #expect(await SystemAddressLookup.ipv4Addresses(of: "2001:db8::7")?.isEmpty == true)
    }

    @Test func thisMacsOwnNameIsFound() async {
        #expect(await SystemAddressLookup.ipv4Addresses(of: "localhost")?.map(\.rawValue) == [loopback])
    }

    /// Nothing goes on after the end, however many names get no answer.
    @Test func aCancelledLookupIsEnded() async {
        for _ in 0..<40 {
            let lookup = FakeLookup()
            let waiting = Task { await SystemAddressLookup.addresses(from: lookup) }
            await lookup.isRead(upTo: .max)
            waiting.cancel()
            #expect(await waiting.value == nil)
            #expect(lookup.timesFinished == 1)
        }
    }

    @Test func anAddressThatComesAfterTheEndIsTooLate() async {
        let lookup = FakeLookup()
        lookup.addAtFinish(Self.texts[0])
        let waiting = Task { await SystemAddressLookup.addresses(from: lookup) }
        await lookup.isRead(upTo: .max)
        waiting.cancel()
        #expect(await waiting.value == nil)
        #expect(lookup.timesFinished == 1)
    }

    /// What has come before the time was up is used.
    @Test func addressesThatCameBeforeTheEndCount() async {
        let lookup = FakeLookup()
        let waiting = Task { await SystemAddressLookup.addresses(from: lookup) }
        await lookup.isRead(upTo: .max)
        lookup.set([Self.texts[0]], .open)
        waiting.cancel()
        #expect(await waiting.value?.map(\.rawValue) == [Self.texts[0]])
    }
}

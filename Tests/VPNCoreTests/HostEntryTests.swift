import Testing
@testable import VPNCore

@Suite("A name with an address of the user's own")
struct HostEntryTests {
    private func refusal(_ name: String, _ address: String) -> HostEntry.Refusal? {
        do {
            _ = try HostEntry(name: name, address: address)
            return nil
        } catch { return error }
    }

    @Test func aNameIsKeptInLowerCaseWithoutAFinalDot() throws {
        let entry = try HostEntry(name: " Git.Example.COM. ", address: " 192.0.2.10 ")
        #expect(entry.name.rawValue == "git.example.com" && entry.address.rawValue == "192.0.2.10")
    }

    @Test(arguments: [
        ("", "192.0.2.10", HostEntry.Refusal.notAName),
        ("*.example.com", "192.0.2.10", .notAName),
        ("git example.com", "192.0.2.10", .notAName),
        ("gi\u{0074}\u{0301}.example.com", "192.0.2.10", .notAName),
        ("192.0.2.11", "192.0.2.10", .notAName),
        (String(repeating: "a", count: 64) + ".example.com", "192.0.2.10", .notAName),
        ("git", "192.0.2.10", .nameWithoutDot),
        ("localhost", "192.0.2.10", .nameWithoutDot),
        ("a.localhost", "192.0.2.10", .specialName),
        ("printer.local", "192.0.2.10", .specialName),
        ("git.example.arpa", "192.0.2.10", .specialName),
        ("git.example.com", "", .notAnAddress),
        ("git.example.com", "192.0.2", .notAnAddress),
        ("git.example.com", "192.0.2.010", .notAnAddress),
        ("git.example.com", "2001:db8::1", .notAnAddress),
        ("git.example.com", "0.0.0.0", .unusableAddress),
        ("git.example.com", "0.1.2.3", .unusableAddress),
        ("git.example.com", "169.254.1.1", .unusableAddress),
        ("git.example.com", "224.0.0.1", .unusableAddress),
        ("git.example.com", "255.255.255.255", .unusableAddress),
    ])
    func whatIsNotAnEntryByItsForm(name: String, address: String, right: HostEntry.Refusal) {
        #expect(refusal(name, address) == right)
    }

    @Test func theServersOfEveryProfileStayAsTheyAre() throws {
        let servers = [try VPNEndpoint(host: "vpn.Example.com", port: 443), try VPNEndpoint(host: "192.0.2.1", port: 443)]
        func refused(_ name: String, _ address: String = "192.0.2.10", in scope: HostEntry.Scope = .global) throws -> HostEntry.Refusal? {
            try HostEntry(name: name, address: address).refusal(in: scope, servers: servers)
        }
        #expect(try refused("vpn.example.com") == .serverName && refused("example.com") == .serverName)
        // Below a server and beside it are names like any other.
        #expect(try refused("a.vpn.example.com") == nil && refused("pn.example.com") == nil)
        #expect(try refused("git.example.net", "192.0.2.1") == .serverAddress)
        #expect(try refused("git.example.net", "127.0.0.1") == nil)
        #expect(try refused("git.example.net", "127.0.0.1", in: .vpn) == .loopbackAddress)
    }

    @Test func aServerWrittenInsideIPv6IsTheSameServer() throws {
        let servers = [try VPNEndpoint(host: "::ffff:192.0.2.1", port: 443)]
        #expect(try HostEntry(name: "git.example.net", address: "192.0.2.1").refusal(in: .vpn, servers: servers) == .serverAddress)
        #expect(try HostEntry(name: "git.example.net", address: "192.0.2.2").refusal(in: .vpn, servers: servers) == nil)
    }

    @Test func aVPNNeverHoldsANameForThisMac() throws {
        let entry = try HostEntry(name: "git.example.com", address: "127.0.0.1")
        #expect(throws: HostEntry.Refusal.loopbackAddress) { try NetworkPolicy(excludedRoutes: [], hostEntries: [entry]) }
    }

    @Test func aListIsBoundedAndHasEachNameOnce() throws {
        let entries = try (0...HostEntryList.maximumEntries).map { try HostEntry(name: "h\($0).example.com", address: "192.0.2.10") }
        #expect(throws: HostEntryList.Refusal.tooMany) { try HostEntryList(entries) }
        #expect(throws: HostEntryList.Refusal.duplicateName) {
            try HostEntryList([entries[0], try HostEntry(name: "H0.example.com.", address: "192.0.2.11")])
        }
        #expect(try HostEntryList([entries[2], entries[1]]).entries == [entries[1], entries[2]])
    }
}

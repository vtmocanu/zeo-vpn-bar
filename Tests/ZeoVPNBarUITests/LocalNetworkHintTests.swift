import Darwin
import Foundation
import Synchronization
import Testing
import VPNCore
@testable import ZeoVPNBarUI

// Private addresses are not written into the repository, so they are made from bytes.

private func prefix(_ text: String) -> IPPrefix { IPPrefix(rawValue: text)! }
private func network(_ bytes: [UInt8], _ length: Int) -> IPPrefix {
    if bytes[0] == 0xfd || bytes[0] == 0x20 {
        return IPPrefix.typed("\(String(UInt16(bytes[0]) << 8 | UInt16(bytes[1]), radix: 16))::/\(length)")!.prefix
    }
    let full = bytes + Array(repeating: 0, count: 4 - bytes.count)
    return IPPrefix.typed(full.map(String.init).joined(separator: ".") + "/\(length)")!.prefix
}

@Suite("Hint at an added route that overlaps the network the Mac is on")
struct LocalNetworkHintTests {
    private let home = network([192, 168, 1], 24)
    private let open = prefix("203.0.113.0/24")

    @Test("the same range, a route inside it, a wider route, another network, and no network")
    func cases() {
        #expect(LocalNetworkHint(route: home, networks: [home]) == .mayGoToNetwork)
        #expect(LocalNetworkHint(route: network([192, 168, 1, 7], 32), networks: [home]) == .mayGoToNetwork)
        #expect(LocalNetworkHint(route: network([192, 168], 16), networks: [home]) == .includesNetwork)
        #expect(LocalNetworkHint(route: network([192, 168, 2], 24), networks: [home]) == nil)
        #expect(LocalNetworkHint(route: home, networks: []) == nil)
        #expect(LocalNetworkHint(route: prefix("2001:db8:1::/64"), networks: [home, open]) == nil)
    }

    @Test("a network the helper does not give way to: public addresses, or too wide")
    func notOrdinary() {
        #expect(LocalNetworkHint(route: open, networks: [open]) == .mayHideNetwork)
        #expect(LocalNetworkHint(route: prefix("203.0.113.64/26"), networks: [open]) == .mayHideNetwork)
        #expect(LocalNetworkHint(route: network([10, 1], 16), networks: [network([10], 8)]) == .mayHideNetwork)
        // A wider route leaves such a network its own addresses, too.
        #expect(LocalNetworkHint(route: prefix("203.0.112.0/20"), networks: [open]) == .includesNetwork)
    }

    @Test("several networks at once give one hint, the most serious, in any order")
    func several() {
        let route = network([10, 1, 2], 24)
        let same = route, wide = network([10], 8), inside = network([10, 1, 2, 128], 25)
        for networks in [[same, same], [same, inside], [inside, same], [same, wide, inside], [inside, wide, same]] {
            #expect(LocalNetworkHint(route: route, networks: networks) == .mayGoToNetwork)
        }
        for networks in [[wide, inside], [inside, wide]] {
            #expect(LocalNetworkHint(route: route, networks: networks) == .mayHideNetwork)
        }
    }

    @Test("a route that is switched off as a whole has no hint; one that is off in part has")
    func leftOut() {
        #expect(LocalNetworkHint(route: home, leftOut: [network([192, 168], 16)], networks: [home]) == nil)
        #expect(LocalNetworkHint(route: home, leftOut: [network([192, 168, 1, 128], 25)], networks: [home]) == .mayGoToNetwork)
    }

    @Test("no text names an address, and none says that devices are reachable")
    func texts() {
        for hint in LocalNetworkHint.allCases {
            #expect(!hint.text.contains(where: \.isNumber) && !hint.text.contains("are reachable"))
        }
        #expect(LocalNetworkHint.mayGoToNetwork.text.contains("may go to the local network instead of through the VPN"))
    }

    /// The same table as the helper's test "only private networks of an
    /// ordinary size may take a range". Change both together.
    @Test("an ordinary network is what the helper takes for one")
    func ordinary() {
        for (bytes, length) in [([10], 16), ([10, 1, 2], 24), ([172, 16], 16), ([172, 31, 4], 22), ([192, 168], 16), ([192, 168, 1], 24),
                                ([0xfd, 1], 64)] as [([UInt8], Int)] {
            #expect(LocalNetworkHint.isOrdinary(network(bytes, length)), "\(bytes)/\(length)")
        }
        for (bytes, length) in [([10], 8), ([10], 15), ([172, 15], 16), ([172, 32], 16), ([192, 169], 16), ([192, 0, 2], 24), ([0], 1), ([128], 1),
                                ([100, 64], 16), ([0xfd, 1], 48), ([0x20, 1], 64)] as [([UInt8], Int)] {
            #expect(!LocalNetworkHint.isOrdinary(network(bytes, length)), "\(bytes)/\(length)")
        }
    }

    @Test("an editor reads the networks once, also when there are none; the next editor reads them again")
    @MainActor
    func once() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        final class Reads: Sendable { let count = Mutex(0) }
        let reads = Reads()
        let h = try await UIHarness.make(profiles: [profile], attachedNetworks: {
            let isFirst = reads.count.withLock { count in
                count += 1
                return count == 1
            }
            return isFirst ? [] : [prefix("203.0.113.0/24")]
        })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let first = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(first.attachedNetworks.isEmpty && first.attachedNetworks.isEmpty && reads.count.withLock { $0 } == 1)
        let second = ProfileEditor(model: h.model, mode: .edit(profile.id))
        #expect(second.attachedNetworks == [open] && first.attachedNetworks.isEmpty && reads.count.withLock { $0 } == 2)
    }
}

@Suite("The networks this Mac is on")
struct AttachedNetworksTests {
    private static let up = IFF_UP | IFF_RUNNING | IFF_BROADCAST

    private func entry(_ interface: String = "en0", _ flags: Int32 = up, _ address: [UInt8] = [198, 51, 100, 7],
                       _ mask: [UInt8] = [255, 255, 255, 0]) -> AttachedNetworks.Entry {
        .init(interface: interface, flags: flags, address: address, mask: mask)
    }

    @Test("Wi-Fi and cable: each network once, by its range")
    func both() {
        #expect(AttachedNetworks.networks([entry(), entry("en7", Self.up, [198, 51, 100, 8]), entry("en8", Self.up, [203, 0, 113, 200], [255, 255, 255, 192])])
            == [prefix("198.51.100.0/24"), prefix("203.0.113.192/26")])
        let six: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]
        #expect(AttachedNetworks.networks([entry("en0", Self.up, six, Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8))])
            == [prefix("2001:db8:1::/64")])
    }

    @Test("not loopback, an interface that is down, any tunnel, or a link-local address")
    func leftOut() {
        let v6LinkLocal: [UInt8] = [0xfe, 0x80] + Array(repeating: 0, count: 13) + [1]
        #expect(AttachedNetworks.networks([
            entry("lo0", Self.up | IFF_LOOPBACK),
            entry("en1", IFF_BROADCAST), entry("en1", IFF_UP), entry("en1", IFF_RUNNING),
            entry("utun9", IFF_UP | IFF_RUNNING | IFF_POINTOPOINT), entry("ppp0", IFF_UP | IFF_RUNNING | IFF_POINTOPOINT),
            entry("tap0"), entry("feth1234"),
            entry("en0", Self.up, [169, 254, 3, 4], [255, 255, 0, 0]),
            entry("en0", Self.up, v6LinkLocal, Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8)),
        ]).isEmpty)
    }

    @Test("an entry that makes no sense is left out, and the others stay")
    func broken() {
        #expect(AttachedNetworks.networks([
            entry("en1", Self.up, [203, 0, 113, 1], [255, 0, 255, 0]), entry("en1", Self.up, [203, 0, 113, 1], [0, 0, 0, 0]),
            entry("en1", Self.up, [203, 0, 113, 1], []), entry("en1", Self.up, [], []), entry(),
        ]) == [prefix("198.51.100.0/24")])
    }

    @Test("the system's entries: whole addresses only, and masks also shortened or without a family")
    func decoding() {
        func read(_ bytes: [UInt8], _ family: Int32, isMask: Bool = false) -> [UInt8]? {
            // As long as the longest address, so that nothing reads past it.
            (bytes + Array(repeating: 9, count: 28 - bytes.count)).withUnsafeBytes {
                AttachedNetworks.bytes($0.baseAddress!, family: family, isMask: isMask)
            }
        }
        let four = UInt8(AF_INET), six = UInt8(AF_INET6)
        #expect(read([16, four, 0, 0, 198, 51, 100, 7], AF_INET) == [198, 51, 100, 7])
        #expect(read([28, six] + Array(repeating: 0, count: 6) + [0x20, 1] + Array(repeating: 0, count: 14), AF_INET6)
            == [0x20, 1] + Array(repeating: 0, count: 14))
        // Shortened, or of another family: no address.
        #expect(read([7, four, 0, 0, 198, 51, 100, 7], AF_INET) == nil && read([16, six, 0, 0, 198, 51, 100, 7], AF_INET) == nil)
        #expect(read([16, 0, 0, 0, 198, 51, 100, 7], AF_INET) == nil && read([20, UInt8(AF_LINK)], AF_LINK) == nil)
        // The bytes after a shortened mask are not part of it.
        #expect(read([7, four, 0, 0, 255, 255, 255, 7], AF_INET, isMask: true) == [255, 255, 255, 0])
        #expect(read([5, 0, 0, 0, 255], AF_INET, isMask: true) == [255, 0, 0, 0])
        #expect(read([16, 0] + Array(repeating: 0, count: 6) + Array(repeating: 255, count: 8), AF_INET6, isMask: true)
            == Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8))
        #expect(read([7, six, 0, 0, 255, 255, 255], AF_INET, isMask: true) == nil && read([0, 0], AF_INET, isMask: true) == nil)
        #expect(read([1, 0], AF_INET, isMask: true) == nil && read([29, six], AF_INET6, isMask: true) == nil)
    }

    @Test("reading this Mac's own list ends and gives valid ranges")
    func real() {
        for network in AttachedNetworks.read() { #expect(network.length > 0 && IPPrefix(rawValue: network.rawValue) == network) }
    }
}

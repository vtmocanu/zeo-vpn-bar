#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

enum InterfaceCaseFailure: String, Error { case noUnit, busyAccepted, disappearedEarly, remained, routeDump, routeChanged, mask }

/// Whole-table snapshots preserve destination, gateway and interface changes.
/// Only flags/expiry of other host-cache entries are normalized. Additions,
/// removals and protected routes are never hidden. Two kinds of rows may come
/// and go: link-layer neighbours, and this Mac's own IPv6 addresses on a card.
enum LaneRoutes {
    /// An IPv6 address that one of this Mac's cards has, with the hardware
    /// address of that card. macOS keeps a row for it on the loopback
    /// interface, and changes such addresses by itself.
    struct CardAddress: Hashable {
        /// As the route table prints it, with the scope of a link-local one.
        let address: String
        let hardware: [UInt8]
    }

    /// Only of the network cards in `ownAddressCards`, and never a
    /// documentation address: those are the lane's. What cannot be read is not
    /// in the set, so its rows stay in the comparison.
    static func cardAddresses() -> Set<CardAddress> {
        var entries: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&entries) == 0, let first = entries else { return [] }
        defer { freeifaddrs(first) }
        var hardware: [String: [UInt8]] = [:], addresses: [(card: String, address: String)] = []
        for entry in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let card = String(cString: entry.pointee.ifa_name)
            guard isOwnAddressCard(card), let socketAddress = entry.pointee.ifa_addr else { continue }
            let length = Int(socketAddress.pointee.sa_len)
            switch Int32(socketAddress.pointee.sa_family) {
            case AF_LINK:
                let raw = UnsafeRawBufferPointer(start: socketAddress, count: length)
                guard let data = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data),
                      let name = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_nlen),
                      let size = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_alen), length > max(name, size) else { continue }
                let start = data + Int(raw[name])
                if raw[size] == 6, start + 6 <= length { hardware[card] = Array(raw[start..<start + 6]) }
            case AF_INET6:
                var text = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                guard getnameinfo(socketAddress, socklen_t(length), &text, socklen_t(text.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
                addresses.append((card, String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)))
            default: continue
            }
        }
        return cardAddresses(hardware: hardware, addresses: addresses)
    }

    static func cardAddresses(hardware: [String: [UInt8]], addresses: [(card: String, address: String)]) -> Set<CardAddress> {
        Set(addresses.compactMap { card, address in
            guard isOwnAddressCard(card), !address.hasPrefix("2001:db8:") else { return nil }
            return hardware[card].map { CardAddress(address: address, hardware: $0) }
        })
    }

    private static let fixtureDestinations: Set<String> = ["192.0.2.10", "192.0.2.10/32", "2001:db8::10", "2001:db8::10/128"]
    private static let protectedDestinations = fixtureDestinations.union([
        "198.51.100.77", "198.51.100.77/32", "default", "0.0.0.0", "0.0.0.0/0", "::", "::/0",
    ])

    static func rows(_ dump: String, interface: String?, cardAddresses: Set<CardAddress> = []) -> Set<String> {
        Set(dump.split(separator: "\n").compactMap { line in
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard fields.count >= 4, fields[0] != "Destination" else { return nil }
            let destination = String(fields[0])
            let flags = fields[2]
            let gatewayParts = fields[1].split(separator: ":", omittingEmptySubsequences: false)
            let macGateway = gatewayParts.count == 6 && gatewayParts.allSatisfy { part in
                (1...2).contains(part.count) && part.utf8.allSatisfy {
                    (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
                }
            }
            let expiringNeighbour = fields.count == 5,
                otherInterface = String(fields[3]) != interface && (fields[3] != "lo0" || macGateway),
                neighbourFlags = flags.contains("H") && (flags.contains("W") || flags.contains("L")),
                literal = IPAddressLiteral(rawValue: destination.components(separatedBy: "%")[0]) != nil
            let unscoped = destination.components(separatedBy: "%")[0]
            let protected = protectedDestinations.contains(destination) || protectedDestinations.contains(unscoped)
            if otherInterface && neighbourFlags && literal && !protected {
                if fields.count == 4 || expiringNeighbour {
                    // A neighbour, from the raw flags: L, a link or MAC gateway, no gateway,
                    // static or blackhole flag, on none of the kept interfaces. Its R
                    // (reject) flag tracks ARP/NDP resolution and clears on its own
                    // (measured as root); on every other row R counts.
                    let linkGateway = macGateway || (fields[1].hasPrefix("link#") && fields[1].dropFirst(5).allSatisfy(\.isNumber))
                    let neighbour = flags.contains("L") && linkGateway && !flags.contains(where: { "BGS".contains($0) })
                        && !keptInterfaces.contains { fields[3].hasPrefix($0) }
                    // This Mac's own address: exactly the marks that macOS gives it.
                    // With any other, such as reject or static, or with an expiry, the row counts.
                    let own = fields[3] == "lo0" && macGateway && !expiringNeighbour && ["UHL", "UHLI"].contains(flags.filter { $0 != "i" })
                        && cardAddresses.contains(CardAddress(address: destination, hardware: gatewayParts.compactMap { UInt8($0, radix: 16) }))
                    let semantic = own ? ownAddressMark : neighbour ? neighbourMark : String(flags.filter { "BGRS".contains($0) }.sorted())
                    return [destination, String(fields[1]), "HOST-CACHE" + semantic, String(fields[3])].joined(separator: " ")
                }
            }
            return fields.joined(separator: " ")
        })
    }

    /// Without the link-layer neighbours `rows` marked: ARP and NDP add, resolve
    /// and drop them whenever a device on the local network speaks. Also without
    /// this Mac's own addresses on a card. Cloned host routes, protected
    /// destinations and the test interface always stay.
    static func withoutNeighbours(_ rows: Set<String>) -> Set<String> {
        rows.filter { !marked($0, neighbourMark) && !marked($0, ownAddressMark) }
    }

    static func ownAddresses(_ rows: Set<String>) -> Set<String> { rows.filter { marked($0, ownAddressMark) } }

    /// A change of this Mac's own addresses fails nothing, but it is named.
    static func reportOwnAddressChange(site: String, before: Set<String>, after: Set<String>) {
        let before = ownAddresses(before), after = ownAddresses(after)
        if before != after { reportDelta(site: site + "-own-addresses", before: before, after: after, testInterface: nil) }
    }

    private static func marked(_ row: String, _ mark: String) -> Bool {
        let fields = row.split(separator: " ")
        return fields.count == 4 && fields[2] == "HOST-CACHE" + mark
    }

    private static let neighbourMark = "-NEIGHBOUR", ownAddressMark = "-OWN"
    /// Loopback, tunnels and the lanes' own test interfaces: never neighbours.
    private static let keptInterfaces = ["lo", "utun", "ppp", "ipsec", "tun", "tap", "feth"]

    static func hostOnly(_ rows: Set<String>) -> Bool {
        guard !rows.isEmpty else { return false }
        return rows.allSatisfy { row in
            let fields = row.split(separator: " ")
            guard fields.count >= 4, fields[2].contains("H") else { return false }
            return fixtureDestinations.contains(String(fields[0]))
        }
    }

    /// Rows the kernel adds when IPv6 first attaches to the test interface: its
    /// link-local network and address and its multicast routes.
    static func kernelIPv6Attach(_ row: String, testInterface: String, expectedIndex: UInt32) -> Bool {
        let fields = row.split(separator: " ").map(String.init)
        guard fields.count == 4 else { return false }
        func parsed(_ text: String) -> (bytes: [UInt8], scope: String?, prefix: String?)? {
            let prefix = text.split(separator: "/", omittingEmptySubsequences: false)
            guard (1...2).contains(prefix.count), prefix.count == 1 || !prefix[1].isEmpty else { return nil }
            let scope = prefix[0].split(separator: "%", omittingEmptySubsequences: false)
            guard (1...2).contains(scope.count), scope.count == 1 || !scope[1].isEmpty else { return nil }
            var address = in6_addr()
            guard inet_pton(AF_INET6, String(scope[0]), &address) == 1 else { return nil }
            return (withUnsafeBytes(of: address) { Array($0) }, scope.count == 2 ? String(scope[1]) : nil,
                    prefix.count == 2 ? String(prefix[1]) : nil)
        }
        func linkLocal(_ bytes: [UInt8]) -> Bool { bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80 }
        func matchingLink(_ gateway: String) -> Bool {
            guard gateway.hasPrefix("link#") else { return false }
            let digits = gateway.dropFirst(5)
            return !digits.isEmpty && digits.utf8.allSatisfy { (48...57).contains($0) }
                && expectedIndex != 0 && UInt32(digits) == expectedIndex
        }
        guard let destination = parsed(fields[0]) else { return false }
        let flags = fields[2], netif = fields[3]
        if linkLocal(destination.bytes), destination.scope == testInterface {
            if destination.prefix == nil { return netif == "lo0" && flags == "UHLI" && matchingLink(fields[1]) }
            guard destination.bytes == [0xfe, 0x80] + Array(repeating: 0, count: 14),
                  destination.prefix == "64", netif == testInterface, flags == "UcI" || flags == "UCI" else { return false }
            if fields[1].hasPrefix("link#") {
                return matchingLink(fields[1])
            }
            guard let gateway = parsed(fields[1]) else { return false }
            return linkLocal(gateway.bytes) && gateway.scope == testInterface && gateway.prefix == nil
        }
        guard netif == testInterface, flags == "UmCI", destination.bytes.dropFirst(2).allSatisfy({ $0 == 0 }) else { return false }
        if !matchingLink(fields[1]) {
            guard let gateway = parsed(fields[1]), linkLocal(gateway.bytes),
                  gateway.scope == testInterface, gateway.prefix == nil else { return false }
        }
        if destination.bytes[0] != 0xff { return false }
        switch destination.bytes[1] {
        case 0: return destination.scope == nil && destination.prefix == "8"
        case 1, 2: return destination.scope == testInterface && destination.prefix == "32"
        default: return false
        }
    }

    static func ipv6Text(_ bytes: [UInt8]) -> String {
        var address = in6_addr()
        withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: bytes.prefix(16)) }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &buffer, socklen_t(buffer.count)) != nil else { return "" }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    static func validAddressDelta(before: Set<String>, after: Set<String>, testInterface: String, expectedIndex: UInt32) -> Bool {
        let before = withoutNeighbours(before), after = withoutNeighbours(after)
        let added = after.subtracting(before)
        return before.isSubset(of: after) && hostOnly(added.filter { !kernelIPv6Attach($0, testInterface: testInterface, expectedIndex: expectedIndex) })
    }

    /// After host-address removal only the interface's own IPv6 attachment may remain.
    static func validRemoval(before: Set<String>, after: Set<String>, testInterface: String, expectedIndex: UInt32) -> Bool {
        let before = withoutNeighbours(before), after = withoutNeighbours(after)
        return before.isSubset(of: after) && after.subtracting(before).allSatisfy { kernelIPv6Attach($0, testInterface: testInterface, expectedIndex: expectedIndex) }
    }

    /// A tunnel whose gateway pushed no routes: its own host address and the
    /// kernel's IPv6 attachment, and nothing else on that interface.
    static func onlyHostRows(_ rows: Set<String>, on interface: String, expectedIndex: UInt32) -> Bool {
        let own = rows.filter { row in
            let fields = row.split(separator: " ")
            return fields.count >= 4 && fields[3] == interface
        }
        return hostOnly(own.filter { !kernelIPv6Attach($0, testInterface: interface, expectedIndex: expectedIndex) })
    }

    static func requireOnlyHostRows(on interface: String) throws {
        let index = if_nametoindex(interface), rows = try capture(interface: interface)
        guard index != 0, onlyHostRows(rows, on: interface, expectedIndex: index) else {
            let own = rows.filter { $0.split(separator: " ").dropFirst(3).first.map(String.init) == interface }
            reportDelta(site: "journey-tunnel-rows", before: [], after: own, testInterface: interface)
            throw InterfaceCaseFailure.routeChanged
        }
    }

    static func requireUnchanged(site: String, before: Set<String>) throws {
        let after = try capture(interface: nil)
        guard withoutNeighbours(after) == withoutNeighbours(before) else {
            reportDelta(site: site, before: before, after: after, testInterface: nil)
            throw InterfaceCaseFailure.routeChanged
        }
        reportOwnAddressChange(site: site, before: before, after: after)
    }

    /// Whether a row that was not there before can be one of this lane's: on a
    /// tunnel unit the helper or a case may take, or on a test interface; with
    /// a documentation address; or a static host route, the kind the helper
    /// writes to keep a server outside a tunnel. Another program's row can
    /// look the same: then it counts as ours.
    static func mayBeOurs(_ row: String) -> Bool {
        let fields = row.split(separator: " ").map(String.init)
        guard fields.count >= 4 else { return true }
        // The interface, and the one an address is scoped to: a tunnel's own
        // link-local address has its row on the loopback interface.
        let scopes = fields[0...1].compactMap { $0.split(separator: "%").dropFirst().first?.split(separator: "/").first.map(String.init) }
        for name in [fields[3]] + scopes {
            if name.hasPrefix("feth") { return true }
            if name.hasPrefix("utun"), Int(name.dropFirst(4)).map({ $0 >= 256 }) ?? true { return true }
        }
        for address in fields[0...1] {
            if ["192.0.2", "198.51.100", "203.0.113", "2001:db8"].contains(where: { network in
                address == network || [".", "/", ":"].contains { address.hasPrefix(network + $0) }
            }) { return true }
        }
        return !fields[2].hasPrefix("HOST-CACHE") && fields[2].contains("H") && fields[2].contains("S")
    }

    static func ours(before: Set<String>, after: Set<String>) -> Set<String> {
        withoutNeighbours(after).subtracting(withoutNeighbours(before)).filter(mayBeOurs)
    }

    /// Nothing of this lane is left in the table. A change by another program
    /// is no error here: it is reported, and the case that saw it failed.
    static func requireNoneOfOurs(site: String, before: Set<String>) throws {
        let after = try capture(interface: nil)
        try requireNoneOfOurs(before: before, after: after) {
            reportDelta(site: site, before: before, after: $0, testInterface: nil)
        }
        if withoutNeighbours(after) == withoutNeighbours(before) { reportOwnAddressChange(site: site, before: before, after: after) }
    }

    static func requireNoneOfOurs(before: Set<String>, after: Set<String>, reportChange: (Set<String>) -> Void) throws {
        guard withoutNeighbours(after) != withoutNeighbours(before) else { return }
        reportChange(after)
        guard ours(before: before, after: after).isEmpty else { throw InterfaceCaseFailure.remained }
    }

    static func oursControls() throws {
        let theirs: Set<String> = [
            "default 198.19.10.1 UGScg en0", "198.19.10/28 link#4 UCS en0", "198.19.10.1 link#4 UHLWIir en0", "198.19.128/17 198.19.128.1 UGSc utun9",
            "192.0.20.1 link#4 UHLWI en0", "ff02::1%utun9 link#8 UHLI lo0", "198.19.10.2 aa:bb:cc:dd:ee:ff HOST-CACHE-NEIGHBOUR en0", "198.19.10.3 link#4 HOST-CACHES en0",
        ]
        let own: Set<String> = [
            "198.19.10.9 198.19.10.1 UGHS en0", "192.0.2.10 192.0.2.10 UH lo0", "203.0.113/26 link#30 UCS en5", "198.51.100.77 link#42 UHIS utun3",
            "2001:db8::/64 link#9 UC en0", "ff02::%utun256/32 link#9 UmCI utun256", "198.19.99/24 link#31 UCS feth4096",
            "198.19.98/24 192.0.2.1 UGSc en0", "ff02::1%utun256 link#9 UHLI lo0", "short row",
        ]
        let before: Set<String> = ["198.19.10.8 198.19.10.1 UGHS en0"]
        guard theirs.allSatisfy({ !mayBeOurs($0) }), own.allSatisfy(mayBeOurs),
              ours(before: before, after: theirs.union(own)) == own, ours(before: before, after: before.union(theirs)).isEmpty,
              // A row of somebody else that is gone is named, but nothing is left.
              ours(before: before, after: []).isEmpty,
              deltaRecord(site: "control", before: before, after: theirs, testInterface: nil).addedRows == "none-of-this-lane",
              deltaRecord(site: "control", before: before, after: own, testInterface: nil).addedRows == "may-be-of-this-lane"
        else { throw InterfaceCaseFailure.routeDump }
    }

    static func onlyHostRowsControls() throws {
        let name = "utun256", host = "192.0.2.10 192.0.2.10 UH utun256"
        func holds(_ dump: String) -> Bool { onlyHostRows(rows(dump, interface: name), on: name, expectedIndex: 9) }
        guard holds(host), holds(host + "\n203.0.113.0/26 link#8 UCS utun300\ndefault 198.51.100.1 UGScg en0"),
              holds(host + "\n" + ipv6Text([0xfe, 0x80] + Array(repeating: 0, count: 14)) + "%utun256/64 link#9 UCI utun256"),
              !holds(""), !holds("default 198.51.100.1 UGScg en0"), !holds("192.0.2.10 192.0.2.10 UH utun300"),
              !holds(host + "\n203.0.113.0/26 link#9 UCS utun256"), !holds(host + "\n192.0.2 link#9 US1c utun256"),
              !holds(host + "\ndefault link#9 UCSIg utun256") else { throw InterfaceCaseFailure.routeDump }
    }

    static func neighbourControls() throws {
        let name = "utun256"
        let baseline = rows("default 192.0.2.1 UGScg en0\n198.51.100.7 link#4 UHLWI en0\n2001:db8::7%en0 link#4 UHLWI en0", interface: name)
        // Resolved, expired and new neighbours, as seen on a live network.
        for row in ["198.51.100.8 aa:bb:cc:dd:ee:ff UHLWIi en0 1160", "2001:db8::8%en0 aa:bb:cc:dd:ee:ff UHLWI en0",
                    "198.51.100.9 link#4 UHLWIR en0 20"] {
            let after = rows("default 192.0.2.1 UGScg en0\n" + row, interface: name)
            guard after != baseline, withoutNeighbours(after) == withoutNeighbours(baseline) else { throw InterfaceCaseFailure.routeDump }
        }
        // Everything else still counts as a change.
        for row in ["198.51.100.8 aa:bb:cc:dd:ee:ff UHLS en0", "198.51.100.8 aa:bb:cc:dd:ee:ff UHLWB en0",
                    "198.51.100.8 aa:bb:cc:dd:ee:ff UHWI en0", "198.51.100.8 link#4 UHWIi en0", "198.51.100.8 aa:bb:cc:dd:ee:ff UGHLWI en0",
                    "198.51.100.8 link#4 UGHLWI en0", "198.51.100.8 link#9 UHLWIR utun12", "198.51.100.8 192.0.2.1 UGHS en0",
                    "198.51.100.8 192.0.2.1 UGHWIi en0", "198.51.100.8 aa:bb:cc:dd:ee:ff UHLWI lo0", "198.51.100.8 link#9 UHLWI utun12",
                    "198.51.100.8 link#9 UHLWI utun256", "198.51.100.8 link#9 UHWI ppp0", "198.51.100.8 link#9 UHLWI feth0", "198.51.100.77 aa:bb:cc:dd:ee:ff UHLWI en0",
                    "192.0.2.10 aa:bb:cc:dd:ee:ff UHLWI en0", "198.51.100.8/32 link#4 UCS en0", "198.51.100 link#4 UCS en0",
                    "default 198.51.100.1 UGScI en0"] {
            guard withoutNeighbours(baseline.union(rows(row, interface: name))) != withoutNeighbours(baseline) else { throw InterfaceCaseFailure.routeDump }
        }
        // The gateway flag alone is a change, and so is a neighbour turning into a clone.
        guard rows("198.51.100.8 link#4 UGHWI en0", interface: name) != rows("198.51.100.8 link#4 UHWI en0", interface: name),
              rows("198.51.100.8 link#4 UHLWI en0", interface: name) != rows("198.51.100.8 link#4 UHWI en0", interface: name)
        else { throw InterfaceCaseFailure.routeDump }
        // R alone counts on every row that is not a neighbour, and on none that is.
        for row in ["198.51.100.8 link#9 UHLWI ppp0", "198.51.100.8 link#9 UHLWI feth0", "198.51.100.8 link#9 UHLWI utun12",
                    "198.51.100.8 link#4 UGHLWI en0", "198.51.100.8 192.0.2.1 UGHLWI en0", "198.51.100.8 192.0.2.1 UHLWI en0",
                    "198.51.100.8 link#4 UHLS en0", "198.51.100.8 link#4 UHWI en0"] {
            guard rows(row, interface: name) != rows(row.replacingOccurrences(of: "UGH", with: "UGHR").replacingOccurrences(of: " UH", with: " UHR"), interface: name)
            else { throw InterfaceCaseFailure.routeDump }
        }
        guard rows("198.51.100.8 link#4 UHLWI en0", interface: name) == rows("198.51.100.8 link#4 UHLWIR en0", interface: name)
        else { throw InterfaceCaseFailure.routeDump }
        guard withoutNeighbours(rows("198.51.100.7 link#4 UHLWI en0", interface: name)) != withoutNeighbours(baseline)
        else { throw InterfaceCaseFailure.routeDump }
    }

    /// The Ethernet and Wi-Fi cards, with the ones that macOS makes on the
    /// Wi-Fi card for its own direct links. Not a bridge or another virtual card.
    private static let ownAddressCards = ["en", "awdl", "llw", "nan"]
    private static func isOwnAddressCard(_ name: String) -> Bool {
        let number = name.drop { !("0"..."9").contains($0) }
        return Int(number) != nil && ownAddressCards.contains(String(name.dropLast(number.count)))
    }

    static func ownAddressControls() throws {
        let card: [UInt8] = [2, 0, 0, 0, 0, 1], hardware = "2:0:0:0:0:1"
        let local = ipv6Text([0xfe, 0x80] + Array(repeating: 0, count: 13) + [1])
        let known = cardAddresses(hardware: ["en0": card, "feth0": card, "utun9": card, "bridge100": card, "en": card, "ent0": card],
                                  addresses: [("en0", "2001:2::21"), ("en0", "2001:2::22"), ("en0", local + "%en0"), ("en0", "2001:db8::10"), ("en0", "2001:db8::27"),
                                              ("feth0", "2001:2::23"), ("utun9", "2001:2::24"), ("en1", "2001:2::25"),
                                              ("bridge100", "2001:2::28"), ("en", "2001:2::29"), ("ent0", "2001:2::30")])
        let base = "default 192.0.2.1 UGScg en0\n"
        func table(_ row: String, _ cards: Set<CardAddress> = known, interface: String? = nil) -> Set<String> {
            rows(base + row, interface: interface, cardAddresses: cards)
        }
        // Gone, new and changed addresses of a card, and only these, may differ. The change can be named, without an address.
        for interface in [nil, "utun256"] {
            let old = table("2001:2::21 \(hardware) UHL lo0\n\(local)%en0 \(hardware) UHLI lo0", interface: interface)
            let new = table("2001:2::22 \(hardware) UHLIi lo0", interface: interface)
            let record = deltaRecord(site: "control", before: ownAddresses(old), after: ownAddresses(new), testInterface: nil)
            guard withoutNeighbours(old) == withoutNeighbours(new), ownAddresses(old).count == 2, ownAddresses(new).count == 1,
                  record.removed.map(\.count).reduce(0, +) == 2, record.added.map(\.count) == [1], record.addedRows == "none-of-this-lane",
                  !String(decoding: try JSONEncoder().encode(record), as: UTF8.self).contains("2001:2:"),
                  withoutNeighbours(new.union(rows("198.51.100.8 192.0.2.1 UGHS en0", interface: interface))) != withoutNeighbours(old)
            else { throw InterfaceCaseFailure.routeDump }
        }
        // Every other row still counts: another card's or nobody's address, another scope, other marks, an expiry, another gateway
        // or interface, IPv4, a network, a documentation address, and what a tunnel, a test
        // interface or any other interface than the named cards has.
        let empty = withoutNeighbours(rows(base, interface: nil))
        for row in ["2001:2::26 \(hardware) UHLI lo0", "2001:2::21 2:0:0:0:0:2 UHLI lo0", "2001:2::25 \(hardware) UHLI lo0", "\(local)%en1 \(hardware) UHLI lo0",
                    "2001:2::21 \(hardware) UHLIR lo0", "2001:2::21 \(hardware) UHLS lo0", "2001:2::21 \(hardware) UHLIB lo0",
                    "2001:2::21 \(hardware) UGHL lo0", "2001:2::21 \(hardware) UHLWI lo0", "2001:2::21 \(hardware) UH lo0", "2001:2::21 \(hardware) UHL1 lo0",
                    "2001:2::21 \(hardware) UHLI lo0 20", "2001:2::21 \(hardware) UHLI feth0", "198.51.100.21 \(hardware) UHLI lo0",
                    "2001:2::21 link#4 UHLI lo0", "2001:2::21 \(hardware) UHLI utun9", "2001:2::21/128 \(hardware) UHLI lo0",
                    "2001:db8::10 \(hardware) UHLI lo0", "2001:db8::27 \(hardware) UHLI lo0", "2001:2::23 \(hardware) UHLI lo0", "2001:2::24 \(hardware) UHLI lo0",
                    "2001:2::28 \(hardware) UHLI lo0", "2001:2::29 \(hardware) UHLI lo0", "2001:2::30 \(hardware) UHLI lo0"] {
            guard withoutNeighbours(table(row)) != empty, ownAddresses(table(row)).isEmpty else { throw InterfaceCaseFailure.routeDump }
        }
        // The direct links of the Wi-Fi card share one address and one hardware address, and change both at the same moment:
        // two rows gone, two new. Each table is read with the cards of its own moment.
        func links(_ last: UInt8, _ names: [String] = ["awdl0", "llw0"], known: [String] = ["awdl0", "llw0"]) -> Set<String> {
            let address = ipv6Text([0xfe, 0x80] + Array(repeating: 0, count: 13) + [last]), mac: [UInt8] = [2, 0, 0, 0, 0, last]
            let cards = cardAddresses(hardware: Dictionary(uniqueKeysWithValues: known.map { ($0, mac) }), addresses: known.map { ($0, address + "%" + $0) })
            return table(names.map { "\(address)%\($0) 2:0:0:0:0:\(last) UHLI lo0" }.joined(separator: "\n"), cards)
        }
        let change = deltaRecord(site: "control", before: ownAddresses(links(3)), after: ownAddresses(links(4)), testInterface: nil)
        guard links(3) != links(4), withoutNeighbours(links(3)) == withoutNeighbours(links(4)), withoutNeighbours(links(4)) == empty,
              change.removed.map(\.count) == [2], change.added.map(\.count) == [2], change.addedRows == "none-of-this-lane",
              ownAddresses(links(3, ["nan0"], known: ["nan0"])).count == 1,
              // Only one of the two is known: the other one's row counts.
              withoutNeighbours(links(4, known: ["awdl0"])).count == empty.count + 1 else { throw InterfaceCaseFailure.routeDump }
        // Without knowing the cards nothing is left out.
        guard withoutNeighbours(table("2001:2::21 \(hardware) UHLI lo0", [])) != empty else { throw InterfaceCaseFailure.routeDump }
    }

    static func rejectFlagControls() throws {
        let name = "utun256"
        guard rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIR en5 20", interface: name)
                == rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI en5", interface: name),
              rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIR en5", interface: name)
                != rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIS en5", interface: name),
              rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIR en5", interface: name)
                != rows("198.51.100.8 aa:bb:cc:dd:ee:ff UHLWI en5", interface: name),
              rows("default 192.0.2.1 UGScR en5", interface: name) != rows("default 192.0.2.1 UGSc en5", interface: name),
              rows("198.51.100.7 link#14 UHLWIR utun12", interface: name) != rows("198.51.100.7 link#14 UHLWI utun12", interface: name),
              rows("198.51.100.7 192.0.2.1 UHWIR en5", interface: name) != rows("198.51.100.7 192.0.2.1 UHWI en5", interface: name)
        else { throw InterfaceCaseFailure.routeDump }
    }

    static func attachControls() throws {
        let test = "utun256"
        // Link-local fixtures are built from bytes: the scope prefix itself is
        // the subject here, not a deployment address.
        let net = ipv6Text([0xfe, 0x80] + Array(repeating: 0, count: 14))
        let local = ipv6Text([0xfe, 0x80] + Array(repeating: 0, count: 13) + [1])
        let siteLocal = ipv6Text([0xfe, 0xc0] + Array(repeating: 0, count: 14))
        let otherLinkLocalNetwork = ipv6Text([0xfe, 0xa0] + Array(repeating: 0, count: 14))
        let documentationGateway = ipv6Text([0x20, 0x01, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [1])
        let baseline: Set<String> = ["default 192.0.2.1 UGScg en0"]
        let hosts: Set<String> = ["192.0.2.10 192.0.2.10 UH utun256", "2001:db8::10 link#9 UHL lo0"]
        let attach: Set<String> = [
            "\(net)%utun256/64 \(local)%utun256 UcI utun256", "\(local)%utun256 link#9 UHLI lo0",
            "\(net)%utun256/64 link#9 UCI utun256",
            "ff00::/8 \(local)%utun256 UmCI utun256", "ff01::%utun256/32 \(local)%utun256 UmCI utun256",
            "ff02::%utun256/32 \(local)%utun256 UmCI utun256",
            "ff02::%utun256/32 link#9 UmCI utun256",
        ]
        guard validAddressDelta(before: baseline, after: baseline.union(hosts).union(attach), testInterface: test, expectedIndex: 9),
              !validAddressDelta(before: baseline, after: baseline.union(attach), testInterface: test, expectedIndex: 9),
              validRemoval(before: baseline, after: baseline.union(attach), testInterface: test, expectedIndex: 9),
              validRemoval(before: baseline, after: baseline, testInterface: test, expectedIndex: 9),
              !validRemoval(before: baseline, after: baseline.union(hosts), testInterface: test, expectedIndex: 9)
        else { throw InterfaceCaseFailure.routeDump }
        // Keep the two new gateway controls independent of older row classes.
        for gateway in [documentationGateway, "link#10"] {
            guard !kernelIPv6Attach("ff02::%utun256/32 \(gateway) UmCI utun256", testInterface: test, expectedIndex: 9)
            else { throw InterfaceCaseFailure.routeDump }
        }
        for foreign in [
            "\(local)%utun256 link#10 UHLI lo0",
            "\(local)%utun256 2001:db8::1 UHLI lo0",
            "\(local)%utun256 \(local)%utun256 UHLI lo0",
            "not-an-address%utun256/64 link#9 UCI utun256",
            "\(siteLocal)%utun256/64 link#9 UCI utun256",
            "\(otherLinkLocalNetwork)%utun256/64 link#9 UCI utun256",
            "\(net)%utun256/48 \(local)%utun256 UcI utun256",
            "\(net)%utun256/128 link#9 UCI utun256",
            "\(net)%utun256/64 \(local)%utun256 UGcI utun256",
            "\(net)%utun256/64 2001:db8::1%utun256 UcI utun256",
            "\(net)%utun256/64 \(local)%utun256 UcI lo0",
            "\(net)%utun256/64 \(local)%utun12 UcI utun256",
            "\(net)%utun12/64 \(local)%utun256 UcI utun256",
            "\(local)%utun256/128 link#9 UHLI lo0",
            "\(net)%utun256/64 link#10 UCI utun256",
            "\(net)%utun256/64 link#bad UCI utun256",
            "\(local)%utun256/64 link#9 UCI utun256",
            "\(local)%utun256 link#9 UHLI utun256",
            "\(local)%utun256 link#9 UGHLI lo0",
            "ff00::/16 link#9 UmCI utun256",
            "ff00::%utun256/8 link#9 UmCI utun256",
            "ff01::%utun256/64 link#9 UmCI utun256",
            "ff02::%utun256/64 link#9 UmCI utun256",
            "ff03::%utun256/32 link#9 UmCI utun256",
            "ff02::1%utun256/32 link#9 UmCI utun256",
            "ff02::%utun256/32 link#9 UGmCI utun256",
            "ff02::%utun12/32 link#9 UmCI utun256",
            "ff02::%utun256/32 link#9 UmCI lo0",
            "\(net)%utun12/64 \(local)%utun12 UcI utun12", "\(local)%utun12 link#9 UHLI lo0",
            "ff00::/8 \(local)%utun12 UmCI utun12", "ff00::/8 \(local)%utun256 UmC utun256",
            "\(net)%utun256/64 \(local)%utun256 UcI en0", "2001:db8::/64 \(local)%utun256 UcI utun256",
            "ff02::%en0/32 link#4 UmCI en0", "\(local)%en0 link#4 UHLI lo0",
        ] {
            guard !kernelIPv6Attach(foreign, testInterface: test, expectedIndex: 9),
                  !validAddressDelta(before: baseline, after: baseline.union(hosts).union([foreign]), testInterface: test, expectedIndex: 9),
                  !validRemoval(before: baseline, after: baseline.union([foreign]), testInterface: test, expectedIndex: 9)
            else { throw InterfaceCaseFailure.routeDump }
        }
    }

    struct RowClass: Encodable, Hashable, Comparable {
        let family: String
        let destination: String
        let gateway: String
        let flags: String
        let interface: String
        static func < (a: Self, b: Self) -> Bool {
            (a.family, a.destination, a.gateway, a.flags, a.interface) < (b.family, b.destination, b.gateway, b.flags, b.interface)
        }
    }

    struct ClassCount: Encodable {
        let row: RowClass
        let count: Int
    }

    struct DeltaRecord: Encodable {
        let caseID = "route-delta"
        let site: String
        let added: [ClassCount]
        let removed: [ClassCount]
        /// Whether one of the added rows can be this lane's (`mayBeOurs`).
        let addedRows: String
    }

    /// Fixed categories only: no address, MAC, interface name or expiry.
    static func classify(_ row: String, testInterface: String?) -> RowClass {
        let fields = row.split(separator: " ").map(String.init)
        let destination = fields.first ?? ""
        let gateway = fields.count > 1 ? fields[1] : ""
        let flags = fields.count > 2 ? fields[2] : ""
        let interface = fields.count > 3 ? fields[3] : ""
        let unscoped = destination.components(separatedBy: "%")[0]
        let family = unscoped.contains(":") ? "ipv6" : unscoped == "default" ? "default" : "ipv4"
        let prefix = destination.split(separator: "/").dropFirst().first.flatMap { Int($0) }
        let destinationKind = unscoped == "default" ? "default"
            : fixtureDestinations.contains(destination) ? "fixture"
            : protectedDestinations.contains(unscoped) ? "protected"
            : (family == "ipv4" && prefix == 32) || (family == "ipv6" && prefix == 128) ? "host"
            : prefix != nil ? "network"
            : IPAddressLiteral(rawValue: unscoped) != nil ? "host"
            : "abbreviated-network"
        let gatewayKind = gateway.hasPrefix("link#") ? "link"
            : gateway.split(separator: ":").count == 6 && !gateway.contains(".") ? "mac"
            : IPAddressLiteral(rawValue: gateway.components(separatedBy: "%")[0]) != nil ? "address"
            : "other"
        let flagClass = flags.hasPrefix("HOST-CACHE") ? "HOST-CACHE" + flags.dropFirst(10).filter { $0.isLetter }
            : String(flags.filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(16))
        let interfaceKind = testInterface != nil && interface == testInterface ? "test"
            : interface == "lo0" ? "loopback"
            : interface.hasPrefix("utun") ? "other-tunnel"
            : "other"
        return RowClass(family: family, destination: destinationKind, gateway: gatewayKind, flags: flagClass, interface: interfaceKind)
    }

    static func deltaRecord(site: String, before: Set<String>, after: Set<String>, testInterface: String?) -> DeltaRecord {
        func counts(_ rows: Set<String>) -> [ClassCount] {
            var tally: [RowClass: Int] = [:]
            for row in rows { tally[classify(row, testInterface: testInterface), default: 0] += 1 }
            return tally.keys.sorted().map { ClassCount(row: $0, count: tally[$0]!) }
        }
        return DeltaRecord(site: site, added: counts(after.subtracting(before)), removed: counts(before.subtracting(after)),
                           addedRows: ours(before: before, after: after).isEmpty ? "none-of-this-lane" : "may-be-of-this-lane")
    }

    /// Reports a sanitized summary of the differing rows before a route check fails.
    static func reportDelta(site: String, before: Set<String>, after: Set<String>, testInterface: String?) {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let record = deltaRecord(site: site, before: before, after: after, testInterface: testInterface)
        if let bytes = try? encoder.encode(record) { _ = writeLaneReport(bytes + Data([10]), to: STDOUT_FILENO) }
    }

    static func deltaControls() throws {
        let before: Set<String> = ["default 192.0.2.1 UGScg en0", "203.0.113 203.0.113.1 UCS lo0"]
        let after = before.subtracting(["203.0.113 203.0.113.1 UCS lo0"]).union([
            "198.51.100.9 192.0.2.1 UGHW3I en0 7", "2001:db8::/64 link#9 UC utun300", "192.0.2.10 192.0.2.10 UH utun256",
        ])
        let record = deltaRecord(site: "control", before: before, after: after, testInterface: "utun256")
        let encoded = String(decoding: try JSONEncoder().encode(record), as: UTF8.self)
        guard record.added.count == 3, record.removed.count == 1,
              record.removed[0].row == RowClass(family: "ipv4", destination: "abbreviated-network", gateway: "address", flags: "UCS", interface: "loopback"),
              record.added.contains(where: { $0.row.destination == "fixture" && $0.row.interface == "test" }),
              record.added.contains(where: { $0.row.family == "ipv6" && $0.row.interface == "other-tunnel" && $0.row.destination == "network" }),
              !["192.0.2", "198.51.100", "203.0.113", "2001:db8", "en0", "utun", "link#"].contains(where: { encoded.contains($0) })
        else { throw InterfaceCaseFailure.routeDump }
    }

    static func capture(interface: String?) throws -> Set<String> {
        let dump: String
        // Before and after the table: an address that comes or goes meanwhile is known.
        let cards = cardAddresses()
        do { dump = try RootNetworkSpikeRead.output("/usr/sbin/netstat", ["-rn"], maximumBytes: 4 * 1_024 * 1_024) }
        catch { throw InterfaceCaseFailure.routeDump }
        let headers = dump.split(separator: "\n").map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }) }
            .filter { $0.first == "Destination" }
        guard !headers.isEmpty, headers.allSatisfy({ Array($0.prefix(4)) == ["Destination", "Gateway", "Flags", "Netif"] }) else {
            throw InterfaceCaseFailure.routeDump
        }
        return rows(dump, interface: interface, cardAddresses: cards.union(cardAddresses()))
    }

    static func selfTest() throws {
        let name = "utun256"
        let hosts = "192.0.2.10 192.0.2.10 UH utun256\n2001:db8::10 link#9 UHL lo0 0"
        let parsed = rows(hosts, interface: name)
        let baseline = rows("default 192.0.2.1 UG en0", interface: name)
        guard parsed.count == 2, hostOnly(parsed), !hostOnly([]),
              !hostOnly(rows("192.0.2/24 link#9 U utun256", interface: name)),
              !hostOnly(rows("2001:db8::/64 link#9 U en0", interface: name)),
              !hostOnly(rows("192.0.2.10 link#9 U utun256", interface: name)),
              !hostOnly(rows(hosts + "\ndefault 192.0.2.1 UG en0", interface: name)),
              !hostOnly(rows(hosts + "\n198.51.100.7 link#1 UH lo0", interface: name)),
              rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name)
                == rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWi en0", interface: name),
              !rows("198.51.100/24 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("198.51.100.77 aa:bb:cc:dd:ee:ff UHLW en0 20", interface: name).isEmpty,
              !rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLW utun256 20", interface: name).isEmpty
              && validAddressDelta(before: baseline, after: baseline.union(parsed), testInterface: name, expectedIndex: 9)
              && !validAddressDelta(before: baseline, after: parsed, testInterface: name, expectedIndex: 9)
              && !validAddressDelta(before: baseline, after: parsed.union(rows("default 198.51.100.1 UG en0", interface: name)), testInterface: name, expectedIndex: 9)
        else { throw InterfaceCaseFailure.routeDump }
        for (before, after) in [
            ("2001:db8::7%en0 aa:bb:cc:dd:ee:ff UHLWI en0", "2001:db8::7%en0 aa:bb:cc:dd:ee:ff UHLWIi en0"),
            ("198.51.100.7 192.0.2.1 UHWI utun12", "198.51.100.7 192.0.2.1 UHWIi utun12 30"),
            ("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI lo0", "198.51.100.7 aa:bb:cc:dd:ee:ff UHLWIi lo0 30"),
        ] {
            guard rows(before, interface: name) == rows(after, interface: name),
                  rows(before, interface: name) != rows(after.replacingOccurrences(of: "198.51.100.7", with: "198.51.100.8").replacingOccurrences(of: "2001:db8::7", with: "2001:db8::8"), interface: name),
                  !validAddressDelta(before: baseline, after: baseline.union(rows(after, interface: name)), testInterface: name, expectedIndex: 9) else { throw InterfaceCaseFailure.routeDump }
        }
        for row in ["default 192.0.2.1 UHLWI en0", "192.0.2.10 192.0.2.1 UHLWI en0",
                    "198.51.100.77 192.0.2.1 UHLWI en0", "198.51.100.7 192.0.2.1 UHLWI utun256"] {
            guard rows(row, interface: name) != rows(row + "i", interface: name),
                  rows(row, interface: name) != rows(row.replacingOccurrences(of: "UHLWI", with: "UHLWIi"), interface: name) else { throw InterfaceCaseFailure.routeDump }
        }
        for flag in ["R", "B", "S"] {
            for row in ["198.51.100.7 192.0.2.1 UHWI utun12", "198.51.100.7 aa:bb:cc:dd:ee:ff UHWI lo0"] {
                guard rows(row, interface: name) != rows(row.replacingOccurrences(of: "UHWI", with: "UHWI" + flag), interface: name) else {
                    throw InterfaceCaseFailure.routeDump
                }
            }
        }
        let loopback = "198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI lo0"
        guard rows(loopback, interface: name) != rows(loopback.replacingOccurrences(of: "aa:bb:cc:dd:ee:ff", with: "aa:bb:cc:dd:ee:01"), interface: name),
              rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLWI lo0", interface: name)
                != rows("192.0.2.10 aa:bb:cc:dd:ee:ff UHLWIi lo0", interface: name) else { throw InterfaceCaseFailure.routeDump }
        guard rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI en0 !", interface: name)
                == rows("198.51.100.7 aa:bb:cc:dd:ee:ff UHLWI en0 20", interface: name),
              rows("198.51.100.7 link#1 UHLWI lo0", interface: name)
                != rows("198.51.100.7 link#1 UHLWIi lo0 30", interface: name) else { throw InterfaceCaseFailure.routeDump }
    }
}

/// Direct production utun/ioctl checks. The runner-held and SIGKILL lifetime
/// checks remain separate; closing our descriptors alone cannot prove them.
/// `owner` gets the interface, and learns after a failed check whether the
/// interface and its routes are gone.
func rootInterfaceCases(owner: RootResources?) throws {
    guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
    let beforeCreation = try LaneRoutes.capture(interface: nil)
    let provider = POSIXTunnelInterfaces()
    var selected: (Int, any TunnelInterface)?
    for unit in 256...383 {
        do { selected = (unit, try provider.openInterface(unit: unit)); break }
        catch TunnelInterfaceError.unitBusy { continue }
    }
    guard let (unit, interface) = selected else { throw InterfaceCaseFailure.noUnit }
    owner?.record(interface)
    // Every look counts for the history: a later one that passes does not
    // undo an earlier one that failed. A change by another program fails the
    // case, but nothing of ours is left then.
    func verifyGone() throws {
        func verify() throws { try verifyInterfaceGone(interface.name.rawValue, beforeCreation: beforeCreation) }
        if let owner { try owner.history.attempt(verify) } else { try verify() }
        try LaneRoutes.requireUnchanged(site: "interface-close-whole-table", before: beforeCreation)
    }
    do { try checkInterface(interface, unit: unit, provider: provider, verifyGone: verifyGone) }
    catch {
        let failure = error
        interface.removeHostAddresses(); interface.close()
        // Now, not at the end of the lane: this Mac's own routes change.
        do { try verifyGone() }
        catch InterfaceCaseFailure.routeChanged {}
        catch { report("interface-cleanup", "fail", "owned-resource-cleanup-incomplete") }
        throw failure
    }
}

private func verifyInterfaceGone(_ name: String, beforeCreation: Set<String>) throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while if_nametoindex(name) != 0 && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
    guard if_nametoindex(name) == 0 else { throw InterfaceCaseFailure.remained }
    try LaneRoutes.requireNoneOfOurs(site: "interface-close-own-rows", before: beforeCreation)
}

private func checkInterface(
    _ interface: any TunnelInterface, unit: Int, provider: POSIXTunnelInterfaces, verifyGone: () throws -> Void
) throws {
    defer { interface.removeHostAddresses(); interface.close() }
    let name = interface.name.rawValue
    let expectedIndex = if_nametoindex(name)
    guard expectedIndex != 0 else { throw InterfaceCaseFailure.disappearedEarly }
    do {
        let unexpected = try provider.openInterface(unit: unit)
        unexpected.close()
        throw InterfaceCaseFailure.busyAccepted
    } catch TunnelInterfaceError.unitBusy {}
    let duplicate = try interface.duplicateDescriptor()
    var ownsDuplicate = true
    defer { if ownsDuplicate { Darwin.close(duplicate) } }
    let before = try LaneRoutes.capture(interface: name)
    try interface.applyHostAddresses(ipv4: IPAddressLiteral(rawValue: "192.0.2.10"),
        ipv6: IPAddressLiteral(rawValue: "2001:db8::10"), mtu: 1400)
    let afterInstallation = try LaneRoutes.capture(interface: name)
    let installed = afterInstallation.subtracting(before).subtracting(LaneRoutes.ownAddresses(afterInstallation))
    guard LaneRoutes.validAddressDelta(before: before, after: afterInstallation, testInterface: name, expectedIndex: expectedIndex),
          installed.contains(where: { $0.hasPrefix("192.0.2.10 ") || $0.hasPrefix("192.0.2.10/32 ") }),
          installed.contains(where: { $0.hasPrefix("2001:db8::10 ") || $0.hasPrefix("2001:db8::10/128 ") }) else {
        LaneRoutes.reportDelta(site: "host-address-install", before: before, after: afterInstallation, testInterface: name)
        throw InterfaceCaseFailure.routeChanged
    }
    LaneRoutes.reportOwnAddressChange(site: "host-address-install", before: before, after: afterInstallation)
    interface.removeHostAddresses()
    let afterRemoval = try LaneRoutes.capture(interface: name)
    guard LaneRoutes.validRemoval(before: before, after: afterRemoval, testInterface: name, expectedIndex: expectedIndex) else {
        LaneRoutes.reportDelta(site: "host-address-removal", before: before, after: afterRemoval, testInterface: name)
        throw InterfaceCaseFailure.routeChanged
    }
    LaneRoutes.reportOwnAddressChange(site: "host-address-removal", before: before, after: afterRemoval)
    let routeRecord = try hostRouteRecord(installed, testInterface: name, expectedIndex: expectedIndex)
    let attachRows = installed.filter { LaneRoutes.kernelIPv6Attach($0, testInterface: name, expectedIndex: expectedIndex) }.count
    interface.close()
    guard if_nametoindex(name) != 0 else { throw InterfaceCaseFailure.disappearedEarly }
    Darwin.close(duplicate)
    ownsDuplicate = false
    try verifyGone()
    _ = try reportHostRoutes(routeRecord)
    report("ipv6-attach-routes", attachRows > 0 ? "observed" : "absent", "kernel-ipv6-attachment-classes-removed-with-interface")
    report("utun-control-descriptors", "pass", "busy-and-final-descriptor-detach")
}

private struct HostRouteObservation: Encodable {
    let family: String
    let interfaceKind: String
    let interfaceIndex: UInt32
}

private struct HostRouteRecord: Encodable {
    let caseID = "host-address-routes"
    let status = "pass"
    let reason = "only-host-routes-and-kernel-ipv6-attachment-classes-added-and-removed"
    let observations: [HostRouteObservation]
}

private func hostRouteRecord(_ rows: Set<String>, testInterface: String, expectedIndex: UInt32) throws -> HostRouteRecord {
    let observations = try rows.filter { !LaneRoutes.kernelIPv6Attach($0, testInterface: testInterface, expectedIndex: expectedIndex) }.map { row in
        let fields = row.split(separator: " ")
        guard fields.count >= 4 else { throw InterfaceCaseFailure.routeDump }
        let interface = String(fields[3])
        let index = if_nametoindex(interface)
        guard index != 0 else { throw InterfaceCaseFailure.routeChanged }
        return HostRouteObservation(family: fields[0].hasPrefix("192.0.2.10") ? "ipv4" : "ipv6",
            interfaceKind: interface == testInterface ? "test-interface" : interface == "lo0" ? "loopback" : "other-interface",
            interfaceIndex: index)
    }.sorted { ($0.family, $0.interfaceIndex) < ($1.family, $1.interfaceIndex) }
    return HostRouteRecord(observations: observations)
}

private func reportHostRoutes(_ record: HostRouteRecord, to descriptor: Int32 = STDOUT_FILENO) throws -> LaneReportWriteResult {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys]
    return writeLaneReport(try encoder.encode(record) + Data([10]), to: descriptor)
}

func hostRouteReportControls() throws {
    var pair: [Int32] = [-1, -1]
    guard pipe(&pair) == 0 else { throw LaneMessageError.ioFailure }
    defer { pair.forEach { if $0 >= 0 { Darwin.close($0) } } }
    let record = HostRouteRecord(observations: [])
    guard try reportHostRoutes(record, to: pair[1]) == .written else { throw LaneMessageError.ioFailure }
    var bytes = [UInt8](repeating: 0, count: 4096)
    let count = Darwin.read(pair[0], &bytes, bytes.count)
    guard count > 0, (try JSONSerialization.jsonObject(with: Data(bytes.prefix(count)))) is [String: Any] else { throw LaneMessageError.ioFailure }
    Darwin.close(pair[0]); pair[0] = -1
    guard try reportHostRoutes(record, to: pair[1]) == .closed else { throw LaneMessageError.ioFailure }
}
#endif

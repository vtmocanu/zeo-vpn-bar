import Darwin
import VPNCore

/// What to say at a route the user added when the Mac is on a network with some
/// of the same addresses now. It only informs, names no address, and decides
/// nothing: the helper reads the networks itself at the connect and later.
enum LocalNetworkHint: Int, CaseIterable, Comparable {
    /// The route is wider than the network, whose own route normally wins.
    case includesNetwork
    /// The network is not one the helper gives way to. Which of the two gets
    /// the traffic depends on the routes macOS has.
    case mayHideNetwork
    /// The helper leaves the route to the network, or takes it out later. It
    /// does so whatever other networks there are, so this one comes first.
    case mayGoToNetwork

    /// The most serious one of all networks. Nil without an overlap, and for a
    /// route that one entry switches off as a whole. Entries that only
    /// together cover it do not count: the route is compared undivided.
    init?(route: IPPrefix, leftOut: Set<IPPrefix> = [], networks: [IPPrefix]) {
        guard !leftOut.contains(where: { $0.contains(route) }) else { return nil }
        let cases = networks.compactMap { network -> Self? in
            if network.contains(route) { return Self.isOrdinary(network) ? .mayGoToNetwork : .mayHideNetwork }
            return route.contains(network) ? .includesNetwork : nil
        }
        guard let worst = cases.max() else { return nil }
        self = worst
    }

    static func < (a: Self, b: Self) -> Bool { a.rawValue < b.rawValue }

    var text: String {
        switch self {
        case .includesNetwork:
            "This range includes the local network your Mac is on now. Addresses of that network normally stay outside this VPN."
        case .mayGoToNetwork:
            "Your Mac is on a local network with these addresses now. This VPN may not get the route, "
                + "so traffic to these addresses may go to the local network instead of through the VPN."
        case .mayHideNetwork:
            "Your Mac is on a network with these addresses now. While this VPN is connected, either devices on that network "
                + "or the VPN's machines with these addresses may not be reachable."
        }
    }

    /// A private network of ordinary size. The same rule as the helper's
    /// `LocalNetworkCollision.isOrdinary`, which is the one that counts; a test
    /// holds the limits here.
    static func isOrdinary(_ network: IPPrefix) -> Bool {
        let bytes = network.address.bytes
        guard network.address.family == .ipv4 else { return network.length >= 64 && bytes[0] & 0xfe == 0xfc }
        guard network.length >= 16 else { return false }
        return switch (bytes[0], bytes[1]) {
        case (10, _), (172, 16...31), (192, 168): true
        default: false
        }
    }
}

/// The networks this Mac is on, read once when the editor opens.
enum AttachedNetworks {
    /// One address of an interface, as the system lists it.
    struct Entry: Equatable, Sendable {
        let interface: String
        let flags: Int32
        let address: [UInt8]
        let mask: [UInt8]
    }

    /// Interfaces of tunnels that present themselves as Ethernet. Every other
    /// tunnel, Zeo's own included, is a point-to-point interface. The helper
    /// counts these two as networks; a hint about another VPN would mislead.
    static let tunnelNames = ["tap", "feth"]

    static func read() -> [IPPrefix] { networks(entries()) }

    /// Without loopback, interfaces that are down, tunnels and link-local
    /// addresses. An entry that makes no sense is left out.
    static func networks(_ entries: [Entry]) -> [IPPrefix] {
        var found: [IPPrefix] = []
        for entry in entries {
            guard entry.flags & (IFF_UP | IFF_RUNNING) == IFF_UP | IFF_RUNNING, entry.flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                  !tunnelNames.contains(where: entry.interface.hasPrefix),
                  let range = Self.range(of: entry.address, mask: entry.mask), !found.contains(range) else { continue }
            found.append(range)
        }
        return found
    }

    private static func range(of address: [UInt8], mask: [UInt8]) -> IPPrefix? {
        guard address.count == mask.count, address.count == 4 || address.count == 16 else { return nil }
        let isLinkLocal = address.count == 4 ? address.starts(with: [169, 254]) : address[0] == 0xfe && address[1] & 0xc0 == 0x80
        let bits = mask.flatMap { byte in (0..<8).map { byte & (0x80 >> UInt8($0)) != 0 } }
        let length = bits.prefix { $0 }.count
        guard !isLinkLocal, length > 0, !bits.dropFirst(length).contains(true) else { return nil }
        let text = if address.count == 4 {
            address.map(String.init).joined(separator: ".")
        } else {
            stride(from: 0, to: 16, by: 2).map { String(UInt16(address[$0]) << 8 | UInt16(address[$0 + 1]), radix: 16) }.joined(separator: ":")
        }
        return IPPrefix.typed("\(text)/\(length)")?.prefix
    }

    /// Empty when the system's list cannot be read.
    private static func entries() -> [Entry] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(first) }
        return sequence(first: first, next: { $0.pointee.ifa_next }).compactMap { pointer -> Entry? in
            let item = pointer.pointee
            guard let address = item.ifa_addr, let mask = item.ifa_netmask else { return nil }
            let family = Int32(address.pointee.sa_family)
            guard let bytes = Self.bytes(address, family: family), let maskBytes = Self.bytes(mask, family: family, isMask: true) else { return nil }
            return Entry(interface: String(cString: item.ifa_name), flags: Int32(bitPattern: item.ifa_flags), address: bytes, mask: maskBytes)
        }
    }

    /// The address part of a `sockaddr`. The system shortens a mask, and may
    /// leave its family out: what is missing is zero. An address must be whole.
    static func bytes(_ address: UnsafeRawPointer, family: Int32, isMask: Bool = false) -> [UInt8]? {
        let start: Int, size: Int, whole: Int
        switch family {
        case AF_INET: (start, size, whole) = (MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!, 4, MemoryLayout<sockaddr_in>.size)
        case AF_INET6: (start, size, whole) = (MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!, 16, MemoryLayout<sockaddr_in6>.size)
        default: return nil
        }
        // The first two bytes are the length and the family.
        let length = Int(address.load(as: UInt8.self))
        guard length >= 2, length <= whole, isMask || length == whole else { return nil }
        let given = Int32(address.load(fromByteOffset: 1, as: UInt8.self))
        guard given == family || isMask && given == AF_UNSPEC else { return nil }
        let bytes = UnsafeRawBufferPointer(start: address, count: length)
        return (start..<start + size).map { $0 < length ? bytes[$0] : 0 }
    }
}

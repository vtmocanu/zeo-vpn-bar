#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
import VPNCore

enum KernelInterfaceFailure: String, Error { case unavailable, malformed, unexpected }

struct KernelInterfaceSnapshot {
    struct Address: Hashable {
        let bytes: [UInt8]
        let netmask: [UInt8]
    }
    let addresses: Set<Address>
    let mtu: Int32

    static func read(_ name: String) throws -> Self {
        guard !name.utf8.contains(0), name.utf8.count < Int(IFNAMSIZ), if_nametoindex(name) != 0 else {
            throw KernelInterfaceFailure.unavailable
        }
        var entries: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&entries) == 0, let first = entries else { throw KernelInterfaceFailure.unavailable }
        defer { freeifaddrs(first) }
        var addresses: Set<Address> = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard String(cString: entry.pointee.ifa_name) == name, let address = entry.pointee.ifa_addr else { continue }
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            guard let mask = entry.pointee.ifa_netmask, Int32(mask.pointee.sa_family) == family else {
                throw KernelInterfaceFailure.malformed
            }
            addresses.insert(Address(bytes: try bytes(address), netmask: try bytes(mask, netmask: true)))
        }
        let mtu = name.withCString { zeovpn_lane_interface_mtu($0) }
        guard mtu > 0 else { throw KernelInterfaceFailure.unavailable }
        return Self(addresses: addresses, mtu: mtu)
    }

    private static func bytes(_ address: UnsafeMutablePointer<sockaddr>, netmask: Bool = false) throws -> [UInt8] {
        let offset: Int
        let width: Int
        let fullLength: Int
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            offset = MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!
            width = MemoryLayout<in_addr>.size
            fullLength = MemoryLayout<sockaddr_in>.size
        case AF_INET6:
            offset = MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
            width = MemoryLayout<in6_addr>.size
            fullLength = MemoryLayout<sockaddr_in6>.size
        default: throw KernelInterfaceFailure.malformed
        }
        let length = Int(address.pointee.sa_len)
        guard length >= 2, length <= fullLength, netmask || length == fullLength else { throw KernelInterfaceFailure.malformed }
        // Darwin compresses trailing zero bytes in IPv4 netmask sockaddrs.
        // Read only sa_len bytes and reconstruct omitted zero mask bytes.
        let available = max(0, min(width, length - offset))
        var result = [UInt8](repeating: 0, count: width)
        if available > 0 {
            let source = UnsafeRawBufferPointer(start: UnsafeRawPointer(address).advanced(by: offset), count: available)
            result.replaceSubrange(0..<available, with: source)
        }
        return result
    }

    /// Exactly the expected host addresses with all-ones masks. With an IPv6
    /// address expected, the kernel's own IPv6 link-local address
    /// on the interface is tolerated; nothing else is.
    func requireHostAddresses(_ expected: [IPAddressLiteral], mtu expectedMTU: Int32) throws {
        let wanted = Set(expected.map { Address(bytes: $0.bytes, netmask: Array(repeating: 255, count: $0.bytes.count)) })
        let linkLocalAllowed = expected.contains { $0.family == .ipv6 }
        let extra = addresses.subtracting(wanted)
        guard wanted.isSubset(of: addresses), mtu == expectedMTU,
              extra.allSatisfy({ linkLocalAllowed && $0.bytes.count == 16 && $0.bytes[0] == 0xfe && $0.bytes[1] & 0xc0 == 0x80 }) else {
            throw KernelInterfaceFailure.unexpected
        }
    }

    static func selfTest() throws {
        let loopback = try read("lo0")
        guard loopback.mtu > 0, !loopback.addresses.isEmpty else { throw KernelInterfaceFailure.unavailable }
        var compressed = sockaddr_in()
        compressed.sin_len = 5
        compressed.sin_family = sa_family_t(AF_INET)
        compressed.sin_addr = in_addr(s_addr: UInt32(0xff000000).bigEndian)
        let decoded = try withUnsafeMutablePointer(to: &compressed) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { try bytes($0, netmask: true) }
        }
        guard decoded == [255, 0, 0, 0] else { throw KernelInterfaceFailure.malformed }
        let address = IPAddressLiteral(rawValue: "192.0.2.10")!
        let host = Address(bytes: address.bytes, netmask: [255, 255, 255, 255])
        try Self(addresses: [host], mtu: 1400).requireHostAddresses([address], mtu: 1400)
        for invalid in [Self(addresses: [], mtu: 1400), Self(addresses: [host], mtu: 1500),
                        Self(addresses: [Address(bytes: address.bytes, netmask: [255, 255, 255, 0])], mtu: 1400),
                        Self(addresses: [host, Address(bytes: [192, 0, 2, 11], netmask: host.netmask)], mtu: 1400)] {
            do { try invalid.requireHostAddresses([address], mtu: 1400); throw KernelInterfaceFailure.malformed }
            catch KernelInterfaceFailure.unexpected {}
        }
        let v6 = IPAddressLiteral(rawValue: "2001:db8::10")!
        let v6Host = Address(bytes: v6.bytes, netmask: Array(repeating: 255, count: 16))
        let linkLocal = Address(bytes: [0xfe, 0x80] + Array(repeating: 0, count: 13) + [1],
                                netmask: Array(repeating: 255, count: 8) + Array(repeating: 0, count: 8))
        try Self(addresses: [host, v6Host], mtu: 1400).requireHostAddresses([address, v6], mtu: 1400)
        try Self(addresses: [host, v6Host, linkLocal], mtu: 1400).requireHostAddresses([address, v6], mtu: 1400)
        for invalid in [Self(addresses: [host, linkLocal], mtu: 1400),
                        Self(addresses: [host, Address(bytes: v6.bytes, netmask: linkLocal.netmask), linkLocal], mtu: 1400)] {
            do { try invalid.requireHostAddresses([address, v6], mtu: 1400); throw KernelInterfaceFailure.malformed }
            catch KernelInterfaceFailure.unexpected {}
        }
        // Without an IPv6 address expected, a link-local address is not tolerated.
        do { try Self(addresses: [host, linkLocal], mtu: 1400).requireHostAddresses([address], mtu: 1400); throw KernelInterfaceFailure.malformed }
        catch KernelInterfaceFailure.unexpected {}
        do { _ = try read("invalid\0interface"); throw KernelInterfaceFailure.malformed }
        catch KernelInterfaceFailure.unavailable {}
    }
}
#endif

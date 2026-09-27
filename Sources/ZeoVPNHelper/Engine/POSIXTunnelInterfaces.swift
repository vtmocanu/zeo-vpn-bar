import Darwin
import Foundation
import PrivilegedIPC
import VPNCore
import ZeoVPNHelperLaunch

/// Helper-created `utun` interfaces over the launch module's C primitives.
struct POSIXTunnelInterfaces: TunnelInterfaceProvider {
    func openInterface(unit: Int) throws -> any TunnelInterface {
        var name = [CChar](repeating: 0, count: Int(IFNAMSIZ) + 1)
        let descriptor = zeovpn_utun_open(Int32(unit), &name, name.count)
        guard descriptor >= 0 else {
            let code = errno
            throw code == EBUSY ? TunnelInterfaceError.unitBusy : TunnelInterfaceError.failed(errno: code)
        }
        let text = String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard let interfaceName = TunnelInterfaceName(rawValue: text), text == "utun\(unit)" else {
            Darwin.close(descriptor)
            throw TunnelInterfaceError.unexpectedName
        }
        return POSIXTunnelInterface(name: interfaceName, descriptor: descriptor)
    }
}

final class POSIXTunnelInterface: TunnelInterface, @unchecked Sendable {
    let name: TunnelInterfaceName
    private let lock = NSLock()
    private var descriptor: Int32?
    private var applied: (ipv4: [UInt8]?, ipv6: [UInt8]?) = (nil, nil)

    init(name: TunnelInterfaceName, descriptor: Int32) {
        self.name = name
        self.descriptor = descriptor
    }

    deinit {
        if let descriptor { Darwin.close(descriptor) }
    }

    func duplicateDescriptor() throws -> Int32 {
        try lock.withLock {
            guard let descriptor else { throw TunnelInterfaceError.failed(errno: EBADF) }
            let duplicate = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
            guard duplicate >= 0 else { throw TunnelInterfaceError.failed(errno: errno) }
            return duplicate
        }
    }

    /// Runs only while the control descriptor is held, so the interface
    /// being configured is the one this engine created.
    func applyHostAddresses(ipv4: IPAddressLiteral?, ipv6: IPAddressLiteral?, mtu: UInt16) throws {
        try lock.withLock {
            guard descriptor != nil else { throw TunnelInterfaceError.failed(errno: EBADF) }
            try check(zeovpn_interface_set_mtu(name.rawValue, Int32(mtu)))
            if let ipv4 {
                let bytes = ipv4.bytes
                try check(zeovpn_interface_add_ipv4(name.rawValue, bytes))
                applied.ipv4 = bytes
            }
            if let ipv6 {
                let bytes = ipv6.bytes
                try check(zeovpn_interface_add_ipv6(name.rawValue, bytes))
                applied.ipv6 = bytes
            }
        }
    }

    func removeHostAddresses() {
        lock.withLock {
            guard descriptor != nil else { return }
            if let bytes = applied.ipv4 { _ = zeovpn_interface_remove_ipv4(name.rawValue, bytes) }
            if let bytes = applied.ipv6 { _ = zeovpn_interface_remove_ipv6(name.rawValue, bytes) }
            applied = (nil, nil)
        }
    }

    func close() {
        lock.withLock {
            if let descriptor { Darwin.close(descriptor) }
            descriptor = nil
        }
    }

    private func check(_ result: Int32) throws {
        guard result == 0 else { throw TunnelInterfaceError.failed(errno: errno) }
    }
}

/// Addresses on every interface, from `getifaddrs`. A failed read is nil,
/// never an empty table.
struct POSIXInterfaceAddressTable: InterfaceAddressTable {
    func assignedAddresses(excluding interface: TunnelInterfaceName?) -> Set<IPAddressLiteral>? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        guard let first = list else { return [] }
        defer { freeifaddrs(list) }
        var found: Set<IPAddressLiteral> = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let interfaceName = String(cString: entry.pointee.ifa_name)
            guard interfaceName != interface?.rawValue, let address = entry.pointee.ifa_addr else { continue }
            if let literal = Self.literal(address) { found.insert(literal) }
        }
        return found
    }

    private static func literal(_ address: UnsafeMutablePointer<sockaddr>) -> IPAddressLiteral? {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            var value = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            guard inet_ntop(AF_INET, &value, &text, socklen_t(text.count)) != nil else { return nil }
        case AF_INET6:
            var value = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            guard inet_ntop(AF_INET6, &value, &text, socklen_t(text.count)) != nil else { return nil }
        default:
            return nil
        }
        return IPAddressLiteral(rawValue: String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }
}

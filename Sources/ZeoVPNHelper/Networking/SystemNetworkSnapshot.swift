import Darwin
import Foundation
import SystemConfiguration
import VPNCore

/// One interface address as `getifaddrs` reports it.
struct InterfaceAddressRecord: Equatable, Sendable {
    let name: String
    let flags: UInt32
    let address: IPAddressLiteral
    /// Nil when the entry carries no netmask of the address's family.
    let netmask: [UInt8]?
}

/// A connected subnet and the interface that has an address in it.
struct LocalNetwork: Hashable, Sendable {
    let prefix: IPPrefix
    let interfaceIndex: UInt32
}

enum LocalNetworks {
    enum Failure: Error, Equatable { case unreadable, unclassifiable }

    /// The connected subnets of eligible interfaces: up, running, not
    /// loopback, not point-to-point (tunnels, including the helper's, are
    /// point-to-point), bridges included. Link-local addresses are ignored.
    /// An eligible interface whose netmask cannot be read makes the whole
    /// table unclassifiable: the caller then cannot prove a LAN wins.
    static func subnets(_ records: [InterfaceAddressRecord]) throws -> [IPPrefix] {
        var result: Set<IPPrefix> = []
        for record in records {
            let eligible = record.flags & UInt32(IFF_UP) != 0 && record.flags & UInt32(IFF_RUNNING) != 0
                && record.flags & UInt32(IFF_LOOPBACK) == 0 && record.flags & UInt32(IFF_POINTOPOINT) == 0
            guard eligible, !isLinkLocal(record.address) else { continue }
            let bytes = record.address.bytes
            guard let mask = record.netmask, mask.count == bytes.count, let length = prefixLength(mask) else {
                throw Failure.unclassifiable
            }
            let network = zip(bytes, mask).map { $0 & $1 }
            guard let prefix = try? RoutePrefixArithmetic.prefix(bytes: network, length: length, family: record.address.family) else {
                throw Failure.unclassifiable
            }
            result.insert(prefix)
        }
        return result.sorted { $0.rawValue < $1.rawValue }
    }

    /// `subnets`, record by record, with each interface's index. An interface
    /// that is gone meanwhile makes the read incomplete.
    static func attached(_ records: [InterfaceAddressRecord], index: (String) -> UInt32) throws -> [LocalNetwork] {
        try records.flatMap { record in
            try subnets([record]).map { prefix in
                let interfaceIndex = index(record.name)
                guard interfaceIndex != 0 else { throw Failure.unreadable }
                return LocalNetwork(prefix: prefix, interfaceIndex: interfaceIndex)
            }
        }
    }

    static func isLinkLocal(_ address: IPAddressLiteral) -> Bool {
        let b = address.bytes
        if address.family == .ipv4 { return b.count == 4 && b[0] == 169 && b[1] == 254 }
        return b.count == 16 && b[0] == 0xfe && b[1] & 0xc0 == 0x80
    }

    /// Nil for a non-contiguous mask.
    static func prefixLength(_ mask: [UInt8]) -> Int? {
        var length = 0, ended = false
        for byte in mask {
            for bit in (0..<8).reversed() {
                let set = byte >> UInt8(bit) & 1 == 1
                if set && ended { return nil }
                if set { length += 1 } else { ended = true }
            }
        }
        return length
    }

    /// Every address entry from `getifaddrs`. Throws when the table cannot be
    /// read; never an empty table on failure.
    static func readRecords() throws -> [InterfaceAddressRecord] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw Failure.unreadable }
        defer { freeifaddrs(list) }
        var records: [InterfaceAddressRecord] = []
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let address = entry.pointee.ifa_addr, let literal = literal(address) else { continue }
            let mask = entry.pointee.ifa_netmask.flatMap { maskBytes(UnsafePointer($0), family: literal.family) }
            records.append(.init(name: String(cString: entry.pointee.ifa_name), flags: entry.pointee.ifa_flags,
                                 address: literal, netmask: mask))
        }
        return records
    }

    private static func literal(_ address: UnsafeMutablePointer<sockaddr>) -> IPAddressLiteral? {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let ok: Bool
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            ok = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { value in
                var a = value.pointee.sin_addr
                return inet_ntop(AF_INET, &a, &text, socklen_t(text.count)) != nil
            }
        case AF_INET6:
            ok = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { value in
                var a = value.pointee.sin6_addr
                // Clear a KAME-embedded scope in a link-local address.
                withUnsafeMutableBytes(of: &a) { if $0[0] == 0xfe && $0[1] & 0xc0 == 0x80 { $0[2] = 0; $0[3] = 0 } }
                return inet_ntop(AF_INET6, &a, &text, socklen_t(text.count)) != nil
            }
        default: return nil
        }
        guard ok, let end = text.firstIndex(of: 0) else { return nil }
        return IPAddressLiteral(rawValue: String(decoding: text[..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }

    /// Netmasks are often compressed (short `sa_len`); missing bytes are zero.
    /// A family other than the address's (or AF_UNSPEC, used by compressed
    /// masks) or an `sa_len` of 1 is unreadable.
    static func maskBytes(_ mask: UnsafePointer<sockaddr>, family: IPAddressLiteral.Family) -> [UInt8]? {
        let width = family == .ipv4 ? 4 : 16
        let offset = family == .ipv4 ? MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)! : MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!
        let length = Int(mask.pointee.sa_len)
        let maskFamily = Int32(mask.pointee.sa_family)
        guard length != 1, length <= (family == .ipv4 ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size),
              maskFamily == AF_UNSPEC || maskFamily == (family == .ipv4 ? AF_INET : AF_INET6) else { return nil }
        var bytes = [UInt8](repeating: 0, count: width)
        let raw = UnsafeRawPointer(mask)
        for i in 0..<width where offset + i < length { bytes[i] = raw.load(fromByteOffset: offset + i, as: UInt8.self) }
        return bytes
    }
}

enum SystemResolvers {
    enum Failure: Error, Equatable { case unreadable, malformed }
    static let key = "State:/Network/Global/DNS"

    /// The system resolvers in order, from the global DNS state. A missing
    /// value is no resolvers only when the store reports `kSCStatusNoKey`;
    /// any other status, or an unparsable value, throws, so a covering route
    /// is never planned without knowing which resolvers to protect.
    static func resolve(_ value: Any?, status: Int32) throws -> [IPAddressLiteral] {
        guard let value else {
            guard status == Int32(kSCStatusNoKey) else { throw Failure.unreadable }
            return []
        }
        guard let dictionary = value as? [String: Any] else { throw Failure.malformed }
        guard let raw = dictionary["ServerAddresses"] else { return [] }
        guard let addresses = raw as? [String] else { throw Failure.malformed }
        return try addresses.map { text in
            // Only an IPv6 link-local resolver may carry "%zone" (letters and
            // digits). The bare address is kept for coverage checks; link-local
            // ranges are never routed, so their zone is not needed there.
            let parts = text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            guard let literal = IPAddressLiteral(rawValue: parts[0]) else { throw Failure.malformed }
            if parts.count == 2 {
                let zone = parts[1].utf8
                guard literal.family == .ipv6, LocalNetworks.isLinkLocal(literal), !zone.isEmpty, zone.count <= Int(IF_NAMESIZE),
                      zone.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) })
                else { throw Failure.malformed }
            }
            return literal
        }
    }

    static func read() throws -> [IPAddressLiteral] {
        guard let store = SCDynamicStoreCreate(nil, "zeovpn-helper-resolvers" as CFString, nil, nil) else { throw Failure.unreadable }
        let value = SCDynamicStoreCopyValue(store, key as CFString)
        // SCError() must be read immediately after the call it describes.
        let status = value == nil ? SCError() : 0
        return try resolve(value, status: status)
    }
}

enum KernelRouteSnapshot {
    /// Maps kernel rows to protection-model routes with snapshot-local IDs
    /// (their position). Reject, blackhole and down rows keep their state so
    /// the model never selects them as an underlying route. A row whose next
    /// hop cannot be used as read (a gateway route without an address
    /// gateway, or an IPv6 link-local gateway whose scope is missing or names
    /// another interface) is mapped as down: it still blocks fallback to a
    /// less specific route, and never becomes usable.
    static func routes(_ rows: [KernelRoute]) -> [ProtectedRouteModel.Route] {
        rows.enumerated().map { index, row in
            let viaGateway = row.flags & UInt32(RTF_GATEWAY) != 0
            let usableHop: Bool
            switch row.gateway {
            case .address(let address, let scope):
                usableHop = viaGateway && (!LocalNetworks.isLinkLocal(address) || address.family == .ipv4
                    || (scope != 0 && scope == row.interfaceIndex))
            case .link, .none: usableHop = !viaGateway && row.gateway != .none
            }
            let state: ProtectedRouteModel.State = !row.isUp || !usableHop ? .down
                : row.isReject ? .reject : row.isBlackhole ? .blackhole : .forwarding
            let nextHop: ProtectedRouteModel.NextHop
            switch row.gateway {
            case .address(let address, _): nextHop = .address(address)
            case .link: nextHop = row.flags & UInt32(RTF_LLINFO) != 0 ? .link : .interface
            case .none: nextHop = .interface
            }
            return ProtectedRouteModel.Route(
                id: UInt64(index), prefix: row.prefix, nextHop: nextHop,
                interfaceIndex: row.interfaceIndex == 0 ? nil : row.interfaceIndex,
                scope: row.isScoped ? row.interfaceIndex : nil,
                onLink: row.flags & UInt32(RTF_GATEWAY) == 0, state: state,
                hasProtocolMarker: row.hasProtocolMarker)
        }
    }
}

import Darwin
import VPNCore

/// Pure CIDR operations, not routing policy or authority to change the network.
/// Inputs are already canonical; different address families never overlap.
enum RoutePrefixArithmetic {
    enum Failure: Error, Equatable { case invalidPrefix, invalidWorkLimit, workLimitExceeded }

    static func contains(_ container: IPPrefix, prefix: IPPrefix) -> Bool {
        container.length <= prefix.length && contains(container, address: prefix.address)
    }

    static func contains(_ container: IPPrefix, address: IPAddressLiteral) -> Bool {
        guard container.address.family == address.family else { return false }
        let network = container.address.bytes
        let candidate = address.bytes
        let wholeBytes = Int(container.length) / 8
        guard network.prefix(wholeBytes).elementsEqual(candidate.prefix(wholeBytes)) else { return false }
        let remainder = Int(container.length) % 8
        guard remainder != 0 else { return true }
        let mask = UInt8.max << (8 - remainder)
        return network[wholeBytes] & mask == candidate[wholeBytes] & mask
    }

    static func overlaps(_ first: IPPrefix, _ second: IPPrefix) -> Bool {
        contains(first, prefix: second) || contains(second, prefix: first)
    }

    /// Subtracts one prefix, returning disjoint canonical fragments in numeric
    /// network order. Adjacent fragments are not aggregated across calls.
    ///
    /// Overlapping CIDRs are nested. Each step emits the sibling of the child
    /// containing the exclusion, then follows only that child. The walk and
    /// output size are bounded by the address width (32 or 128), never the
    /// address count.
    /// A future planner must separately bound composition across prefix lists.
    static func subtract(_ include: IPPrefix, excluding exclude: IPPrefix) throws -> [IPPrefix] {
        if contains(exclude, prefix: include) { return [] }
        guard contains(include, prefix: exclude) else { return [include] }

        var path = include.address.bytes
        let excluded = exclude.address.bytes
        var fragments: [(bytes: [UInt8], prefix: IPPrefix)] = []
        fragments.reserveCapacity(Int(exclude.length - include.length))
        for bit in Int(include.length)..<Int(exclude.length) {
            let index = bit / 8
            let mask: UInt8 = 0x80 >> (bit % 8)
            var sibling = path
            if excluded[index] & mask == 0 {
                sibling[index] |= mask
            } else {
                path[index] |= mask
            }
            fragments.append((sibling, try prefix(bytes: sibling, length: bit + 1, family: include.address.family)))
        }
        return fragments.sorted { $0.bytes.lexicographicallyPrecedes($1.bytes) }.map(\.prefix)
    }

    static func prefix(bytes: [UInt8], length: Int, family: IPAddressLiteral.Family) throws -> IPPrefix {
        let width = family == .ipv4 ? 32 : 128
        guard bytes.count == width / 8, (0...width).contains(length) else { throw Failure.invalidPrefix }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let formatted = bytes.withUnsafeBytes { storage in
            inet_ntop(family == .ipv4 ? AF_INET : AF_INET6, storage.baseAddress, &text, socklen_t(text.count)) != nil
        }
        guard formatted, let end = text.firstIndex(of: 0) else { throw Failure.invalidPrefix }
        let address = String(decoding: text[..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard let result = IPPrefix(rawValue: address + "/\(length)") else { throw Failure.invalidPrefix }
        return result
    }
}

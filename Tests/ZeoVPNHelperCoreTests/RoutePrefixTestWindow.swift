import Testing
import VPNCore

/// All 31 CIDRs in a 16-slot documentation window. Membership uses integer
/// slots, not implementation bit helpers. The /62 window crosses bit 64;
/// its leaves represent /66 subnets rather than individual addresses.
enum RoutePrefixTestWindow {
    static func nodes(ipv6: Bool, leafLength: Int) throws -> [(prefix: IPPrefix, members: Set<Int>)] {
        var result: [(prefix: IPPrefix, members: Set<Int>)] = []
        for length in (leafLength - 4)...leafLength {
            let size = 1 << (leafLength - length)
            for start in stride(from: 0, to: 16, by: size) {
                let address: String
                if !ipv6 {
                    address = "192.0.2.\(start)"
                } else if leafLength == 128 {
                    address = start == 0 ? "2001:db8::" : "2001:db8::" + String(start, radix: 16)
                } else if start == 0 {
                    address = "2001:db8::"
                } else if start % 4 == 0 {
                    address = "2001:db8:0:" + String(start / 4, radix: 16) + "::"
                } else {
                    address = "2001:db8:0:" + String(start / 4, radix: 16) + ":" + String((start % 4) * 0x4000, radix: 16) + "::"
                }
                result.append((try #require(IPPrefix(rawValue: "\(address)/\(length)")), Set(start..<(start + size))))
            }
        }
        return result
    }
}

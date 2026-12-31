/// How much of the public IPv4 addresses a VPN has routes for. IPv6 is not counted:
/// most of it is not in use, so a share of it says nothing.
public enum PublicShare {
    /// From this percentage on, the app says so.
    public static let warningPercent = 5
    /// How much higher the shown, rounded percentage must be before a warning
    /// that was turned off comes back.
    public static let clearGrowth = 5

    /// The percentage of all public IPv4 addresses in `routes` that are not in
    /// `exclusions`, rounded down. Each address counts once. Routes that are
    /// too wide to be applied do not count, but such exclusions do.
    public static func percent(of routes: [IPPrefix], excluding exclusions: [IPPrefix] = []) -> Int {
        let excluded = exclusions.compactMap(range), taken = routes.filter(NetworkPolicy.isSplitRoute).compactMap(range)
        let without = notPublic + excluded
        return (size(without + taken) - size(without)) * 100 / ((1 << 32) - size(notPublic))
    }

    private typealias Block = (first: Int, end: Int)

    /// The IPv4 ranges with a purpose of their own: private, shared, local,
    /// for documentation or tests, multicast and reserved.
    private static let notPublic: [Block] = special.map { block($0.bytes, length: $0.length) }
    private static let special: [(bytes: [UInt8], length: Int)] = [
        ([0], 8), ([10], 8), ([100, 64], 10), ([127], 8), ([169, 254], 16), ([172, 16], 12), ([192, 0, 0], 24), ([192, 0, 2], 24),
        ([192, 168], 16), ([198, 18], 15), ([198, 51, 100], 24), ([203, 0, 113], 24), ([224], 3),
    ]

    private static func range(_ prefix: IPPrefix) -> Block? {
        prefix.address.family == .ipv4 ? block(prefix.address.bytes, length: Int(prefix.length)) : nil
    }

    private static func block(_ bytes: [UInt8], length: Int) -> Block {
        let first = (0..<4).reduce(0) { $0 << 8 | ($1 < bytes.count ? Int(bytes[$1]) : 0) }
        return (first, first + (1 << (32 - length)))
    }

    /// How many addresses are in at least one of the blocks.
    private static func size(_ blocks: [Block]) -> Int {
        var size = 0, position = 0
        for block in blocks.sorted(by: { $0.first < $1.first }) where block.end > position {
            size += block.end - max(block.first, position)
            position = block.end
        }
        return size
    }
}

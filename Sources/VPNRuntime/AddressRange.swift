#if ZEOVPN_ROUTE_SLICE
import VPNCore

/// One address as a number that can be compared. The families never mix: every
/// IPv4 address sorts before every IPv6 one, and neither end has a neighbour
/// in the other.
struct AddressPoint: Hashable, Comparable, Sendable {
    let isIPv6: Bool
    var high: UInt64
    var low: UInt64

    init(isIPv6: Bool, high: UInt64, low: UInt64) {
        self.isIPv6 = isIPv6
        self.high = high
        self.low = low
    }

    init(_ address: IPAddressLiteral) {
        let bytes = address.bytes
        func number(_ part: ArraySlice<UInt8>) -> UInt64 { part.reduce(0) { $0 << 8 | UInt64($1) } }
        isIPv6 = address.family == .ipv6
        high = isIPv6 ? number(bytes[..<8]) : 0
        low = isIPv6 ? number(bytes[8...]) : number(bytes[...])
    }

    var width: Int { isIPv6 ? 128 : 32 }

    static func < (a: Self, b: Self) -> Bool {
        (a.isIPv6 ? 1 : 0, a.high, a.low) < (b.isIPv6 ? 1 : 0, b.high, b.low)
    }

    /// Nil after the last address of the family.
    var next: AddressPoint? {
        if low < (isIPv6 ? .max : UInt64(UInt32.max)) { return .init(isIPv6: isIPv6, high: high, low: low + 1) }
        guard isIPv6, high < .max else { return nil }
        return .init(isIPv6: true, high: high + 1, low: 0)
    }

    /// Nil before the first address of the family.
    var previous: AddressPoint? {
        if low > 0 { return .init(isIPv6: isIPv6, high: high, low: low - 1) }
        guard high > 0 else { return nil }
        return .init(isIPv6: true, high: high - 1, low: .max)
    }

    var literal: IPAddressLiteral? {
        func bytes(_ value: UInt64, _ count: Int) -> [UInt8] {
            (0..<count).reversed().map { UInt8(truncatingIfNeeded: value >> UInt64($0 * 8)) }
        }
        return IPAddressLiteral(bytes: isIPv6 ? bytes(high, 8) + bytes(low, 8) : bytes(low, 4))
    }
}

/// A prefix as a first address and a length.
struct AddressBlock: Hashable, Sendable {
    let first: AddressPoint
    let length: Int

    init(first: AddressPoint, length: Int) {
        self.first = first
        self.length = length
    }

    init(_ prefix: IPPrefix) {
        self.init(first: AddressPoint(prefix.address), length: Int(prefix.length))
    }

    private var hostMask: (high: UInt64, low: UInt64) {
        func ones(_ count: Int) -> UInt64 { count >= 64 ? .max : (1 << UInt64(count)) - 1 }
        let bits = first.width - length
        return (ones(max(0, bits - 64)), ones(min(bits, 64)))
    }

    /// False when `first` lies inside the block instead of starting it.
    var isAligned: Bool { first.high & hostMask.high == 0 && first.low & hostMask.low == 0 }

    var range: AddressRange {
        let mask = hostMask
        return .init(first: first, last: .init(isIPv6: first.isIPv6, high: first.high | mask.high, low: first.low | mask.low))
    }

    var prefix: IPPrefix? { first.literal.flatMap { IPPrefix(rawValue: "\($0.rawValue)/\(length)") } }
}

/// Neighbouring addresses of one family, both ends included.
struct AddressRange: Hashable, Sendable {
    var first: AddressPoint
    var last: AddressPoint

    /// The largest blocks that fill the range exactly, in order.
    var blocks: [AddressBlock] {
        var blocks: [AddressBlock] = []
        var start: AddressPoint? = first
        while let from = start, from <= last {
            var block = AddressBlock(first: from, length: from.width)
            while block.length > 0 {
                let wider = AddressBlock(first: from, length: block.length - 1)
                guard wider.isAligned, wider.range.last <= last else { break }
                block = wider
            }
            blocks.append(block)
            start = block.range.last.next
        }
        return blocks
    }

    /// The fewest ranges with the same addresses, in order.
    static func joined(_ ranges: [AddressRange]) -> [AddressRange] {
        var result: [AddressRange] = []
        for range in ranges.sorted(by: { ($0.first, $0.last) < ($1.first, $1.last) }) {
            if let end = result.last?.last, range.first <= end || range.first == end.next {
                result[result.count - 1].last = max(end, range.last)
            } else {
                result.append(range)
            }
        }
        return result
    }

    /// What both have. Each list is joined.
    static func common(_ a: [AddressRange], _ b: [AddressRange]) -> [AddressRange] {
        var result: [AddressRange] = []
        var (i, j) = (0, 0)
        while i < a.count, j < b.count {
            let first = max(a[i].first, b[j].first), last = min(a[i].last, b[j].last)
            if first <= last { result.append(.init(first: first, last: last)) }
            if a[i].last < b[j].last { i += 1 } else { j += 1 }
        }
        return result
    }

    /// The addresses of this range that `removed`, a joined list, leaves.
    func subtracting(_ removed: [AddressRange]) -> [AddressRange] {
        var result: [AddressRange] = []
        var start = first
        for hole in removed where hole.last >= start {
            if hole.first > last { break }
            if hole.first > start, let end = hole.first.previous { result.append(.init(first: start, last: end)) }
            guard let after = hole.last.next, after <= last else { return result }
            start = after
        }
        result.append(.init(first: start, last: last))
        return result
    }
}
#endif

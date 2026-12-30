import VPNCore

extension RoutePrefixArithmetic {
    struct Difference: Equatable, Sendable {
        let include: IPPrefix
        let fragments: [IPPrefix]
    }

    /// Preserves include order and provenance, including duplicates and nesting.
    /// Fragments are disjoint within each include, not across includes. No
    /// adjacent fragments are aggregated and no routing policy is applied.
    ///
    /// One unit is charged per raw input prefix and per returned fragment.
    /// Unchanged includes cost one fragment; fully excluded includes cost none.
    /// A sorted-exclude traversal creates each fragment once, so accounting is
    /// independent of exclude order and sort comparisons. Exhaustion throws,
    /// never returning a partial difference. The caller chooses the limit.
    /// Exclude preparation is O(E log(E+1)); each include's search/traversal
    /// costs O(1 + log(E+1) + 128*k), for k overlapping excludes. Duplicate or
    /// nested includes repeat traversal; no global linear-work bound is claimed.
    static func subtract(includes: [IPPrefix], excluding excludes: [IPPrefix], workLimit: Int) throws -> [Difference] {
        var budget = try WorkBudget(limit: workLimit)
        try budget.consume(includes.count)
        try budget.consume(excludes.count)
        return try differences(includes: includes, excluding: excludes, budget: &budget, reuseUnchanged: false)
    }

    /// Raw inputs and prior-stage fragments have already been charged. Reuse
    /// untouched values; only newly split fragments consume this shared budget.
    static func subtractChargedInputs(includes: [IPPrefix], excluding excludes: [IPPrefix], budget: inout WorkBudget) throws -> [Difference] {
        try differences(includes: includes, excluding: excludes, budget: &budget, reuseUnchanged: true)
    }

    private static func differences(
        includes: [IPPrefix], excluding excludes: [IPPrefix], budget: inout WorkBudget, reuseUnchanged: Bool
    ) throws -> [Difference] {
        guard !includes.isEmpty else { return [] }
        let effectiveExcludes = normalizedExcludes(excludes)
        var results: [Difference] = []
        results.reserveCapacity(includes.count)
        for include in includes {
            let prepared = PreparedPrefix(include)
            let candidates = effectiveExcludes[include.address.bitWidth] ?? []
            let first = lowerBound(0..<candidates.count) { !candidates[$0].bytes.lexicographicallyPrecedes(prepared.bytes) }
            if (first < candidates.count && candidates[first].contains(prepared))
                || (first > 0 && candidates[first - 1].contains(prepared)) {
                results.append(Difference(include: include, fragments: []))
                continue
            }
            let end = lowerBound(first..<candidates.count) { prepared.end.lexicographicallyPrecedes(candidates[$0].bytes) }
            if reuseUnchanged && first == end {
                results.append(Difference(include: include, fragments: [include]))
                continue
            }
            var fragments: [IPPrefix] = []
            try complement(bytes: prepared.bytes, length: Int(include.length), family: include.address.family,
                excludes: candidates, range: first..<end, budget: &budget, fragments: &fragments)
            results.append(Difference(include: include, fragments: fragments))
        }
        return results
    }

    struct WorkBudget {
        private(set) var remaining: Int

        init(limit: Int) throws {
            guard limit >= 0 else { throw Failure.invalidWorkLimit }
            remaining = limit
        }

        mutating func consume(_ count: Int = 1) throws {
            guard count >= 0, count <= remaining else { throw Failure.workLimitExceeded }
            remaining -= count
        }
    }

    /// Cached canonical interval, also reused by logical overlap scans.
    struct PreparedPrefix {
        let prefix: IPPrefix
        let bytes: [UInt8]
        let end: [UInt8]

        init(_ prefix: IPPrefix) {
            self.prefix = prefix
            bytes = prefix.address.bytes
            var last = bytes
            for bit in Int(prefix.length)..<Int(prefix.address.bitWidth) {
                last[bit / 8] |= 0x80 >> (bit % 8)
            }
            end = last
        }

        func contains(_ other: PreparedPrefix) -> Bool {
            bytes.count == other.bytes.count && !other.bytes.lexicographicallyPrecedes(bytes)
                && !end.lexicographicallyPrecedes(other.end)
        }
    }

    private static func normalizedExcludes(_ excludes: [IPPrefix]) -> [UInt8: [PreparedPrefix]] {
        let sorted = excludes.map(PreparedPrefix.init).sorted { first, second in
            if first.bytes.count != second.bytes.count { return first.bytes.count < second.bytes.count }
            if first.bytes == second.bytes { return first.prefix.length < second.prefix.length }
            return first.bytes.lexicographicallyPrecedes(second.bytes)
        }
        var result: [UInt8: [PreparedPrefix]] = [:]
        for prefix in sorted {
            let family = prefix.prefix.address.bitWidth
            // Retained prefixes are sorted and disjoint; only the last one
            // can contain the next candidate. Ancestors sort first.
            if let last = result[family]?.last, last.contains(prefix) { continue }
            result[family, default: []].append(prefix)
        }
        return result
    }

    private static func lowerBound(_ range: Range<Int>, matching predicate: (Int) -> Bool) -> Int {
        var low = range.lowerBound
        var high = range.upperBound
        while low < high {
            let middle = low + (high - low) / 2
            if predicate(middle) { high = middle } else { low = middle + 1 }
        }
        return low
    }

    private static func complement(
        bytes: [UInt8], length: Int, family: IPAddressLiteral.Family,
        excludes: [PreparedPrefix], range: Range<Int>, budget: inout WorkBudget, fragments: inout [IPPrefix]
    ) throws {
        if range.isEmpty {
            try budget.consume()
            fragments.append(try prefix(bytes: bytes, length: length, family: family))
            return
        }
        // Every exclude in this range is inside this node. Pruning ensures an
        // exact match is the only exclude in the node; no fragments survive it.
        if excludes[range.lowerBound].prefix.length == length { return }
        guard length < bytes.count * 8 else { throw Failure.invalidPrefix }
        let index = length / 8
        let mask: UInt8 = 0x80 >> (length % 8)
        let split = lowerBound(range) { excludes[$0].bytes[index] & mask != 0 }
        var upper = bytes
        upper[index] |= mask
        // Only byte paths and index ranges exist at internal nodes. Prefixes
        // are materialized at surviving leaves, in order, with depth <= 128.
        try complement(bytes: bytes, length: length + 1, family: family,
            excludes: excludes, range: range.lowerBound..<split, budget: &budget, fragments: &fragments)
        try complement(bytes: upper, length: length + 1, family: family,
            excludes: excludes, range: split..<range.upperBound, budget: &budget, fragments: &fragments)
    }
}

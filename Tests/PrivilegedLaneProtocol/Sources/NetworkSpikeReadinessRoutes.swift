import Darwin
import Foundation

/// Measurement 18's route coverage: which destinations must select a
/// captured interface, read from `scutil --dns`. Pure.
public enum NetworkSpikeReadinessRoutes {
    /// One route lookup to make: a destination, and the interface it is
    /// scoped to (nil for an unscoped lookup).
    public struct Lookup: Equatable, Hashable, Sendable {
        public let family: Int32
        public let address: [UInt8]
        public let scope: UInt32?
        public init(family: Int32, address: [UInt8], scope: UInt32?) {
            self.family = family; self.address = address; self.scope = scope
        }
        public static let ipv4Default = Lookup(family: AF_INET, address: [0, 0, 0, 0], scope: nil)
        public static let ipv6Default = Lookup(family: AF_INET6, address: Array(repeating: 0, count: 16), scope: nil)
    }

    /// Every nameserver in `scutil --dns` output as a lookup: unscoped in the
    /// main section, scoped to the resolver's `if_index` in the scoped
    /// section. A link-local IPv6 nameserver is scoped to its zone, which
    /// must agree with its resolver's `if_index` when one is given.
    ///
    /// Framing is strict, as in the session broker's resolver parser: a
    /// blank line ends a block; every other line is a section header, a
    /// numbered resolver header, or a `key : value` line inside a resolver
    /// block. The output ends with a newline; the main section comes first
    /// and at most one scoped section follows; each section's resolvers are
    /// numbered from 1 without gaps. Each block is checked whole before it
    /// yields lookups: exactly one `flags` and one `reach` line (the last
    /// lines scutil writes for a resolver, so a cut block lacks them), at
    /// most one `if_index`, every nameserver an address, and in the scoped
    /// section at least one nameserver and exactly one `if_index`. Nil for
    /// anything else, and for output with no nameserver at all.
    public static func resolvers(_ output: String, interfaceIndex: (String) -> UInt32 = { if_nametoindex($0) }) -> [Lookup]? {
        enum Section { case main, scoped }
        struct Block {
            var servers: [(family: Int32, address: [UInt8], zone: UInt32?)] = []
            var indices: [UInt32] = []
            var flags = 0, reach = 0
        }
        guard output.hasSuffix("\n") else { return nil }
        var section: Section?
        var mainSections = 0, scopedSections = 0
        var number = 0
        var block: Block?
        var lookups: [Lookup] = []
        func close() -> Bool {
            defer { block = nil }
            guard let current = block, let section else { return true }
            guard current.indices.count <= 1, current.flags == 1, current.reach == 1 else { return false }
            let index = current.indices.first
            if section == .scoped { guard !current.servers.isEmpty, index != nil else { return false } }
            for server in current.servers {
                let scope: UInt32?
                if let zone = server.zone {
                    if let index, index != zone { return false }
                    scope = zone
                } else {
                    scope = section == .scoped ? index : nil
                }
                let lookup = Lookup(family: server.family, address: server.address, scope: scope)
                if !lookups.contains(lookup) { lookups.append(lookup) }
            }
            return true
        }
        for raw in output.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { guard close() else { return nil }; continue }
            if line == "DNS configuration" || line == "DNS configuration (for scoped queries)" {
                guard close() else { return nil }
                let next: Section = line == "DNS configuration" ? .main : .scoped
                // The main section first, then at most one scoped section.
                if next == .main { guard section == nil else { return nil }; mainSections += 1 } else {
                    guard section == .main, scopedSections == 0 else { return nil }; scopedSections += 1
                }
                section = next
                number = 0
                continue
            }
            if line.hasPrefix("resolver #") {
                let digits = line.dropFirst("resolver #".count)
                guard close(), section != nil, !digits.isEmpty, digits.allSatisfy(\.isNumber), Int(digits) == number + 1 else { return nil }
                number += 1
                block = Block()
                continue
            }
            guard block != nil, let colon = line.firstIndex(of: ":") else { return nil }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if key.hasPrefix("nameserver[") {
                guard let server = address(value, interfaceIndex: interfaceIndex) else { return nil }
                block!.servers.append(server)
            } else if key == "flags" {
                block!.flags += 1
            } else if key == "reach" {
                block!.reach += 1
            } else if key == "if_index" {
                guard let number = value.split(separator: " ").first.flatMap({ UInt32($0) }), number > 0 else { return nil }
                block!.indices.append(number)
            }
        }
        guard close(), mainSections == 1, !lookups.isEmpty else { return nil }
        return lookups
    }

    /// A nameserver address, with its zone's interface for a link-local IPv6 one.
    static func address(_ text: String, interfaceIndex: (String) -> UInt32) -> (family: Int32, address: [UInt8], zone: UInt32?)? {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return (AF_INET, withUnsafeBytes(of: &v4) { Array($0) }, nil) }
        let pieces = text.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, pieces[0], &v6) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        let linkLocal = bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80
        guard linkLocal == (pieces.count == 2) else { return nil }
        guard pieces.count == 2 else { return (AF_INET6, bytes, nil) }
        let zone = interfaceIndex(pieces[1])
        return zone > 0 ? (AF_INET6, bytes, zone) : nil
    }

    /// Covered only when every lookup selected one of the captured interfaces.
    /// An unscoped default lookup that found no route (`nil`) is accepted:
    /// it proves only that this lookup found none, not that no scoped or
    /// more specific path exists, which is why every resolver's own route
    /// is checked too. Every other lookup must have selected an interface,
    /// and at least one resolver lookup is required: an empty list proves nothing.
    public static func covered(_ selections: [(lookup: Lookup, selected: UInt32?)], captured: Set<UInt32>) -> Bool {
        guard selections.contains(where: { $0.lookup != .ipv4Default && $0.lookup != .ipv6Default }) else { return false }
        return selections.allSatisfy { entry in
            guard let selected = entry.selected else {
                return entry.lookup == .ipv4Default || entry.lookup == .ipv6Default
            }
            return captured.contains(selected)
        }
    }
}

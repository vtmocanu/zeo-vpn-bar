import Darwin
import Foundation
import VPNCore

/// Route slice, offline and unwired: the covering IPv4 `/31` loopback reject
/// guard for one resolver pair, as measurement 14 read it back. Its identity
/// is the exact prefix and the verified loopback interface index.
struct GuardRoute: Hashable, Sendable {
    let prefix: IPPrefix
    let loopbackIndex: UInt32

    init?(prefix: IPPrefix, loopbackIndex: UInt32) {
        guard prefix.address.bitWidth == 32, prefix.length == 31, (1...UInt32(UInt16.max)).contains(loopbackIndex) else { return nil }
        self.prefix = prefix
        self.loopbackIndex = loopbackIndex
    }
}

enum GuardRouteMatcher {
    /// Flags compared against the expected readback; others are bookkeeping.
    static let semanticFlags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE
        | RTF_REJECT | RTF_BLACKHOLE | RTF_DYNAMIC | RTF_MODIFIED | RTF_LOCAL | RTF_PROTO2 | RTF_PROTO3 | RTF_LLINFO
        | RTF_CLONING | RTF_PRCLONING | RTF_BROADCAST | RTF_MULTICAST | RTF_WASCLONED)
    /// What the guard reads back as: written UP, STATIC, PROTO1 and REJECT; the
    /// kernel adds PRCLONING to an IPv4 network route without HOST, CLONING or
    /// MULTICAST. Never GATEWAY, IFSCOPE or BLACKHOLE.
    static let expectedFlags = UInt32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT | RTF_PRCLONING)

    /// The guard's state in one dump. `rows` must be a complete IPv4 dump;
    /// nil (incomplete or unreadable) gives nil, so absence is never assumed.
    /// Every row for the prefix counts, scoped ones included: one exact row
    /// matches; a duplicate, scoped or otherwise different row is foreign.
    /// A match proves equality with what the helper writes, not ownership,
    /// and grants no deletion authority.
    static func observe(_ guardRoute: GuardRoute, in rows: [KernelRoute]?) -> ProtectionRouteObservation? {
        guard let rows else { return nil }
        let keyed = rows.filter { $0.prefix == guardRoute.prefix }
        guard let row = keyed.first else { return .absent }
        guard keyed.count == 1, row.flags & semanticFlags == expectedFlags, row.interfaceIndex == guardRoute.loopbackIndex,
              row.gateway == .link(index: guardRoute.loopbackIndex) else { return .foreign }
        return .matching
    }
}

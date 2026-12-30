import Darwin
import Foundation
import PrivilegedLaneSupport
import Testing

struct NetworkSpikeRouteParserTests {
    private func row(flags: Int32 = 0x8801, index: UInt16 = 7, gateway: UInt16 = 7, mask: UInt8 = 255) -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_index = index
        header.rtm_flags = flags
        header.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY | RTA_NETMASK)
        let dst: [UInt8] = [16, UInt8(AF_INET), 0, 0, 198, 51, 100, 0] + Array(repeating: 0, count: 8)
        // sockaddr_dl fields: len, family, native index, type/name/address sizes.
        var link: [UInt8] = [12, UInt8(AF_LINK), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        withUnsafeBytes(of: gateway) { link.replaceSubrange(2..<4, with: $0) }
        // Deliberately compressed AF_UNSPEC /24 netmask, padded to uint32.
        let netmask: [UInt8] = [7, 0, 0, 0, 255, 255, mask, 0]
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count + link.count + netmask.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst + link + netmask)
    }
    private func parse(_ data: Data) -> Int32 {
        data.withUnsafeBytes { zeovpn_lane_spike_route_snapshot($0.bindMemory(to: UInt8.self).baseAddress, data.count, 7, 2) }
    }

    /// A synthetic route row for the cover reducer: destination, prefix
    /// length (host routes set RTF_HOST), flags, interface and link gateway.
    private func cover(_ address: [UInt8], bits: Int, flags: Int32 = Int32(RTF_UP | RTF_STATIC), index: UInt16 = 7,
                       gateway: UInt16? = nil, mask explicit: [UInt8]? = nil) -> Data {
        let ipv6 = address.count == 16
        let host = bits == address.count * 8
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_index = index
        header.rtm_flags = flags | (host ? Int32(RTF_HOST) : 0)
        header.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY | (host ? 0 : RTA_NETMASK))
        let dst: [UInt8] = ipv6 ? [28, UInt8(AF_INET6), 0, 0, 0, 0, 0, 0] + address + [0, 0, 0, 0]
                                : [16, UInt8(AF_INET), 0, 0] + address + Array(repeating: 0, count: 8)
        var link: [UInt8] = [12, UInt8(AF_LINK), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        withUnsafeBytes(of: gateway ?? index) { link.replaceSubrange(2..<4, with: $0) }
        var mask = [UInt8](repeating: 0, count: address.count)
        for bit in 0..<bits { mask[bit / 8] |= UInt8(0x80 >> (bit % 8)) }
        if let explicit { mask = explicit }
        let netmask: [UInt8] = host ? [] : (ipv6 ? [28, UInt8(AF_INET6), 0, 0, 0, 0, 0, 0] + mask + [0, 0, 0, 0]
                                                : [16, UInt8(AF_INET), 0, 0] + mask + Array(repeating: 0, count: 8))
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count + link.count + netmask.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst + link + netmask)
    }
    private func covers(_ data: Data, id: Int32 = 1, fixtures: [UInt32] = [7]) -> (Int32, zeovpn_lane_spike_cover_report) {
        var report = zeovpn_lane_spike_cover_report()
        let result = data.withUnsafeBytes { bytes in
            fixtures.withUnsafeBufferPointer {
                zeovpn_lane_spike_cover_snapshot(bytes.bindMemory(to: UInt8.self).baseAddress, data.count, id, $0.baseAddress, UInt32($0.count), &report)
            }
        }
        return (result, report)
    }

    @Test("cover reducer classifies every row containing the server by interface, scope and usability")
    func serverCovers() {
        let server: [UInt8] = [203, 0, 113, 53]
        let physicalDefault = cover([0, 0, 0, 0], bits: 0, flags: Int32(RTF_UP | RTF_GATEWAY | RTF_STATIC), index: 4, gateway: 4)
        // Only the physical default: no fixture cover, an authoritative empty result.
        var (result, report) = covers(physicalDefault)
        #expect(result == 0 && report.complete == 1 && report.covers == 1 && report.other_unscoped == 1 && report.other_longest == 0)
        #expect(report.fixture_unscoped == 0 && report.fixture_scoped == 0 && report.fixture_longest == 255)
        // A scoped tunnel cover survives beside the physical default.
        let scopedTunnel = cover([203, 0, 113, 0], bits: 24, flags: Int32(RTF_UP | RTF_STATIC | RTF_IFSCOPE))
        (result, report) = covers(physicalDefault + scopedTunnel)
        #expect(result == 0 && report.complete == 1 && report.fixture_scoped == 1 && report.fixture_unscoped == 0 && report.fixture_longest == 24)
        // The owned host route; a link gateway naming the tunnel counts even on another rtm_index.
        (result, report) = covers(cover(server, bits: 32) + cover([203, 0, 112, 0], bits: 23, index: 9, gateway: 7))
        #expect(result == 0 && report.fixture_unscoped == 2 && report.fixture_longest == 32 && report.other_unscoped == 0)
        // Rows that do not contain the server, and unusable covers.
        (result, report) = covers(cover([198, 51, 100, 0], bits: 24) + cover([203, 0, 113, 52], bits: 32)
            + cover(server, bits: 32, flags: Int32(RTF_UP | RTF_REJECT)) + cover([203, 0, 113, 0], bits: 24, flags: Int32(RTF_UP | RTF_BLACKHOLE))
            + cover(server, bits: 32, flags: Int32(RTF_STATIC)))
        #expect(result == 0 && report.complete == 1 && report.covers == 3 && report.unusable == 3)
        #expect(report.fixture_unscoped + report.fixture_scoped + report.other_unscoped + report.other_scoped == 0)
        // Every fixture identity of the case is a fixture; others are not.
        (result, report) = covers(cover(server, bits: 32, index: 12) + cover(server, bits: 32, index: 13), fixtures: [7, 12])
        #expect(result == 0 && report.fixture_unscoped == 1 && report.other_unscoped == 1 && report.other_longest == 32)
        // Publication or association introducing a scoped cover changes the snapshot.
        let before = covers(physicalDefault).1, after = covers(physicalDefault + scopedTunnel).1
        #expect(before.fixture_scoped == 0 && after.fixture_scoped == 1)
        // IPv6: a tunnel /64 contains the second IPv6 server.
        let ipv6Server: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x54]
        (result, report) = covers(cover(Array(repeating: 0, count: 16), bits: 0, index: 4, gateway: 4)
            + cover([0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 12), bits: 64) + cover(ipv6Server, bits: 128, index: 4), id: 7)
        #expect(result == 0 && report.fixture_unscoped == 1 && report.fixture_longest == 64 && report.other_unscoped == 2 && report.other_longest == 128)
    }

    @Test("cover evidence is unknown for a truncated, malformed or unbounded dump and refuses bad identities")
    func serverCoverRefusals() {
        let valid = cover([203, 0, 113, 0], bits: 24) + cover([0, 0, 0, 0], bits: 0, index: 4)
        for count in 1..<valid.count where count != valid.count / 2 {
            let (result, report) = covers(Data(valid.prefix(count)))
            #expect(result == -1 && report.complete == 0 && report.covers == 0, "truncated at \(count)")
        }
        var noncontiguous = Array(cover([203, 0, 0, 0], bits: 8)); noncontiguous[noncontiguous.count - 10] = 0x0f
        #expect(covers(Data(noncontiguous)).0 == -1 && covers(Data(noncontiguous)).1.complete == 0)
        #expect(covers(Data()).0 == 0 && covers(Data()).1.complete == 1, "an empty table is complete evidence")
        // Malformed row contents are unknown, alone or after a valid row.
        var bare = rt_msghdr()
        bare.rtm_version = UInt8(RTM_VERSION); bare.rtm_type = UInt8(RTM_GET); bare.rtm_flags = Int32(RTF_UP | RTF_HOST)
        bare.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
        let headerOnly = withUnsafeBytes(of: bare) { Data($0) }
        var shortHost = Array(cover([203, 0, 113, 53], bits: 32)); shortHost[MemoryLayout<rt_msghdr>.size] = 6
        var foreignFamily = Array(cover([203, 0, 113, 0], bits: 24)); foreignFamily[MemoryLayout<rt_msghdr>.size + 1] = UInt8(AF_INET6)
        var noGateway = Array(cover([203, 0, 113, 0], bits: 24))
        withUnsafeBytes(of: Int32(RTA_DST | RTA_NETMASK)) { noGateway.replaceSubrange(12..<16, with: $0) }
        noGateway.removeSubrange((MemoryLayout<rt_msghdr>.size + 16)..<(MemoryLayout<rt_msghdr>.size + 28))
        withUnsafeBytes(of: UInt16(noGateway.count)) { noGateway.replaceSubrange(0..<2, with: $0) }
        var shortLink = Array(cover([203, 0, 113, 0], bits: 24)); shortLink[MemoryLayout<rt_msghdr>.size + 16] = 4
        for (name, malformed) in [("header only", headerOnly), ("short host destination", Data(shortHost)),
                                  ("foreign destination family", Data(foreignFamily)), ("no gateway", Data(noGateway)),
                                  ("short link gateway", Data(shortLink))] {
            for data in [malformed, cover([203, 0, 113, 53], bits: 32) + malformed] {
                let (result, report) = covers(data)
                #expect(result == -1 && report.complete == 0 && report.covers == 0 && report.fixture_unscoped == 0 && report.error == EPROTO, "\(name)")
            }
        }
        for (id, fixtures) in [(Int32(2), [UInt32(7)]), (1, [0]), (1, [70_000]), (1, [1, 2, 3, 4, 5])] {
            let (result, report) = covers(valid, id: id, fixtures: fixtures)
            #expect(result == -1 && report.complete == 0 && report.error == EINVAL)
        }
    }

    @Test("native dump parser requires destination, compressed mask, gateway, index and semantic flags")
    func ownershipFields() {
        #expect(parse(row()) == 1)
        #expect(parse(row(index: 8)) == 2)
        #expect(parse(row(gateway: 8)) == 2)
        #expect(parse(row(flags: 0x0801)) == 2)
        #expect(parse(row(flags: 0x8803)) == 2)
        #expect(parse(row(flags: 0x01008801)) == 2)
        #expect(parse(row(mask: 0)) == 0)
        // Kernel bookkeeping flags do not change the requested route identity.
        #expect(parse(row(flags: 0x04008841)) == 1)
    }

    @Test("native parser refuses every truncated row and malformed tail even after a matching entry")
    func malformedDump() {
        let valid = row()
        #expect(parse(Data()) == 0)
        for count in 1..<valid.count { #expect(parse(Data(valid.prefix(count))) == -1) }
        #expect(parse(valid + Data([0])) == -1)
        var bad = Array(valid); bad[2] = 255
        #expect(parse(Data(bad)) == -1)
        bad = Array(valid); bad[MemoryLayout<rt_msghdr>.size] = 255
        #expect(parse(Data(bad)) == -1)
        #expect(parse(row(index: 8) + row()) == 1)
    }

    private func report(_ data: Data, index: UInt32 = 7, prefix: Int32 = 2) -> (Int32, zeovpn_lane_spike_route_report) {
        var value = zeovpn_lane_spike_route_report()
        let result = data.withUnsafeBytes {
            zeovpn_lane_spike_route_snapshot_report($0.bindMemory(to: UInt8.self).baseAddress, data.count, index, prefix, &value)
        }
        return (result, value)
    }
    private func rows(_ value: zeovpn_lane_spike_route_report) -> [zeovpn_lane_spike_route_row] {
        withUnsafeBytes(of: value.rows) { Array($0.bindMemory(to: zeovpn_lane_spike_route_row.self)) }
    }

    @Test("the report variant decides the same state from the same dump and summarizes exact-prefix rows")
    func reportMatchesState() throws {
        for data in [Data(), row(), row(index: 8), row(gateway: 8), row(flags: 0x0801), row(mask: 0), row(index: 8) + row()] {
            #expect(report(data).0 == parse(data))
            #expect(report(data).1.state == parse(data))
        }
        let (absent, empty) = report(row(mask: 0))
        #expect(absent == 0 && empty.matching == 0 && empty.recorded == 0 && empty.stage == 0)
        // A cloned gateway row on another interface beside the owned row.
        let (state, value) = report(row(flags: 0x20803, index: 8, gateway: 8) + row())
        #expect(state == 1 && value.matching == 2 && value.recorded == 2 && value.stage == 0 && value.error == 0)
        let first = try #require(rows(value).first)
        #expect(first.index == 8 && first.flags == 0x20803 && first.gateway_family == Int32(AF_LINK) && first.gateway_index == 8)
        #expect(rows(value)[1].index == 7 && rows(value)[1].flags == 0x8801)
    }

    @Test("the report counts every exact-prefix row but records at most four")
    func reportBound() {
        let many = (0..<6).reduce(Data()) { data, offset in data + row(index: UInt16(10 + offset)) }
        let (state, value) = report(many)
        #expect(state == 2 && value.matching == 6 && value.recorded == UInt32(ZEOVPN_LANE_ROUTE_REPORT_ROWS))
        #expect(rows(value).map(\.index) == [10, 11, 12, 13])
    }

    @Test("parse and identity failures are distinguished with their errno")
    func reportStages() {
        let (parsed, malformed) = report(row() + Data([0]))
        #expect(parsed == -1 && malformed.state == -1 && malformed.stage == Int32(ZEOVPN_LANE_ROUTE_STAGE_PARSE) && malformed.error == EOVERFLOW)
        let (refused, invalid) = report(row(), index: 0)
        #expect(refused == -1 && invalid.stage == Int32(ZEOVPN_LANE_ROUTE_STAGE_IDENTITY) && invalid.error == EINVAL)
        let (unknown, prefix) = report(row(), prefix: 9)
        #expect(unknown == -1 && prefix.stage == Int32(ZEOVPN_LANE_ROUTE_STAGE_IDENTITY) && prefix.error == EINVAL)
    }

    /// An exact host row for prefix 0 (198.51.100.53/32), or prefix 5
    /// (2001:db8::53/128) when `ipv6`, with an IP or link-layer gateway.
    private func hostRow(flags: Int32, index: UInt16, linkGateway: UInt16? = nil, ipv6: Bool = false) -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_index = index
        header.rtm_flags = flags
        header.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY)
        let dst: [UInt8] = ipv6
            ? [28, UInt8(AF_INET6), 0, 0, 0, 0, 0, 0, 0x20, 0x01, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x53] + Array(repeating: 0, count: 4)
            : [16, UInt8(AF_INET), 0, 0, 198, 51, 100, 53] + Array(repeating: 0, count: 8)
        var gateway: [UInt8]
        if let linkGateway {
            gateway = [12, UInt8(AF_LINK), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            withUnsafeBytes(of: linkGateway) { gateway.replaceSubrange(2..<4, with: $0) }
        } else {
            gateway = ipv6 ? [28, UInt8(AF_INET6)] + Array(repeating: 0, count: 26) : [16, UInt8(AF_INET), 0, 0, 192, 0, 2, 1] + Array(repeating: 0, count: 8)
        }
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count + gateway.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst + gateway)
    }
    private let clone = Int32(RTF_UP | RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE | RTF_WASCLONED | RTF_IFREF)
    private let owned = Int32(RTF_UP | RTF_HOST | RTF_STATIC | RTF_PROTO1)

    @Test("a kernel-cloned IPv4 host route scoped to another interface is ignored and counted, never owned")
    func scopedCloneIsIgnored() throws {
        let other = hostRow(flags: clone, index: 4)
        let mine = hostRow(flags: owned, index: 7, linkGateway: 7)
        // Clone alone, and after the owned route is removed: absent.
        let (alone, aloneReport) = report(other, prefix: 0)
        #expect(alone == 0 && aloneReport.ignored == 1 && aloneReport.matching == 1)
        #expect(rows(aloneReport).first?.ignored_scoped_clone == 1)
        // Clone plus the owned route, in either order: matches.
        #expect(report(other + mine, prefix: 0).0 == 1)
        #expect(report(mine + other, prefix: 0).0 == 1)
        #expect(report(mine + other, prefix: 0).1.ignored == 1)
        // A malformed dump stays unavailable even with a clone first.
        #expect(report(other + Data([0]), prefix: 0).0 == -1)
    }

    @Test("rows outside the observed clone shape still conflict")
    func scopedCloneShapeIsNarrow() {
        func state(_ data: Data, prefix: Int32 = 0) -> Int32 { report(data, prefix: prefix).0 }
        #expect(state(hostRow(flags: clone, index: 7)) == 2)                                     // expected interface
        #expect(state(hostRow(flags: clone & ~Int32(RTF_IFSCOPE), index: 4)) == 2)               // unscoped
        #expect(state(hostRow(flags: clone & ~Int32(RTF_WASCLONED), index: 4)) == 2)             // not cloned
        for extra in [RTF_STATIC, RTF_PROTO1, RTF_REJECT, RTF_BLACKHOLE, RTF_LOCAL, RTF_DYNAMIC, RTF_MODIFIED] {
            #expect(state(hostRow(flags: clone | Int32(extra), index: 4)) == 2)
        }
        #expect(state(hostRow(flags: clone, index: 4, linkGateway: 4)) == 2)                     // link gateway
        #expect(state(hostRow(flags: clone, index: 0)) == 2)                                     // no index
        #expect(state(hostRow(flags: clone, index: 4, ipv6: true), prefix: 5) == 2)              // IPv6 not exempted
    }

    @Test("the root-only inspect entry point refuses a desktop caller as an identity failure")
    func inspectRequiresRoot() {
        guard getuid() != 0 else { return }
        var value = zeovpn_lane_spike_route_report()
        #expect(zeovpn_lane_spike_route_inspect("utun256", 7, 0, &value) == -1)
        #expect(value.state == -1 && value.stage == Int32(ZEOVPN_LANE_ROUTE_STAGE_IDENTITY) && value.error == EPERM)
    }

    private func guardState(_ data: Data, loopback: UInt32 = 1, id: Int32 = 8) -> Int32 {
        data.withUnsafeBytes { zeovpn_lane_spike_guard_snapshot($0.bindMemory(to: UInt8.self).baseAddress, data.count, loopback, id) }
    }
    private let guardFlags = Int32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT)
    /// The kernel adds RTF_PRCLONING to the installed /31 (XNU in_addroute).
    private let observedGuard = Int32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT | RTF_PRCLONING)

    @Test("guard id 11 owns only the exact 198.51.100.52/31 lo0 reject row; the second pair's row is another key")
    func firstPairGuard() {
        let first: [UInt8] = [198, 51, 100, 52]
        let exact = cover(first, bits: 31, flags: observedGuard, index: 1)
        #expect(guardState(Data(), id: 11) == 0 && guardState(exact, id: 11) == 1)
        #expect(guardState(cover([203, 0, 113, 52], bits: 31, flags: observedGuard, index: 1), id: 11) == 0)
        #expect(guardState(exact, id: 8) == 0)
        #expect(guardState(cover([198, 51, 100, 53], bits: 32, flags: guardFlags, index: 1), id: 11) == 0)
        #expect(guardState(cover(first, bits: 31, flags: guardFlags, index: 1), id: 11) == 2)
        #expect(guardState(exact + exact, id: 11) == 2)
        // A scoped row for the same /31 prefix is a conflict, as preflight counts it.
        #expect(guardState(cover(first, bits: 31, flags: observedGuard | Int32(RTF_IFSCOPE), index: 1), id: 11) == 2)
        #expect(guardState(exact, id: 10) == -1 && guardState(exact, id: 12) == -1)
    }

    @Test("the guard parser owns only one exact unscoped lo0 reject row for the /31 and refuses foreign or duplicate rows")
    func guardOwnership() {
        let pair: [UInt8] = [203, 0, 113, 52]
        let exact = cover(pair, bits: 31, flags: observedGuard, index: 1)
        #expect(guardState(Data()) == 0)
        #expect(guardState(exact) == 1)
        // Neighbouring prefixes are other kernel keys: the server /32, the
        // neighbour /32, the /30 and the second network /24.
        #expect(guardState(cover([203, 0, 113, 53], bits: 32, flags: guardFlags, index: 1)) == 0)
        #expect(guardState(cover(pair, bits: 32, flags: guardFlags, index: 1)) == 0)
        #expect(guardState(cover(pair, bits: 30, flags: guardFlags, index: 1)) == 0)
        #expect(guardState(cover([203, 0, 113, 0], bits: 24, index: 7)) == 0)
        #expect(guardState(cover([203, 0, 113, 53], bits: 32, index: 7) + exact) == 1)
        // Interface, gateway and every semantic flag are pinned.
        // The written flags alone are not what the kernel installs.
        #expect(guardState(cover(pair, bits: 31, flags: guardFlags, index: 1)) == 2)
        #expect(guardState(cover(pair, bits: 31, flags: observedGuard, index: 2)) == 2)
        #expect(guardState(cover(pair, bits: 31, flags: observedGuard, index: 1, gateway: 2)) == 2)
        #expect(guardState(cover(pair, bits: 31, flags: observedGuard & ~Int32(RTF_REJECT), index: 1)) == 2)
        #expect(guardState(cover(pair, bits: 31, flags: observedGuard & ~Int32(RTF_PROTO1), index: 1)) == 2)
        for extra in [RTF_BLACKHOLE, RTF_GATEWAY, RTF_IFSCOPE, RTF_DYNAMIC, RTF_MODIFIED, RTF_LOCAL, RTF_PROTO2, RTF_PROTO3,
                      RTF_LLINFO, RTF_CLONING, RTF_BROADCAST, RTF_MULTICAST] {
            #expect(guardState(cover(pair, bits: 31, flags: observedGuard | Int32(extra), index: 1)) == 2)
        }
        // An owned row never hides a foreign or duplicate row for the prefix.
        #expect(guardState(exact + exact) == 2)
        #expect(guardState(exact + cover(pair, bits: 31, index: 7)) == 2)
        #expect(guardState(cover(pair, bits: 31, index: 7) + exact) == 2)
        // A malformed tail after an exact row is unavailable, not owned.
        #expect(guardState(exact + Data([0, 1, 2])) == -1 && errno == EOVERFLOW)
        // A generated (cloned) row is never the guard.
        #expect(guardState(cover(pair, bits: 31, flags: observedGuard | Int32(RTF_WASCLONED), index: 1)) == 2)
        // Internally malformed rows make the whole dump unknown, alone or after an exact guard.
        for malformed in [headerOnly(), shortDestination(), cover(pair, bits: 31, flags: observedGuard, index: 1, mask: [255, 0, 255, 254]),
                          cover([198, 51, 100, 0], bits: 24, index: 7, mask: [255, 255, 0, 255]), noGateway()] {
            for dump in [malformed, exact + malformed, malformed + exact] {
                #expect(guardState(dump) == -1 && errno == EPROTO)
            }
        }
    }
    /// A correctly sized route message carrying no addresses.
    private func headerOnly() -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION); header.rtm_type = UInt8(RTM_GET); header.rtm_index = 1
        header.rtm_flags = Int32(RTF_UP); header.rtm_addrs = 0
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
        return withUnsafeBytes(of: header) { Data($0) }
    }
    /// A destination sockaddr too short to hold an IPv4 address, then a link gateway.
    private func shortDestination() -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION); header.rtm_type = UInt8(RTM_GET); header.rtm_index = 1
        header.rtm_flags = Int32(RTF_UP | RTF_HOST); header.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY)
        let dst: [UInt8] = [4, UInt8(AF_INET), 0, 0]
        let link: [UInt8] = [12, UInt8(AF_LINK), 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count + link.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst + link)
    }
    /// A full destination with no gateway.
    private func noGateway() -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION); header.rtm_type = UInt8(RTM_GET); header.rtm_index = 1
        header.rtm_flags = Int32(RTF_UP | RTF_HOST); header.rtm_addrs = Int32(RTA_DST)
        let dst: [UInt8] = [16, UInt8(AF_INET), 0, 0, 203, 0, 113, 52] + Array(repeating: 0, count: 8)
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst)
    }

    @Test("guard targets are closed: ids 8 and 9 only for the guard path, never for tunnel routes, covers or server lookups")
    func guardTargetsAreClosed() {
        let exact = cover([203, 0, 113, 52], bits: 31, flags: guardFlags, index: 1)
        for id: Int32 in [-1, 0, 1, 7, 10] { #expect(guardState(exact, id: id) == -1 && errno == EINVAL) }
        for id: Int32 in [8, 9] {
            #expect(exact.withUnsafeBytes { zeovpn_lane_spike_route_snapshot($0.bindMemory(to: UInt8.self).baseAddress, exact.count, 1, id) } == -1)
            #expect(covers(exact, id: id).0 == -1)
            #expect(scopedState(exact, id: id) == -1 && errno == EINVAL)
        }
        for loopback: UInt32 in [0, 65_536] { #expect(guardState(exact, loopback: loopback) == -1 && errno == EINVAL) }
        #expect(exact.withUnsafeBytes { zeovpn_lane_spike_route_snapshot($0.bindMemory(to: UInt8.self).baseAddress, exact.count, 1, 8) } == -1)
        #expect(errno == EINVAL)
        #expect(covers(exact, id: 8).0 == -1)
        guard getuid() != 0 else { return }
        #expect(zeovpn_lane_spike_guard_state(1, 8) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spike_guard_write(1, 8, 1) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spike_route_write("utun256", 7, 8, 1) == -1 && errno == EPERM)
    }

    // MARK: Measurement 13: host guard (id 9) and scoped tunnel route

    private let hostGuard = Int32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_REJECT)
    private let scopedRoute = Int32(RTF_UP | RTF_STATIC | RTF_PROTO1 | RTF_IFSCOPE)
    private func scopedState(_ data: Data, index: UInt32 = 7, id: Int32 = 1) -> Int32 {
        data.withUnsafeBytes { zeovpn_lane_spike_scoped_route_snapshot($0.bindMemory(to: UInt8.self).baseAddress, data.count, index, id) }
    }

    @Test("the host guard owns one exact unscoped lo0 reject for 203.0.113.53/32, frozen to its written flags; scoped rows are other keys")
    func hostGuardOwnership() {
        let server: [UInt8] = [203, 0, 113, 53]
        // cover() adds RTF_HOST for a /32.
        let exact = cover(server, bits: 32, flags: hostGuard, index: 1)
        let tunnelScoped = cover(server, bits: 32, flags: scopedRoute, index: 7)
        #expect(guardState(Data(), id: 9) == 0)
        #expect(guardState(exact, id: 9) == 1)
        // The scoped tunnel row it must coexist with is another key, before or after it.
        #expect(guardState(tunnelScoped, id: 9) == 0)
        #expect(guardState(tunnelScoped + exact, id: 9) == 1 && guardState(exact + tunnelScoped, id: 9) == 1)
        // The /31 pilot and the neighbour host are other prefixes.
        #expect(guardState(cover([203, 0, 113, 52], bits: 31, flags: observedGuard, index: 1), id: 9) == 0)
        #expect(guardState(cover([203, 0, 113, 52], bits: 32, flags: hostGuard, index: 1), id: 9) == 0)
        // An unscoped tunnel route for the host is a foreign row in the key.
        #expect(guardState(cover(server, bits: 32, flags: Int32(RTF_UP | RTF_STATIC | RTF_PROTO1), index: 7), id: 9) == 2)
        // Readback is frozen: no kernel flag is assumed, every semantic flag and the interface are pinned.
        for extra in [RTF_PRCLONING, RTF_BLACKHOLE, RTF_GATEWAY, RTF_DYNAMIC, RTF_MODIFIED, RTF_LOCAL, RTF_PROTO2, RTF_PROTO3,
                      RTF_LLINFO, RTF_CLONING, RTF_BROADCAST, RTF_MULTICAST, RTF_WASCLONED] {
            #expect(guardState(cover(server, bits: 32, flags: hostGuard | Int32(extra), index: 1), id: 9) == 2)
        }
        #expect(guardState(cover(server, bits: 32, flags: hostGuard & ~Int32(RTF_REJECT), index: 1), id: 9) == 2)
        #expect(guardState(cover(server, bits: 32, flags: hostGuard, index: 2), id: 9) == 2)
        #expect(guardState(cover(server, bits: 32, flags: hostGuard, index: 1, gateway: 2), id: 9) == 2)
        #expect(guardState(exact + exact, id: 9) == 2)
        // The /31 pilot's own key is unchanged: a host guard row is not part of it.
        #expect(guardState(exact) == 0)
    }

    @Test("the scoped tunnel route owns one exact row in its (host, scope) key, frozen to its written flags")
    func scopedRouteOwnership() {
        let server: [UInt8] = [203, 0, 113, 53]
        let exact = cover(server, bits: 32, flags: scopedRoute, index: 7)
        let guardRow = cover(server, bits: 32, flags: hostGuard, index: 1)
        #expect(scopedState(Data()) == 0)
        #expect(scopedState(exact) == 1)
        // The unscoped guard and an unscoped tunnel row are other keys; so is a row scoped elsewhere.
        #expect(scopedState(guardRow + exact) == 1 && scopedState(exact + guardRow) == 1)
        #expect(scopedState(cover(server, bits: 32, flags: Int32(RTF_UP | RTF_STATIC | RTF_PROTO1), index: 7)) == 0)
        #expect(scopedState(cover(server, bits: 32, flags: scopedRoute, index: 4)) == 0)
        #expect(scopedState(cover(server, bits: 32, flags: scopedRoute, index: 7), index: 8) == 0)
        // In the key: any other flag, gateway or a duplicate is a changed row, never owned.
        for extra in [RTF_PRCLONING, RTF_REJECT, RTF_BLACKHOLE, RTF_GATEWAY, RTF_DYNAMIC, RTF_MODIFIED, RTF_LOCAL, RTF_PROTO2,
                      RTF_PROTO3, RTF_LLINFO, RTF_CLONING, RTF_BROADCAST, RTF_MULTICAST, RTF_WASCLONED] {
            #expect(scopedState(cover(server, bits: 32, flags: scopedRoute | Int32(extra), index: 7)) == 2)
        }
        #expect(scopedState(cover(server, bits: 32, flags: scopedRoute & ~Int32(RTF_PROTO1), index: 7)) == 2)
        #expect(scopedState(cover(server, bits: 32, flags: scopedRoute, index: 7, gateway: 8)) == 2)
        #expect(scopedState(exact + exact) == 2)
        // The neighbour host is another prefix.
        #expect(scopedState(cover([203, 0, 113, 52], bits: 32, flags: scopedRoute, index: 7)) == 0)
        // A malformed tail is unavailable, not owned; identities are closed.
        #expect(scopedState(exact + Data([0, 1, 2])) == -1 && errno == EOVERFLOW)
        // Any row that cannot be classified makes the dump unknown: alone, around an owned row,
        // and in another prefix or scope.
        let malformedRows = [headerOnly(), shortDestination(), noGateway(),
                             cover(server, bits: 31, flags: scopedRoute, index: 7, mask: [255, 0, 255, 254]),
                             cover([198, 51, 100, 0], bits: 24, index: 4, mask: [255, 255, 0, 255])]
        for malformed in malformedRows {
            for dump in [malformed, exact + malformed, malformed + exact] {
                #expect(scopedState(dump) == -1 && errno == EPROTO)
            }
        }
        for id: Int32 in [-1, 0, 2, 5, 8, 9] { #expect(scopedState(exact, id: id) == -1 && errno == EINVAL) }
        for index: UInt32 in [0, 65_536] { #expect(scopedState(exact, index: index) == -1 && errno == EINVAL) }
        guard getuid() != 0 else { return }
        #expect(zeovpn_lane_spike_scoped_route_state("utun256", 7, 1) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spike_scoped_route_write("utun256", 7, 1, 1) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spike_guard_write(1, 9, 1) == -1 && errno == EPERM)
    }

    private func coexistence(_ data: Data, index: UInt32 = 7, loopback: UInt32 = 1) -> (Int32, zeovpn_lane_spike_coexistence_report) {
        var report = zeovpn_lane_spike_coexistence_report()
        let result = data.withUnsafeBytes {
            zeovpn_lane_spike_coexistence_snapshot($0.bindMemory(to: UInt8.self).baseAddress, data.count, index, loopback, &report)
        }
        return (result, report)
    }

    @Test("one dump counts every exact host row by scope, usable or not, beside the guard and scoped route states")
    func coexistenceSnapshot() {
        let server: [UInt8] = [203, 0, 113, 53]
        let guardRow = cover(server, bits: 32, flags: hostGuard, index: 1)
        let routeRow = cover(server, bits: 32, flags: scopedRoute, index: 7)
        var (result, report) = coexistence(Data())
        #expect(result == 0 && report.complete == 1 && report.unscoped_host == 0 && report.tunnel_scoped_host == 0)
        (result, report) = coexistence(guardRow + routeRow)
        #expect(result == 0 && report.unscoped_host == 1 && report.tunnel_scoped_host == 1 && report.guard_state == 1 && report.route_state == 1)
        // An unusable foreign host row (reject, blackhole or down) still occupies the key.
        for flags in [Int32(RTF_UP | RTF_REJECT), Int32(RTF_UP | RTF_BLACKHOLE), Int32(RTF_STATIC)] {
            (result, report) = coexistence(cover(server, bits: 32, flags: flags, index: 4))
            #expect(result == 0 && report.unscoped_host == 1 && report.guard_state == 2)
            (result, report) = coexistence(cover(server, bits: 32, flags: flags | Int32(RTF_IFSCOPE), index: 7))
            #expect(result == 0 && report.tunnel_scoped_host == 1 && report.route_state == 2)
        }
        // Other scopes: a foreign scoped row elsewhere and a kernel clone elsewhere are counted apart.
        (result, report) = coexistence(cover(server, bits: 32, flags: scopedRoute, index: 4)
            + cover(server, bits: 32, flags: Int32(RTF_UP | RTF_HOST | RTF_IFSCOPE | RTF_WASCLONED), index: 5))
        #expect(result == 0 && report.other_scoped_host == 1 && report.clones_elsewhere == 1 && report.unscoped_host == 0)
        // Covers that are not the host are not host keys.
        (result, report) = coexistence(cover([203, 0, 113, 52], bits: 31, flags: observedGuard, index: 1) + cover([203, 0, 113, 0], bits: 24, index: 7))
        #expect(result == 0 && report.unscoped_host == 0 && report.tunnel_scoped_host == 0)
        // Any unreadable row makes the whole read incomplete.
        for malformed in [headerOnly(), shortDestination(), noGateway()] {
            for dump in [malformed, guardRow + malformed, malformed + routeRow] {
                (result, report) = coexistence(dump)
                #expect(result == -1 && report.complete == 0 && report.error == EPROTO)
            }
        }
        (result, report) = coexistence(guardRow, index: 0)
        #expect(result == -1 && report.complete == 0 && report.error == EINVAL)
        guard getuid() != 0 else { return }
        var live = zeovpn_lane_spike_coexistence_report()
        #expect(zeovpn_lane_spike_coexistence_inspect("utun256", 7, 1, &live) == -1 && live.complete == 0 && errno == EPERM)
    }

    private func selection(_ data: Data) -> (Int32, zeovpn_lane_spike_selection) {
        var out = zeovpn_lane_spike_selection()
        let result = data.withUnsafeBytes { zeovpn_lane_spike_selection_parse($0.bindMemory(to: UInt8.self).baseAddress, data.count, &out) }
        return (result, out)
    }

    @Test("an RTM_GET reply parses to its route identity; kernel errors and malformed replies are distinct")
    func selectionParse() {
        let (ok, value) = selection(cover([203, 0, 113, 52], bits: 31, flags: guardFlags, index: 1))
        #expect(ok == 0 && value.valid == 1 && value.error == 0 && value.index == 1 && value.flags == UInt32(guardFlags))
        #expect(value.destination.0 == 203 && value.destination.3 == 52 && value.prefix_length == 31)
        #expect(value.gateway_family == AF_LINK && value.gateway_index == 1)
        let host = selection(cover([203, 0, 113, 53], bits: 32, index: 7)).1
        #expect(host.prefix_length == 32 && host.index == 7)
        var failed = Array(cover([203, 0, 113, 52], bits: 31, flags: guardFlags, index: 1))
        withUnsafeBytes(of: Int32(ESRCH)) { failed.replaceSubrange(MemoryLayout<rt_msghdr>.offset(of: \rt_msghdr.rtm_errno)!..<MemoryLayout<rt_msghdr>.offset(of: \rt_msghdr.rtm_errno)! + 4, with: $0) }
        let error = selection(Data(failed)).1
        #expect(error.error == ESRCH && error.valid == 0)
        let truncated = cover([203, 0, 113, 52], bits: 31, flags: guardFlags, index: 1).dropLast(4)
        #expect(selection(Data(truncated)).0 == -1)
        var wrongType = Array(cover([203, 0, 113, 52], bits: 31, flags: guardFlags, index: 1)); wrongType[3] = UInt8(RTM_ADD)
        #expect(selection(Data(wrongType)).0 == -1 && errno == EPROTO)
        #expect(selection(cover([0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x54], bits: 128, index: 7)).0 == -1)
        guard getuid() != 0 else { return }
        var out = zeovpn_lane_spike_selection()
        #expect(zeovpn_lane_spike_guard_select(0, &out) == -1 && errno == EPERM)
    }
}

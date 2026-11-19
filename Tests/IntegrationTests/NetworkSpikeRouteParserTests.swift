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
}

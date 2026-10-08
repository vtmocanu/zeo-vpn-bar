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
}

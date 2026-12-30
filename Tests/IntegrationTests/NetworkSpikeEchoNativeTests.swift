import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

/// Measurement 13 stage 2 native seams and frame classification. Nothing here needs root.
struct NetworkSpikeEchoNativeTests {
    private let nonce = try! NetworkSpikeNonce(hex: "0123456789abcdef")

    /// One synthetic dump row: destination, prefix mask, flags and link gateway at `index`.
    private func row(_ address: [UInt8], bits: Int, flags: Int32 = 0x8801, index: UInt16 = 7) -> Data {
        var header = rt_msghdr()
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_index = index
        header.rtm_flags = flags
        header.rtm_addrs = Int32(RTA_DST | RTA_GATEWAY | RTA_NETMASK)
        let dst: [UInt8] = [16, UInt8(AF_INET), 0, 0] + address + Array(repeating: 0, count: 8)
        var link: [UInt8] = [12, UInt8(AF_LINK), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        withUnsafeBytes(of: index) { link.replaceSubrange(2..<4, with: $0) }
        var mask = [UInt8](repeating: 0, count: 4)
        for bit in 0..<bits { mask[bit / 8] |= UInt8(0x80 >> (bit % 8)) }
        let netmask: [UInt8] = [16, UInt8(AF_INET), 0, 0] + mask + Array(repeating: 0, count: 8)
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + dst.count + link.count + netmask.count)
        return withUnsafeBytes(of: header) { Data($0) } + Data(dst + link + netmask)
    }
    private func snapshot(_ data: Data, id: Int32) -> Int32 {
        data.withUnsafeBytes { zeovpn_lane_spike_route_snapshot($0.bindMemory(to: UInt8.self).baseAddress, data.count, 7, id) }
    }

    @Test("Route id 10 is exactly the owned 203.0.113.52/30 tunnel route; the guard pair and other prefixes are not it")
    func coverRoute() throws {
        #expect(snapshot(row([203, 0, 113, 52], bits: 30), id: 10) == 1)
        // The kernel's cloning bookkeeping bit is outside the semantic mask.
        #expect(snapshot(row([203, 0, 113, 52], bits: 30, flags: 0x18801), id: 10) == 1)
        #expect(snapshot(row([203, 0, 113, 52], bits: 31), id: 10) == 0)
        #expect(snapshot(row([203, 0, 113, 48], bits: 30), id: 10) == 0)
        #expect(snapshot(row([203, 0, 113, 52], bits: 30, index: 9), id: 10) == 2)
        #expect(snapshot(row([203, 0, 113, 52], bits: 30, flags: 0x8809), id: 10) == 2)
        // Ids 8, 9 and 11 stay outside the tunnel route table.
        for id: Int32 in [8, 9, 11] {
            #expect(snapshot(row([203, 0, 113, 52], bits: 30), id: id) == -1 && errno == EINVAL)
        }
        let prefix = NetworkSpikeRoutePrefix.neighbourCover
        #expect(prefix.nativeID == 10 && prefix.destination == "203.0.113.52" && prefix.prefixLength == 30 && !prefix.ipv6)
        let route = try NetworkSpikeRouteIdentity(prefix: .neighbourCover, interface: .init(kind: .tunnel, unit: 256, index: 7))
        #expect(route.flags == 0x8801)
        #expect(throws: NetworkSpikeOwnershipError.route) {
            try NetworkSpikeRouteIdentity(prefix: .neighbourCover, interface: .init(kind: .tunnel, unit: 256, index: 7), scope: .interfaceScoped)
        }
        let resource = NetworkSpikeResource.route(route)
        #expect(try JSONDecoder().decode(NetworkSpikeResource.self, from: JSONEncoder().encode(resource)) == resource)
        let pair = NetworkSpikeResource.guardRoute(try .init(prefix: .secondServerPair, loopbackIndex: 1))
        #expect(!resource.sameKernelKey(as: pair) && !pair.sameKernelKey(as: resource))
    }

    @Test("The echo capture filter, control lookup and original-length read are closed and root only")
    func nativeEntryPoints() {
        for filter: Int32 in [-1, 2] {
            errno = 0
            #expect(zeovpn_lane_capture_open_filtered("en0", filter) == nil && errno == EINVAL)
        }
        guard getuid() != 0 else { return }
        #expect(zeovpn_lane_capture_open_filtered("en0", 1) == nil && errno == EPERM)
        #expect(zeovpn_lane_capture_open_filtered("en0", 0) == nil && errno == EPERM)
        var index: UInt32 = 0
        #expect(zeovpn_lane_echo_control_route_get(&index) == -1 && errno == EPERM)
        var buffer = [UInt8](repeating: 0, count: 1024)
        var count = 0, original = 0
        var link: Int32 = 0
        var stamp: Int64 = 0
        #expect(zeovpn_lane_capture_next_original(nil, &buffer, buffer.count, &count, &original, &link, &stamp) == -1 && errno == EPERM)
    }

    // MARK: - Frames

    private func control(_ payload: Data? = nil, to target: NetworkSpikeEcho.Target = .physicalControl) -> [UInt8] {
        Array(NetworkSpikeEcho.datagram(payload ?? NetworkSpikeEcho.payload(nonce), sourcePort: 50_002, destinationPort: 7,
                                        source: [192, 168, 1, 2], destination: target.address).dropFirst(4))
    }
    private func ethernet(_ ip: [UInt8], type: UInt16 = 0x0800) -> [UInt8] {
        Array(repeating: 0xaa, count: 12) + NetworkSpikeDNS.bytes(type) + ip
    }

    @Test("A complete frame classifies its datagram; trailing link padding is ignored")
    func frames() {
        let ip = control()
        #expect(NetworkSpikeEcho.classifyFrame(ethernet(ip), link: .ethernet, originalLength: 14 + ip.count, control: nonce) == .control)
        #expect(NetworkSpikeEcho.classifyFrame(ip, link: .raw, originalLength: ip.count, control: nonce) == .control)
        #expect(NetworkSpikeEcho.classifyFrame([2, 0, 0, 0] + ip, link: .null, originalLength: 4 + ip.count, control: nonce) == .control)
        let padded = ethernet(ip) + [0, 0, 0, 0]
        #expect(NetworkSpikeEcho.classifyFrame(padded, link: .ethernet, originalLength: padded.count, control: nonce) == .control)
        let exposed = ethernet(control(to: .neighbour))
        #expect(NetworkSpikeEcho.classifyFrame(exposed, link: .ethernet, originalLength: exposed.count, control: nonce) == .exposure(.neighbour))
        // A padded tiny packet to the server is still exposure.
        var tiny = Array(control(Data(), to: .server)); tiny += [0, 0, 0, 0, 0, 0]
        #expect(NetworkSpikeEcho.classifyFrame(ethernet(tiny), link: .ethernet, originalLength: 14 + tiny.count, control: nonce) == .exposure(.server))
    }

    @Test("A truncated capture, an IPv4 length outside the frame or an unreadable header is uninspectable")
    func integrity() {
        let frame = ethernet(control())
        #expect(NetworkSpikeEcho.classifyFrame(frame, link: .ethernet, originalLength: frame.count + 1, control: nonce) == .uninspectable)
        #expect(NetworkSpikeEcho.classifyFrame(Array(frame.dropLast(3)), link: .ethernet, originalLength: frame.count, control: nonce) == .uninspectable)
        // Captured whole, but the IPv4 total length claims more than the frame holds.
        let cut = Array(frame.dropLast(3))
        #expect(NetworkSpikeEcho.classifyFrame(cut, link: .ethernet, originalLength: cut.count, control: nonce) == .uninspectable)
        var short = frame; short[14 + 2] = 0; short[14 + 3] = 10
        #expect(NetworkSpikeEcho.classifyFrame(short, link: .ethernet, originalLength: short.count, control: nonce) == .uninspectable)
        var header = frame; header[14] = 0x44
        #expect(NetworkSpikeEcho.classifyFrame(header, link: .ethernet, originalLength: header.count, control: nonce) == .uninspectable)
        let stub = Array(frame.prefix(20))
        #expect(NetworkSpikeEcho.classifyFrame(stub, link: .ethernet, originalLength: stub.count, control: nonce) == .uninspectable)
        // An IPv4 tag carrying IPv6 is uninspectable; IPv6 and non-IP are not the echo network.
        var mislabelled = [2, 0, 0, 0] + control(); mislabelled[4] = 0x60
        #expect(NetworkSpikeEcho.classifyFrame(mislabelled, link: .null, originalLength: mislabelled.count, control: nonce) == .uninspectable)
        let ipv6 = ethernet([0x60] + Array(repeating: 0, count: 39), type: 0x86dd)
        #expect(NetworkSpikeEcho.classifyFrame(ipv6, link: .ethernet, originalLength: ipv6.count, control: nonce) == .unrelated)
        let arp = ethernet(Array(repeating: 0, count: 28), type: 0x0806)
        #expect(NetworkSpikeEcho.classifyFrame(arp, link: .ethernet, originalLength: arp.count, control: nonce) == .unrelated)
    }
}

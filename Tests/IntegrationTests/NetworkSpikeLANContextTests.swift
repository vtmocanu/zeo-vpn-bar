import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

// Measurement 7 diagnostics. Documentation-prefix values only; no root, no
// route or interface mutation.

struct NetworkSpikeLANContextTests {
    private let header = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"
    private func summarize(_ rows: String) -> NetworkSpikeLANContext.Summary? {
        NetworkSpikeLANContext.summarize(header + rows, tunnel: "utun800", lan: "feth4096", peer: "feth4097")
    }

    @Test("one parse yields the count, native flags, kinds, /32 hosts and the connected-route answer")
    func summary() throws {
        let summary = try #require(summarize("""
            default            192.0.2.1          UGScg                 en0
            192.0.2            link#30            UCS1               utun800
            192.0.2/24         link#31            UCS                feth4096
            192.0.2.20         link#31            UHLWIi             feth4096
            192.0.2.30/32      link#32            UHS                feth4097
            192.0.20.1         link#9             UHS                    en0
            198.51.100.7       link#30            UHS                utun800
            """))
        #expect(summary.count == 4 && summary.connected)
        #expect(summary.rows == [
            .init(host: false, interface: .tunnel, flags: "UCS1", prefixLength: 24), .init(host: false, interface: .lan, flags: "UCS", prefixLength: 24),
            .init(host: true, interface: .lan, flags: "UHLWIi"), .init(host: true, interface: .peer, flags: "UHS", probeHost: .inside),
        ])
        // The spike's own marked route on the LAN interface is not a connected route.
        #expect(summarize("192.0.2/24         link#31            UCS1               feth4096")?.connected == false)
        // Characters outside the alphabet are flagged, never silently dropped.
        #expect(summarize("192.0.2.9          link#31            UH%^               feth4096")?.rows.first?.unknownFlags == true)
    }

    @Test("a malformed row naming the prefix, or a bad header, is unknown; rows past the bound still count")
    func unknownAndBounds() throws {
        for row in ["192.0.2.999        link#31            UHS                feth4096", "192.0.2.5/31       link#31            UHS                feth4096",
                    "192.0.2.07         link#31            UHS                feth4096", "192.0.2.5          link#31            UHS",
                    "192.0.2.+7         link#31            UHS                feth4096", "192.0.2.-0         link#31            UHS                feth4096"] {
            #expect(summarize(row) == nil)
        }
        #expect(NetworkSpikeLANContext.summarize("garbage", tunnel: "utun800", lan: "feth4096", peer: "feth4097") == nil)
        let rows = (1...16).map { "192.0.2.\($0)         link#30            UHS                feth4096" }.joined(separator: "\n")
        let bounded = try #require(summarize(rows))
        #expect(NetworkSpikeLANContext.maximumRows == 12 && bounded.count == 16 && bounded.rows.count == NetworkSpikeLANContext.maximumRows)
    }

    @Test("contexts validate windows, counts, flags, errno and mask bounds, reassignment fields and lookup shapes")
    func validation() throws {
        let selected = NetworkSpikeLANContext.RouteGet(lookup: .selected, interface: .tunnel, errnoCode: nil)
        let missing = NetworkSpikeLANContext.RouteGet(lookup: .notInTable, interface: nil, errnoCode: nil)
        let failed = NetworkSpikeLANContext.RouteGet(lookup: .failed, interface: nil, errnoCode: EIO)
        let state = NetworkSpikeLANContext.InterfaceState(up: true, running: true, maskLength: 24)
        let row = NetworkSpikeLANContext.Row(host: false, interface: .tunnel, flags: "UCS1")
        let context = try #require(NetworkSpikeLANContext(variant: .afterReassign, addressStatus: 0, removalStatus: 0, afterRemoval: .absent,
                                                          lanState: state, peerState: state, matchingRows: 1, rows: [row],
                                                          unscoped: selected, scoped: missing))
        #expect(try JSONDecoder().decode(NetworkSpikeLANContext.self, from: JSONEncoder().encode(context)) == context)
        #expect(NetworkSpikeLANContext(variant: .beforeRemoval, addressStatus: nil, removalStatus: nil, lanState: nil, peerState: nil,
                                       matchingRows: nil, rows: [], unscoped: failed, scoped: failed) != nil)
        func make(_ variant: NetworkSpikeVariant = .beforeRemoval, address: Int32? = nil, removal: Int32? = nil,
                  after: NetworkSpikeLANContext.AddressState? = nil, mask: Int8? = 24, matching: UInt16? = 0,
                  rows: [NetworkSpikeLANContext.Row] = [], unscoped: NetworkSpikeLANContext.RouteGet? = nil) -> NetworkSpikeLANContext? {
            .init(variant: variant, addressStatus: address, removalStatus: removal, afterRemoval: after,
                  lanState: .init(up: true, running: true, maskLength: mask), peerState: nil, matchingRows: matching, rows: rows,
                  unscoped: unscoped ?? missing, scoped: missing)
        }
        let invalid: [NetworkSpikeLANContext?] = [
            make(.beforeRemovalScoped), make(matching: nil, rows: [row]), make(matching: 0, rows: [row]),
            make(matching: 1, rows: [.init(host: true, interface: .lan, flags: "")]),
            make(address: -1), make(address: 999), make(mask: 33), make(mask: -1), make(removal: 0), make(after: .absent),
            make(unscoped: .init(lookup: .selected, interface: nil, errnoCode: nil)),
            make(unscoped: .init(lookup: .failed, interface: nil, errnoCode: nil)),
            make(unscoped: .init(lookup: .failed, interface: nil, errnoCode: 0)),
        ]
        #expect(invalid.allSatisfy { $0 == nil })
        #expect(make(matching: 1, rows: [.init(host: true, interface: .lan, flags: "", unknownFlags: true)]) != nil)
    }

    private func reply(pid: pid_t, seq: Int32, type: UInt8 = UInt8(RTM_GET), errno code: Int32 = 0, index: UInt16 = 7,
                       length: Int? = nil, version: UInt8 = UInt8(RTM_VERSION)) -> [UInt8] {
        var header = rt_msghdr()
        header.rtm_msglen = UInt16(length ?? MemoryLayout<rt_msghdr>.size)
        header.rtm_version = version; header.rtm_type = type; header.rtm_index = index
        header.rtm_pid = pid; header.rtm_seq = seq; header.rtm_errno = code
        return withUnsafeBytes(of: header) { Array($0) }
    }

    private func waitFor(_ datagrams: [[UInt8]], deadline: Int32 = 200) -> (Int32, Int32, UInt32) {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else { return (-2, errno, 0) }
        defer { pair.forEach { close($0) } }
        for datagram in datagrams { _ = datagram.withUnsafeBytes { write(pair[1], $0.baseAddress, $0.count) } }
        var index: UInt32 = 0
        let result = zeovpn_lane_lan_route_await(pair[0], 4_242, 1, deadline, &index)
        return (result, result == 0 ? 0 : errno, index)
    }

    @Test("the native RTM_GET waiter matches pid and seq and reports ESRCH, malformed replies, index zero and its deadline")
    func nativeReplies() {
        let ours = reply(pid: 4_242, seq: 1)
        let matched = waitFor([reply(pid: 9, seq: 1), reply(pid: 4_242, seq: 2), ours])
        #expect(matched.0 == 0 && matched.2 == 7)
        #expect(waitFor([reply(pid: 4_242, seq: 1, errno: ESRCH)]).1 == ESRCH)
        #expect(waitFor([reply(pid: 4_242, seq: 1, type: UInt8(RTM_ADD))]).1 == EPROTO)
        #expect(waitFor([reply(pid: 4_242, seq: 1, length: 4)]).1 == EPROTO)
        #expect(waitFor([reply(pid: 4_242, seq: 1, version: 1)]).1 == EPROTO)
        #expect(waitFor([reply(pid: 4_242, seq: 1, index: 0)]).1 == ENXIO)
        // Short or unrelated messages are skipped until the deadline.
        #expect(waitFor([[1, 2, 3], reply(pid: 9, seq: 1)], deadline: 50).1 == ETIMEDOUT)
        #expect(waitFor([], deadline: 0).1 == EINVAL)
    }

    @Test("the LAN route lookup and the feth helpers refuse to run without root")
    func nativeRefusals() {
        var index: UInt32 = 0, flags: Int32 = 0, mask: Int32 = 0
        #expect(zeovpn_lane_lan_route_get(0, &index) == -1 && errno == EPERM)
        for id: Int32 in [0, 1, 5, 7] {
            for scope: UInt32 in [0, 7] { #expect(zeovpn_lane_spike_server_route_get(id, scope, &index) == -1 && errno == EPERM) }
            var covers = zeovpn_lane_spike_cover_report()
            #expect(zeovpn_lane_spike_cover_inspect(id, nil, 0, &covers) == -1 && errno == EPERM && covers.complete == 0)
        }
        #expect(zeovpn_lane_feth_remove_address(4096, 1) == -1 && errno == EPERM)
        #expect(zeovpn_lane_feth_state(4096, 1, &flags, &mask) == -1 && errno == EPERM)
        #expect(zeovpn_lane_feth_remove_address(1, 1) == -1)
    }
}

import Darwin
import Foundation
@testable import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import Testing

/// Measurement 18's egress coverage watch: synthetic routing messages
/// through the C parser, then the pure classifier. No privilege needed.
private typealias Watch = NetworkSpikeEgressWatch

/// en0-like captured link 4, loopback 1 and a helper tunnel 20 ignored,
/// an uncaptured link 7.
private let captured: UInt32 = 4, loopback: UInt32 = 1, tunnel: UInt32 = 20, other: UInt32 = 7

private func watch() -> Watch { Watch(captured: [captured], ignored: [loopback, tunnel]) }

private func event(_ kind: Watch.Kind, _ index: UInt32, _ flags: Int32 = 0) -> Watch.Event { .init(kind: kind, index: index, flags: flags) }

private let up = Int32(IFF_UP | IFF_RUNNING)

private func routeMessage(type: Int32, index: UInt16, flags: Int32, version: UInt8 = UInt8(RTM_VERSION)) -> [UInt8] {
    var header = rt_msghdr()
    header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size)
    header.rtm_version = version
    header.rtm_type = UInt8(type)
    header.rtm_index = index
    header.rtm_flags = flags
    return withUnsafeBytes(of: &header) { Array($0) }
}

private func interfaceMessage(index: UInt16, flags: Int32) -> [UInt8] {
    var header = if_msghdr()
    header.ifm_msglen = UInt16(MemoryLayout<if_msghdr>.size)
    header.ifm_version = UInt8(RTM_VERSION)
    header.ifm_type = UInt8(RTM_IFINFO)
    header.ifm_index = index
    header.ifm_flags = flags
    return withUnsafeBytes(of: &header) { Array($0) }
}

private func addressMessage(type: Int32, index: UInt16) -> [UInt8] {
    var header = ifa_msghdr()
    header.ifam_msglen = UInt16(MemoryLayout<ifa_msghdr>.size)
    header.ifam_version = UInt8(RTM_VERSION)
    header.ifam_type = UInt8(type)
    header.ifam_index = index
    return withUnsafeBytes(of: &header) { Array($0) }
}

private func parse(_ bytes: [UInt8], capacity: Int = 16) -> [Watch.Event]? {
    var events = [zeovpn_lane_route_event](repeating: .init(), count: capacity)
    let count = bytes.withUnsafeBufferPointer { zeovpn_lane_route_monitor_parse($0.baseAddress, $0.count, &events, Int32(capacity)) }
    guard count >= 0 else { return nil }
    return events.prefix(Int(count)).map { .init(kind: Watch.Kind(rawValue: $0.kind) ?? .unreadable, index: $0.index, flags: $0.flags) }
}

struct NetworkSpikeEgressWatchTests {
    @Test("the parser reads route, interface and address messages and marks a bad version or a truncated tail unreadable")
    func parser() throws {
        let bytes = routeMessage(type: RTM_ADD, index: 7, flags: 0x803) + routeMessage(type: RTM_DELETE, index: 4, flags: Int32(RTF_LLINFO))
            + routeMessage(type: RTM_REDIRECT, index: 9, flags: 0) + interfaceMessage(index: 7, flags: up)
            + addressMessage(type: RTM_NEWADDR, index: 7) + addressMessage(type: RTM_DELADDR, index: 4)
            + routeMessage(type: RTM_MISS, index: 0, flags: 0)
        let events = try #require(parse(bytes))
        #expect(events == [event(.routeSet, 7, 0x803), event(.routeDelete, 4, Int32(RTF_LLINFO)), event(.routeSet, 9),
                           event(.interface, 7, up), event(.addressAdd, 7), event(.addressDelete, 4), event(.other, 0)])
        #expect(parse(routeMessage(type: RTM_ADD, index: 4, flags: 0, version: 4)) == [event(.unreadable, 0)])
        // Darwin's second interface form is read; legacy route forms count; only
        // the allowlisted harmless types are other; anything unknown is unreadable.
        var info2 = if_msghdr2()
        info2.ifm_msglen = UInt16(MemoryLayout<if_msghdr2>.size); info2.ifm_version = UInt8(RTM_VERSION)
        info2.ifm_type = UInt8(RTM_IFINFO2); info2.ifm_index = 7; info2.ifm_flags = up
        #expect(parse(withUnsafeBytes(of: &info2) { Array($0) }) == [event(.interface, 7, up)])
        #expect(parse(routeMessage(type: RTM_OLDADD, index: 7, flags: 0) + routeMessage(type: RTM_OLDDEL, index: 4, flags: 0))
            == [event(.routeSet, 7), event(.routeDelete, 4)])
        for harmless in [RTM_GET, RTM_GET2, RTM_LOSING, RTM_MISS, RTM_LOCK, RTM_RESOLVE, RTM_NEWMADDR, RTM_DELMADDR, RTM_NEWMADDR2] {
            #expect(parse(routeMessage(type: harmless, index: 0, flags: 0)) == [event(.other, 0)], "\(harmless)")
        }
        #expect(parse(routeMessage(type: 0x11, index: 4, flags: 0)) == [event(.unreadable, 0)])
        #expect(parse(routeMessage(type: 0x30, index: 4, flags: 0)) == [event(.unreadable, 0)])
        #expect(parse(routeMessage(type: RTM_ADD, index: 4, flags: 0) + [5, 0]) == [event(.routeSet, 4), event(.unreadable, 0)])
        // A declared length shorter than its message kind needs is unreadable.
        var short = routeMessage(type: RTM_ADD, index: 4, flags: 0); short[0] = 8; short[1] = 0
        #expect(parse(Array(short.prefix(8))) == [event(.unreadable, 0)])
        // More messages than room: refused, so nothing is silently dropped.
        #expect(parse(bytes, capacity: 2) == nil)
    }

    @Test("each receive outcome: empty, truncated, dropped or failed reads lose coverage; would-block ends cleanly")
    func absorb() {
        let message = routeMessage(type: RTM_ADD, index: 4, flags: 0)
        func take(_ count: Int, error: Int32 = 0, flags: Int32 = 0) -> (Int32, overflow: Int32, stop: Int32) {
            var events = [zeovpn_lane_route_event](repeating: .init(), count: 4)
            var overflow: Int32 = 0, stop: Int32 = 0
            let result = message.withUnsafeBufferPointer {
                zeovpn_lane_route_monitor_absorb(count, error, flags, $0.baseAddress, &events, 4, &overflow, &stop)
            }
            return (result, overflow, stop)
        }
        #expect(take(message.count) == (1, 0, 0))
        #expect(take(-1, error: EAGAIN) == (0, 0, 1))
        #expect(take(-1, error: EINTR) == (0, 0, 0))
        #expect(take(-1, error: ENOBUFS) == (0, 1, 1))
        #expect(take(-1, error: EIO) == (-1, 1, 1))
        #expect(take(0) == (0, 1, 1))
        #expect(take(message.count, flags: MSG_TRUNC) == (0, 1, 1))
    }

    @Test("an unprivileged routing socket opens close-on-exec and nonblocking, and reads nothing without blocking")
    func socketSmoke() throws {
        let fd = zeovpn_lane_route_monitor_open()
        try #require(fd >= 0)
        defer { close(fd) }
        #expect(fcntl(fd, F_GETFD) & FD_CLOEXEC != 0)
        #expect(fcntl(fd, F_GETFL) & O_NONBLOCK != 0)
        var events = [zeovpn_lane_route_event](repeating: .init(), count: 8)
        var overflow: Int32 = 0
        #expect(zeovpn_lane_route_monitor_read(fd, &events, 8, &overflow) >= 0)
    }

    @Test("changes that keep egress on captured or ignored links hold coverage")
    func held() {
        var watch = watch()
        watch.observe([event(.routeSet, captured), event(.routeSet, tunnel), event(.routeSet, loopback),
                       event(.routeDelete, tunnel), event(.routeDelete, captured, Int32(RTF_LLINFO)),
                       event(.routeDelete, captured, Int32(RTF_WASCLONED)), event(.routeDelete, other),
                       event(.interface, captured, up), event(.interface, tunnel, 0), event(.interface, other, 0),
                       event(.addressAdd, captured), event(.addressAdd, tunnel), event(.addressDelete, other),
                       event(.addressDelete, tunnel), event(.other, 0)], overflow: false)
        #expect(watch.held)
    }

    @Test("anything that could move egress to an uncaptured link, and any unreadable input, overflow or gap, is a breach")
    func breaches() {
        let cases: [(Watch.Event, Watch.Breach)] = [
            (event(.routeSet, other), .uncapturedRoute), (event(.routeSet, 0), .uncapturedRoute),
            (event(.routeDelete, captured), .routeDeleted), (event(.routeDelete, 0), .routeDeleted),
            (event(.interface, captured, 0), .interfaceChanged), (event(.interface, captured, Int32(IFF_UP)), .interfaceChanged),
            (event(.interface, other, up), .interfaceChanged), (event(.interface, 0, 0), .interfaceChanged),
            (event(.addressAdd, other), .addressAdded), (event(.addressAdd, 0), .addressAdded),
            (event(.addressDelete, captured), .addressRemoved), (event(.addressDelete, 0), .addressRemoved),
            (event(.unreadable, 0), .unreadable),
        ]
        for (input, breach) in cases {
            var watch = watch()
            watch.observe([input], overflow: false)
            #expect(watch.breaches == [breach], "\(input)")
        }
        var overflowed = watch()
        overflowed.observe([], overflow: true)
        #expect(overflowed.breaches == [.overflow])
        var lost = watch()
        lost.lost()
        #expect(lost.breaches == [.gap] && !lost.held)
    }
}

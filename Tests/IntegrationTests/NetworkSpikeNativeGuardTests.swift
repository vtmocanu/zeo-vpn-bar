import Darwin
import PrivilegedLaneSupport
import Testing

struct NetworkSpikeNativeGuardTests {
    @Test("native route, fake-interface and capture primitives refuse desktop callers before side effects")
    func desktopDenials() {
        guard getuid() != 0, geteuid() != 0 else { Issue.record("guard controls require desktop identity"); return }
        errno = 0
        #expect(if_nametoindex("zeospikeabsent") == 0 && errno == ENXIO)
        #expect(zeovpn_lane_spike_route_state("utun256", 7, 0) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spike_route_write("utun256", 7, 0, 1) == -1 && errno == EPERM)
        #expect(zeovpn_lane_feth_clone(4_096, 1, 0) == -1 && errno == EPERM)
        #expect(zeovpn_lane_feth_up(4096, 8) == -1)
        #expect(zeovpn_lane_feth_address(4_096, 7) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spawn_feth_peer(4_096, 7, 4_097, 8) == -1 && errno == EPERM)
        #expect(zeovpn_lane_spawn_desktop_dscacheutil("-q", getuid(), getgid(), -1) == -1 && errno == EINVAL)
        #expect(zeovpn_lane_spawn_desktop_dscacheutil("invalid/name", getuid(), getgid(), -1) == -1 && errno == EINVAL)
        #expect(zeovpn_lane_capture_open("en0") == nil && errno == EPERM)
        #expect(zeovpn_lane_capture_open_owned_tunnel("utun256") == nil && errno == EPERM)
        var bytes = [UInt8](repeating: 0, count: 1024), count = 0
        var link: Int32 = 0
        var stamp: Int64 = 0
        #expect(zeovpn_lane_capture_next(nil, &bytes, bytes.count, &count, &link, &stamp) == -1 && errno == EPERM)
        var drops: UInt64 = 0
        #expect(zeovpn_lane_capture_drops(nil, &drops) == -1 && errno == EPERM)
    }
}

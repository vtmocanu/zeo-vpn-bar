import Foundation
@testable import PrivilegedLaneProtocol
import Testing

/// Measurement 18's capture reduction, clock markers, egress latches and
/// tunnel preflight, over synthetic inputs.
struct NetworkSpikeReadinessCaptureTests {
    typealias Capture = NetworkSpikeReadinessCapture
    typealias Classes = Capture.Classes
    /// Wall runs exactly one second ahead of the monotonic clock.
    static let offset: Int64 = 1_000_000
    static func track(from start: Int64 = 0, samples: Int = 21, width: Int64 = 20) -> NetworkSpikeClockTrack {
        NetworkSpikeClockTrack(samples: (0..<samples).map { index in
            let before = start + Int64(index) * 100_000
            return .init(monotonicBefore: before, wall: before + width / 2 + offset, monotonicAfter: before + width)
        })
    }
    /// The wall stamp of a monotonic instant on that track.
    static func wall(_ monotonic: Int64) -> Int64 { monotonic + offset }

    @Test("A control is seen only by its own nonce's packet inside its lookup's interval")
    func controlSeen() {
        let track = Self.track(samples: 41)
        func control(_ stamps: [Int64], start: Int64 = 1_000_000, end: Int64 = 1_500_000, completed: Bool = true) -> Capture.Control {
            .init(start: start, end: end, completed: completed, stamps: stamps.map(Self.wall))
        }
        #expect(Capture.controlSeen(control([1_200_000]), track: track))
        // Within the slack after the end, and not before the start.
        #expect(Capture.controlSeen(control([2_400_000]), track: track))
        #expect(!Capture.controlSeen(control([2_600_000]), track: track))
        #expect(!Capture.controlSeen(control([900_000]), track: track))
        // No packet, an incomplete lookup, a stamp off the track, a reversed interval.
        #expect(!Capture.controlSeen(control([]), track: track))
        #expect(!Capture.controlSeen(control([1_200_000], completed: false), track: track))
        #expect(!Capture.controlSeen(control([9_000_000]), track: track))
        #expect(!Capture.controlSeen(control([1_200_000], start: 1_500_000, end: 1_000_000), track: track))
        #expect(!Capture.controlSeen(control([1_200_000], end: .max), track: track))
    }

    @Test("A label's class is the single one seen; more than one is unknown; the server's share must fit")
    func classes() {
        #expect(Classes(spikeFixture: 0, elsewhere: 2, readinessServer: 2) == Classes(fixture: 2))
        #expect(Classes(fixture: 2).destination == .fixture)
        #expect(Classes(spikeFixture: 3).destination == .spikeFixture)
        #expect(Classes(other: 1).destination == .other)
        #expect(Classes(spikeFixture: 0, elsewhere: 3, readinessServer: 1)?.destination == .unknown)
        #expect(Classes(spikeFixture: 1, elsewhere: 0, readinessServer: 0)?.destination == .spikeFixture)
        #expect(Classes(fixture: 1, spikeFixture: 1).destination == .unknown)
        #expect(Classes(spikeFixture: 0, elsewhere: 1, readinessServer: 2) == nil)
        #expect(Classes(fixture: 1, spikeFixture: 2, other: 3).total == 6)
    }

    @Test("Kept UDP stamps map through the track; the rest are counted and stand as one untimed packet per transport")
    func packets() {
        let track = Self.track()
        let label = Capture.Label(udp: Classes(fixture: 3), udpStamps: [Self.wall(150_000), Self.wall(1_000_000)], tcp: Classes(other: 2))
        let (packets, untimed, mapped) = Capture.packets(label, track: track)
        #expect(mapped && untimed == 3 && packets.count == 4)
        #expect(packets[0].destination == .fixture && packets[0].time.map { $0.contains(150_000) && $0.upperBound - $0.lowerBound <= 2_000 } == true)
        #expect(packets[1].time?.contains(1_000_000) == true)
        #expect(packets[2] == .init(time: nil, destination: .fixture) && packets[3] == .init(time: nil, destination: .other))
        // A stamp outside the sampled span counts as untimed and fails the mapping.
        let outside = Capture.packets(.init(udp: Classes(other: 1), udpStamps: [Self.wall(2_500_000)]), track: track)
        #expect(!outside.mapped && outside.untimed == 1 && outside.packets == [.init(time: nil, destination: .other)])
        // More stamps than counted questions cannot be honest.
        let extra = Capture.packets(.init(udp: Classes(other: 1), udpStamps: [Self.wall(100_000), Self.wall(200_000)]), track: track)
        #expect(!extra.mapped && extra.packets.count == 1 && extra.untimed == 0)
        #expect(Capture.packets(.none, track: track) == ([], 0, true))
        #expect(!Capture.packets(.init(udp: Classes(other: 1), udpStamps: [Self.wall(100_000)]), track: NetworkSpikeClockTrack(samples: [])).mapped)
    }

    @Test("Counts at the capture's limit stay bounded: kept stamps, then one packet per transport")
    func largeCounts() {
        let track = Self.track()
        let maximum = UInt32(NetworkSpikeCaptureCounts.maximumCount)
        let stamps = (0..<(NetworkSpikeMarkerProbeRow.maximumTimes + 5)).map { Self.wall(100_000 + Int64($0)) }
        let label = Capture.Label(udp: Classes(fixture: maximum, spikeFixture: maximum, other: maximum), udpStamps: stamps,
                                  tcp: Classes(fixture: maximum, spikeFixture: maximum, other: maximum))
        let (packets, untimed, mapped) = Capture.packets(label, track: track)
        #expect(mapped && packets.count == NetworkSpikeMarkerProbeRow.maximumTimes + 2)
        #expect(untimed == 6 * Int(maximum) - NetworkSpikeMarkerProbeRow.maximumTimes)
        #expect(packets.suffix(2) == [.init(time: nil, destination: .unknown), .init(time: nil, destination: .unknown)])
    }

    static func marker(at monotonic: Int64 = 500_000, from: Int64? = nil, by: Int64? = nil, label: Capture.Label? = nil,
                       expected: Bool = true) -> Capture.Marker {
        Capture.Marker(sentFrom: from ?? monotonic - 100, observedBy: by ?? monotonic + 10_000,
                       label: label ?? .init(udp: Classes(other: 1), udpStamps: [wall(monotonic)]), onExpectedHandle: expected)
    }

    @Test("A marker needs one UDP question on its handle, a bounded bracket, and a mapped stamp meeting it")
    func markers() {
        let track = Self.track()
        #expect(Capture.markerValid(Self.marker(), track: track))
        #expect(!Capture.markerValid(Self.marker(expected: false), track: track))
        // The bracket is capped at 50 ms, inclusive.
        #expect(Capture.markerValid(Self.marker(from: 500_000, by: 550_000), track: track))
        #expect(!Capture.markerValid(Self.marker(from: 499_999, by: 550_000), track: track))
        #expect(!Capture.markerValid(Self.marker(from: 500_010, by: 500_000), track: track))
        // Exactly one UDP question, none over TCP, one stamp.
        #expect(!Capture.markerValid(Self.marker(label: .init(udp: Classes(other: 2), udpStamps: [Self.wall(500_000)])), track: track))
        #expect(!Capture.markerValid(Self.marker(label: .init(udp: Classes(other: 1), udpStamps: [Self.wall(500_000)], tcp: Classes(other: 1))),
                                     track: track))
        #expect(!Capture.markerValid(Self.marker(label: .init(udp: Classes(other: 1))), track: track))
        #expect(!Capture.markerValid(Self.marker(label: Capture.Label.none), track: track))
        // A stamp that maps wholly outside the bracket, either side, refutes the clock.
        #expect(!Capture.markerValid(Self.marker(at: 500_000, from: 502_000, by: 520_000), track: track))
        #expect(!Capture.markerValid(Self.marker(at: 500_000, from: 470_000, by: 498_000), track: track))
        // The mapping bound may reach the bracket's edge.
        #expect(Capture.markerValid(Self.marker(at: 500_000, from: 500_010, by: 520_000), track: track))
        #expect(Capture.markerValid(Self.marker(at: 500_000, from: 480_000, by: 499_990), track: track))
        // Unmappable: outside the span.
        #expect(!Capture.markerValid(Self.marker(at: 2_500_000), track: track))
        // Bracket endpoints whose width overflows are refused, not trapped.
        #expect(!Capture.markerValid(Self.marker(from: .min, by: .max), track: track))
        #expect(!Capture.markerValid(Self.marker(from: .max, by: .min), track: track))
    }

    @Test("The clock is verified only with a usable track, enough valid markers and every stamp mapped")
    func clock() {
        let track = Self.track()
        let markers = [Self.marker(at: 100_000), Self.marker(at: 1_000_000), Self.marker(at: 1_900_000)]
        // The track's samples run from 0 to 2_000_020.
        let capture: ClosedRange<Int64> = 20...2_000_000
        #expect(Capture.clockVerified(track: track, capture: capture, markers: markers, minimumMarkers: 3, allMapped: true))
        // The track must bracket the capture: from its opening to the final drain.
        #expect(!Capture.clockVerified(track: track, capture: 19...2_000_000, markers: markers, minimumMarkers: 3, allMapped: true))
        #expect(!Capture.clockVerified(track: track, capture: 20...2_000_001, markers: markers, minimumMarkers: 3, allMapped: true))
        #expect(!Capture.clockVerified(track: track, capture: capture, markers: markers, minimumMarkers: 4, allMapped: true))
        #expect(!Capture.clockVerified(track: track, capture: capture, markers: [], minimumMarkers: 0, allMapped: true))
        #expect(!Capture.clockVerified(track: track, capture: capture, markers: markers, minimumMarkers: 3, allMapped: false))
        #expect(!Capture.clockVerified(track: track, capture: capture, markers: markers + [Self.marker(expected: false)], minimumMarkers: 3,
                                       allMapped: true))
        let tooMany = Array(repeating: Self.marker(), count: Capture.maximumMarkers + 1)
        #expect(!Capture.clockVerified(track: track, capture: capture, markers: tooMany, minimumMarkers: 1, allMapped: true))
        var stepped = track.samples
        stepped[10] = .init(monotonicBefore: stepped[10].monotonicBefore, wall: stepped[10].wall + 5_000, monotonicAfter: stepped[10].monotonicAfter)
        #expect(!Capture.clockVerified(track: NetworkSpikeClockTrack(samples: stepped), capture: capture, markers: markers, minimumMarkers: 3,
                                       allMapped: true))
    }

    @Test("Egress is covered only when every latch holds; each loss alone prevents it")
    func egress() {
        var covered = Capture.Egress()
        #expect(!covered.covered)
        covered.finalDrained = true; covered.monitorHeld = true; covered.inventoryUnchanged = true
        covered.routesCaptured = true; covered.quiescent = true
        #expect(covered.covered)
        let losses: [(inout Capture.Egress) -> Void] = [
            { $0.uncapturedInterface = true }, { $0.uninspectable = 1 }, { $0.tcpIncomplete = true }, { $0.capacityExhausted = true },
            { $0.drainGap = true }, { $0.finalDrained = false }, { $0.drops = 1 }, { $0.monitorHeld = false }, { $0.indexChanged = true },
            { $0.inventoryUnchanged = false }, { $0.routesCaptured = false }, { $0.quiescent = false },
        ]
        for loss in losses {
            var lost = covered
            loss(&lost)
            #expect(!lost.covered)
        }
    }

    @Test("The reservation leaves the probe schedule room for every control and marker label")
    func reservation() {
        #expect(Capture.reservedLabels == 27)
        let probes = Int(NetworkSpikeReadinessSchedule.cap / NetworkSpikeReadinessSchedule.cadence)
        #expect(probes + Capture.reservedLabels == NetworkSpikeMarkerLimits.trackedNonces)
    }

    @Test("Another tunnel counts only with a routable address; the system's link-local tunnels do not")
    func otherTunnel() {
        typealias Address = NetworkSpikeReadinessPreflight.Address
        func address(_ name: String, up: Bool = true, loopback: Bool = false, p2p: Bool = false, ipv4: Bool = false,
                     linkLocal: Bool = false) -> Address {
            .init(name: name, up: up, loopback: loopback, pointToPoint: p2p, ipv4: ipv4, linkLocal: linkLocal)
        }
        let host = [address("lo0", loopback: true, ipv4: true), address("en0", ipv4: true), address("en0", linkLocal: true),
                    address("utun0", p2p: true, linkLocal: true), address("utun3", p2p: true, linkLocal: true)]
        #expect(!NetworkSpikeReadinessPreflight.otherTunnel(host))
        #expect(NetworkSpikeReadinessPreflight.otherTunnel(host + [address("utun10", p2p: true, ipv4: true)]))
        #expect(NetworkSpikeReadinessPreflight.otherTunnel(host + [address("utun4", p2p: true)]))
        #expect(NetworkSpikeReadinessPreflight.otherTunnel(host + [address("ipsec0", ipv4: true)]))
        #expect(NetworkSpikeReadinessPreflight.otherTunnel(host + [address("ppp0", p2p: true, ipv4: true)]))
        #expect(NetworkSpikeReadinessPreflight.otherTunnel(host + [address("vpnlink", p2p: true, ipv4: true)]))
        #expect(!NetworkSpikeReadinessPreflight.otherTunnel(host + [address("utun10", up: false, p2p: true, ipv4: true)]))
        #expect(!NetworkSpikeReadinessPreflight.otherTunnel(host + [address("tunnelbridge", ipv4: true)]))
        #expect(!NetworkSpikeReadinessPreflight.otherTunnel(host + [address("lo1", loopback: true, p2p: true, ipv4: true)]))
    }

    @Test("A frame's IP destination is read for either family, and nil without an IP header")
    func ipDestination() {
        let ipv4: [UInt8] = [0, 0, 0, 2, 0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 0, 2, 10] + NetworkSpikeCapturedPacket.readinessServer
            + Array(repeating: 0, count: 8)
        #expect(NetworkSpikeCapturedPacket.ipDestination(Data(ipv4), link: .loop) == NetworkSpikeCapturedPacket.readinessServer)
        let target: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x53]
        let ipv6: [UInt8] = [0, 0, 0, 30, 0x60, 0, 0, 0, 0, 8, 17, 64] + Array(repeating: 0, count: 16) + target + Array(repeating: 0, count: 8)
        #expect(NetworkSpikeCapturedPacket.ipDestination(Data(ipv6), link: .loop) == target)
        #expect(NetworkSpikeCapturedPacket.ipDestination(Data(ipv4.prefix(10)), link: .loop) == nil)
        #expect(NetworkSpikeCapturedPacket.ipDestination(Data([0, 0, 0, 7] + ipv4.dropFirst(4)), link: .loop) == nil)
    }
}

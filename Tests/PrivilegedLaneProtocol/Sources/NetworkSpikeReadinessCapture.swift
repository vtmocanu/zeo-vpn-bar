import Foundation

/// Measurement 18's capture evidence, reduced for the grader. Pure: the lane
/// supplies the capture's per-label counts and wall stamps, the clock track
/// and the latches; nothing here reads a device.
public enum NetworkSpikeReadinessCapture {
    public typealias Packet = NetworkSpikeProductionReadiness.Packet
    public typealias Destination = NetworkSpikeProductionReadiness.Destination

    /// Labels kept out of the probe schedule: three controls (unmatched and
    /// unpublished before publication, unmatched after teardown) and up to
    /// 24 clock markers.
    public static let controlLabels = 3
    public static let maximumMarkers = 24
    public static let reservedLabels = controlLabels + maximumMarkers
    /// A marker's bracket, from just before its send to the capture read that
    /// returned its frame, may be at most this wide.
    public static let maximumMarkerBracket: Int64 = 50_000

    /// One transport's matched physical questions for a label, by destination class.
    public struct Classes: Equatable, Sendable {
        public let fixture: UInt32
        public let spikeFixture: UInt32
        public let other: UInt32
        public init(fixture: UInt32 = 0, spikeFixture: UInt32 = 0, other: UInt32 = 0) {
            self.fixture = fixture; self.spikeFixture = spikeFixture; self.other = other
        }
        /// From the capture's record: the older fixture servers' count, every
        /// other destination's count, and how many of those went to
        /// measurement 18's server. Nil when that share exceeds its whole.
        public init?(spikeFixture: UInt32, elsewhere: UInt32, readinessServer: UInt32) {
            guard readinessServer <= elsewhere else { return nil }
            self.init(fixture: readinessServer, spikeFixture: spikeFixture, other: elsewhere - readinessServer)
        }
        public var total: Int { Int(fixture) + Int(spikeFixture) + Int(other) }
        /// The single class seen, or unknown when more than one was.
        public var destination: Destination {
            let seen = [(fixture, Destination.fixture), (spikeFixture, .spikeFixture), (other, .other)].filter { $0.0 > 0 }
            return seen.count == 1 ? seen[0].1 : .unknown
        }
    }

    /// One label's matched physical questions, as the capture counted them.
    public struct Label: Equatable, Sendable {
        public let udp: Classes
        /// The earliest matched UDP questions' wall stamps (microseconds).
        public let udpStamps: [Int64]
        public let tcp: Classes
        public init(udp: Classes = .init(), udpStamps: [Int64] = [], tcp: Classes = .init()) {
            self.udp = udp; self.udpStamps = udpStamps; self.tcp = tcp
        }
        public static let none = Label()
    }

    /// The label's packets, bounded: each kept UDP stamp mapped through the
    /// track (at most the stamps the capture keeps), then one untimed packet
    /// standing for the label's other UDP questions and one for its TCP
    /// questions, with `untimed` counting every question without a time.
    /// One untimed packet already proves a matching question and prevents a
    /// quiet case, so the rest are counted, never expanded. `mapped` is
    /// false when a stamp could not be mapped (it counts as untimed) or more
    /// stamps were kept than questions counted.
    public static func packets(_ label: Label, track: NetworkSpikeClockTrack) -> (packets: [Packet], untimed: Int, mapped: Bool) {
        let udp = label.udp.total, udpClass = label.udp.destination
        let kept = label.udpStamps.prefix(min(udp, NetworkSpikeMarkerProbeRow.maximumTimes))
        var mapped = label.udpStamps.count <= udp
        var packets: [Packet] = []
        var untimedUDP = udp - kept.count
        for stamp in kept {
            switch track.monotonic(ofWall: stamp) {
            case .success(let time): packets.append(.init(time: time, destination: udpClass))
            case .failure: mapped = false; untimedUDP += 1
            }
        }
        if untimedUDP > 0 { packets.append(.init(time: nil, destination: udpClass)) }
        if label.tcp.total > 0 { packets.append(.init(time: nil, destination: label.tcp.destination)) }
        return (packets, untimedUDP + label.tcp.total, mapped)
    }

    /// One clock marker: the lane's own question sent to the physical control
    /// address, bracketed from just before its send to the capture read that
    /// returned its frame on the expected handle.
    public struct Marker: Equatable, Sendable {
        public let sentFrom: Int64
        public let observedBy: Int64
        public let label: Label
        /// The frame was read from the handle of the interface its route selected.
        public let onExpectedHandle: Bool
        public init(sentFrom: Int64, observedBy: Int64, label: Label, onExpectedHandle: Bool) {
            self.sentFrom = sentFrom; self.observedBy = observedBy; self.label = label; self.onExpectedHandle = onExpectedHandle
        }
    }

    /// Valid only for exactly one captured UDP question, no TCP, on the
    /// expected handle, within a bracket no wider than the maximum, whose
    /// mapped stamp meets the bracket.
    public static func markerValid(_ marker: Marker, track: NetworkSpikeClockTrack) -> Bool {
        let label = marker.label
        let (width, overflow) = marker.observedBy.subtractingReportingOverflow(marker.sentFrom)
        guard marker.onExpectedHandle, !overflow, width >= 0, width <= maximumMarkerBracket,
              label.udp.total == 1, label.udpStamps.count == 1, label.tcp.total == 0,
              case .success(let time) = track.monotonic(ofWall: label.udpStamps[0]) else { return false }
        return time.upperBound >= marker.sentFrom && time.lowerBound <= marker.observedBy
    }

    /// The clock is verified only with a usable track whose samples bracket
    /// the whole capture (a sample ending at or before the capture opened,
    /// one starting at or after the final drain), at least `minimumMarkers`
    /// markers all valid, and every probe stamp mapped.
    public static func clockVerified(track: NetworkSpikeClockTrack, capture: ClosedRange<Int64>, markers: [Marker],
                                     minimumMarkers: Int, allMapped: Bool) -> Bool {
        guard track.problem == nil, let first = track.samples.first, let last = track.samples.last,
              first.monotonicAfter <= capture.lowerBound, last.monotonicBefore >= capture.upperBound else { return false }
        return allMapped && markers.count >= max(1, minimumMarkers) && markers.count <= maximumMarkers
            && markers.allSatisfy { markerValid($0, track: track) }
    }

    /// One pre-publication control: its lookup's monotonic interval, whether
    /// the lookup reached an outcome, and the capture stamps of physical
    /// questions carrying its own nonce.
    public struct Control: Equatable, Sendable {
        public let start: Int64
        public let end: Int64
        public let completed: Bool
        public let stamps: [Int64]
        public init(start: Int64, end: Int64, completed: Bool, stamps: [Int64]) {
            self.start = start; self.end = end; self.completed = completed; self.stamps = stamps
        }
    }
    /// How long after its lookup ends a control's question may still be read.
    public static let controlSlack: Int64 = 1_000_000

    /// A control is seen when its lookup completed and a question with its
    /// nonce maps, through the verified track, into the lookup's interval
    /// (to its end plus the slack). Another control's packet never counts:
    /// each control has its own nonce.
    public static func controlSeen(_ control: Control, track: NetworkSpikeClockTrack) -> Bool {
        guard control.completed, track.problem == nil, control.start <= control.end else { return false }
        let (latest, overflow) = control.end.addingReportingOverflow(controlSlack)
        guard !overflow else { return false }
        return control.stamps.contains { stamp in
            guard case .success(let time) = track.monotonic(ofWall: stamp) else { return false }
            return time.upperBound >= control.start && time.lowerBound <= latest
        }
    }

    /// Everything that keeps the egress capture from being complete. Any one
    /// set prevents a quiet case.
    public struct Egress: Equatable, Sendable {
        public var uncapturedInterface = false
        public var uninspectable: UInt32 = 0
        public var tcpIncomplete = false
        public var capacityExhausted = false
        public var drainGap = false
        public var finalDrained = false
        public var drops: UInt64 = 0
        public var monitorHeld = false
        public var indexChanged = false
        public var inventoryUnchanged = false
        /// At the start and the end, the default routes and every configured
        /// resolver's route selected a captured interface.
        public var routesCaptured = false
        /// The interception check found the host quiet before the case and
        /// after teardown.
        public var quiescent = false
        public init() {}
        public var covered: Bool {
            !uncapturedInterface && uninspectable == 0 && !tcpIncomplete && !capacityExhausted && !drainGap && finalDrained
                && drops == 0 && monitorHeld && !indexChanged && inventoryUnchanged && routesCaptured && quiescent
        }
    }
}

/// Measurement 18's preflight, as a pure check over what the lane read.
public enum NetworkSpikeReadinessPreflight {
    /// One interface address, as `getifaddrs` listed it.
    public struct Address: Equatable, Sendable {
        public let name: String
        public let up: Bool
        public let loopback: Bool
        public let pointToPoint: Bool
        public let ipv4: Bool
        /// An IPv6 link-local address.
        public let linkLocal: Bool
        public init(name: String, up: Bool, loopback: Bool, pointToPoint: Bool, ipv4: Bool, linkLocal: Bool) {
            self.name = name; self.up = up; self.loopback = loopback; self.pointToPoint = pointToPoint
            self.ipv4 = ipv4; self.linkLocal = linkLocal
        }
    }

    /// Interface name stems that are tunnels.
    static let tunnelStems: Set<String> = ["utun", "ipsec", "ppp", "gif", "stf", "tun", "tap"]

    /// Another tunnel carrying traffic: an up, non-loopback interface that is
    /// point-to-point or has a tunnel name, with an IPv4 address or an IPv6
    /// address that is not link-local. The system's own tunnels hold only
    /// link-local addresses and do not count.
    public static func otherTunnel(_ addresses: [Address]) -> Bool {
        addresses.contains { entry in
            guard entry.up, !entry.loopback, entry.ipv4 || !entry.linkLocal else { return false }
            if entry.pointToPoint { return true }
            let stem = String(entry.name.prefix { !$0.isNumber })
            return tunnelStems.contains(stem) && entry.name.dropFirst(stem.count).allSatisfy(\.isNumber)
        }
    }
}

#if DEBUG && ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

/// Measurement 18's egress evidence for one case: the routing-socket watch,
/// the physical capture, the clock track and the clock markers, all on one
/// sampler thread. The capture is shared with the prober, which registers
/// each probe's nonce before it launches, so every use takes `lock`.
final class RouteSliceReadinessEgress: @unchecked Sendable {
    /// The sampler's cadence: a capture drain and a routing-socket read each pass.
    static let pass: useconds_t = 10_000
    static let markerInterval: Int64 = 3_000_000
    /// How long a marker or control may take to appear in the capture.
    static let sightingDeadline: Int64 = 5_000_000
    /// The physical control address: a documentation address nothing answers.
    static let markerDestination = NetworkSpikeCapturedPacket.markerDestination
    /// Bounds on what one case keeps: an hour of clock samples, and route
    /// events past which the watch counts as overflowed.
    static let maximumClockSamples = 36_000
    static let maximumEvents = 8_192

    struct Marker {
        let nonce: NetworkSpikeNonce
        let sentFrom: Int64
        var observedBy: Int64?
    }

    private let lock = NSLock()
    let capture: RootNetworkSpikeCapture
    private let monitor: Int32
    private let markerSocket: Int32
    /// The interface the marker destination's unscoped route selected when the case began.
    let markerIndex: UInt32
    let captureOpened: Int64
    private(set) var finalDrainEnded: Int64?
    private var clock: [NetworkSpikeClockTrack.Sample] = []
    private var markers: [Marker] = []
    private var events: [NetworkSpikeEgressWatch.Event] = []
    private var monitorOverflow = false
    private var clockFull = false
    private var monitorLost = false
    private var drainGap = false
    private var failure: String?
    private var stopping = false
    private var thread: Thread?
    private let done = DispatchSemaphore(value: 0)
    private var counts: NetworkSpikeCaptureCounts?

    /// Opens the watch first, then the clock track, then the capture, so
    /// the watch and the track cover the capture's whole life.
    init(owner: NetworkSpikeNonce) throws {
        monitor = zeovpn_lane_route_monitor_open()
        guard monitor >= 0 else { throw RootNetworkSpikeFailure.worker }
        markerSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard markerSocket >= 0, fcntl(markerSocket, F_SETFD, FD_CLOEXEC) == 0 else {
            if markerSocket >= 0 { close(markerSocket) }
            close(monitor); throw RootNetworkSpikeFailure.worker
        }
        var index: UInt32 = 0
        guard Self.markerDestination.withUnsafeBufferPointer({ zeovpn_lane_readiness_route_select(AF_INET, $0.baseAddress, 0, &index) }) == 0
        else { close(markerSocket); close(monitor); throw RootNetworkSpikeFailure.worker }
        markerIndex = index
        clock.append(Self.clockSample())
        do {
            let opened = try RootNetworkSpikeCapture(nonce: owner, matchDomains: [NetworkSpikeLookupRequest.fixtureDomain], reduceTCP: true)
            opened.trackedLimit = NetworkSpikeMarkerLimits.trackedNonces
            capture = opened
        } catch { close(markerSocket); close(monitor); throw error }
        captureOpened = RelayExchange.now()
    }

    deinit {
        capture.close()
        close(markerSocket)
        close(monitor)
    }

    static func clockSample() -> NetworkSpikeClockTrack.Sample {
        let before = RelayExchange.now()
        var wall = timespec()
        clock_gettime(CLOCK_REALTIME, &wall)
        let after = RelayExchange.now()
        return .init(monotonicBefore: before, wall: Int64(wall.tv_sec) * 1_000_000 + Int64(wall.tv_nsec) / 1_000, monotonicAfter: after)
    }

    /// Registers a probe or control nonce before its lookup launches.
    func track(_ nonce: NetworkSpikeNonce) throws { try lock.withLock { try capture.track(nonce) } }
    func trackControl(_ nonce: NetworkSpikeNonce) throws { try lock.withLock { try capture.trackControl(nonce) } }

    func start() {
        let thread = Thread { [self] in run(); done.signal() }
        thread.name = "readiness-egress"
        self.thread = thread
        thread.start()
    }

    private func fail(_ reason: String) { lock.withLock { if failure == nil { failure = reason } } }

    /// Whether `interval` has passed since `last`; always for the first tick.
    static func due(_ last: Int64?, now: Int64, interval: Int64) -> Bool {
        guard let last else { return true }
        let (elapsed, overflow) = now.subtractingReportingOverflow(last)
        return overflow || elapsed >= interval
    }

    /// Appends within `limit`; false (nothing kept) once full.
    static func append<T>(_ value: T, to list: inout [T], limit: Int) -> Bool {
        guard list.count < limit else { return false }
        list.append(value)
        return true
    }

    /// Under `lock`: one clock sample, latching a full track.
    private func keep(_ sample: NetworkSpikeClockTrack.Sample) {
        if !Self.append(sample, to: &clock, limit: Self.maximumClockSamples) { clockFull = true }
    }

    private func run() {
        var lastClock = lock.withLock { clock.last?.monotonicAfter }
        var lastMarker: Int64?
        while !lock.withLock({ stopping }) {
            let now = RelayExchange.now()
            if Self.due(lastClock, now: now, interval: NetworkSpikeClockTrack.interval) {
                let sample = Self.clockSample()
                lock.withLock { keep(sample) }
                lastClock = sample.monotonicAfter
            }
            if Self.due(lastMarker, now: now, interval: Self.markerInterval),
               lock.withLock({ markers.count }) < NetworkSpikeReadinessCapture.maximumMarkers - 1 {
                do { try sendMarker() } catch { fail("marker-send") }
                lastMarker = now
            }
            do { try drain() } catch { fail("capture-drain") }
            readMonitor()
            usleep(Self.pass)
        }
    }

    /// One capture pass; a pass that left frames unread is a gap.
    private func drain() throws {
        try lock.withLock {
            if !(try capture.sample()) { drainGap = true }
            notePendingMarkers()
        }
    }

    /// Under `lock`: stamps each pending marker whose frame the capture has now returned.
    private func notePendingMarkers() {
        let observed = RelayExchange.now()
        for position in markers.indices where markers[position].observedBy == nil {
            if capture.udpByLabel[markers[position].nonce.label] != nil { markers[position].observedBy = observed }
        }
    }

    private func readMonitor() {
        var buffer = [zeovpn_lane_route_event](repeating: .init(), count: 256)
        var overflow: Int32 = 0
        let count = zeovpn_lane_route_monitor_read(monitor, &buffer, Int32(buffer.count), &overflow)
        lock.withLock {
            guard count >= 0 else { monitorLost = true; return }
            if overflow != 0 { monitorOverflow = true }
            for event in buffer.prefix(Int(count)) {
                guard let kind = NetworkSpikeEgressWatch.Kind(rawValue: event.kind) else { monitorLost = true; continue }
                if !Self.append(.init(kind: kind, index: event.index, flags: event.flags), to: &events, limit: Self.maximumEvents) {
                    monitorOverflow = true
                }
            }
        }
    }

    /// Sends one marker question, `<nonce>.<fixture domain>` for A, to the
    /// physical control address, with its nonce registered first.
    private func sendMarker() throws {
        let nonce = try RouteSliceReadinessProber.freshNonce()
        try track(nonce)
        let name = nonce.label + "." + NetworkSpikeLookupRequest.fixtureDomain
        var query: [UInt8] = [UInt8.random(in: 0...255), UInt8.random(in: 0...255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { query.append(UInt8(label.utf8.count)); query += Array(label.utf8) }
        query += [0, 0, 1, 0, 1]
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(53).bigEndian
        withUnsafeMutableBytes(of: &address.sin_addr) { $0.copyBytes(from: Self.markerDestination) }
        let sentFrom = RelayExchange.now()
        let sent = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sendto(markerSocket, query, query.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        lock.withLock { markers.append(.init(nonce: nonce, sentFrom: sentFrom, observedBy: nil)) }
        guard sent == query.count else { throw RootNetworkSpikeFailure.worker }
    }

    /// Ends the sampler, sends the last marker and waits for it, then the
    /// final drain and a clock sample after it. True when the thread ended.
    func finish() -> Bool {
        lock.withLock { stopping = true }
        guard thread == nil || done.wait(timeout: .now() + .seconds(5)) == .success else { fail("sampler-stuck"); return false }
        do { try sendMarker() } catch { fail("marker-send") }
        let deadline = RelayExchange.now() + Self.sightingDeadline
        while RelayExchange.now() < deadline, lock.withLock({ markers.last?.observedBy == nil }) {
            do { try drain() } catch { fail("capture-drain"); break }
            clockTick()
            usleep(Self.pass)
        }
        // A final marker never read means the capture's end is not shown.
        if lock.withLock({ markers.last?.observedBy == nil }) { fail("final-marker-unseen") }
        do {
            let sealed = try lock.withLock { try capture.counts() }
            lock.withLock { counts = sealed; finalDrainEnded = RelayExchange.now() }
        } catch { fail("capture-seal") }
        readMonitor()
        let last = Self.clockSample()
        lock.withLock { keep(last) }
        return true
    }

    private func clockTick() {
        let last = lock.withLock { clock.last?.monotonicAfter }
        if Self.due(last, now: RelayExchange.now(), interval: NetworkSpikeClockTrack.interval) {
            let sample = Self.clockSample(); lock.withLock { keep(sample) }
        }
    }

    /// Reads the capture under the lock.
    func read<T>(_ body: (RootNetworkSpikeCapture) -> T) -> T { lock.withLock { body(capture) } }

    /// The evidence, once `finish` returned.
    struct Evidence {
        let track: NetworkSpikeClockTrack
        let markers: [NetworkSpikeReadinessCapture.Marker]
        let counts: NetworkSpikeCaptureCounts?
        let events: [NetworkSpikeEgressWatch.Event]
        let monitorOverflow: Bool
        let monitorLost: Bool
        let drainGap: Bool
        let indexChanged: Bool
        let interfaceIndices: Set<UInt32>
        let failure: String?
        let captureOpened: Int64
        let finalDrainEnded: Int64?
        let labels: (String) -> NetworkSpikeReadinessCapture.Label?
    }

    func evidence() -> Evidence {
        lock.withLock {
            let capture = self.capture
            let labels: (String) -> NetworkSpikeReadinessCapture.Label? = { label in Self.label(label, capture) }
            // A marker counts only when every question with its nonce went to
            // the marker destination and was read on the expected handle.
            let markers = self.markers.map { marker -> NetworkSpikeReadinessCapture.Marker in
                let label = marker.nonce.label
                let indices = capture.udpIndicesByLabel[label] ?? []
                let udp = capture.udpByLabel[label].map { UInt64($0.fixture) + UInt64($0.other) } ?? 0
                let toDestination = UInt64(capture.udpMarkerDestinationByLabel[label] ?? 0)
                return .init(sentFrom: marker.sentFrom, observedBy: marker.observedBy ?? .max, label: labels(label) ?? .none,
                             onExpectedHandle: indices == [markerIndex] && udp > 0 && toDestination == udp)
            }
            return Evidence(track: NetworkSpikeClockTrack(samples: clock), markers: markers, counts: counts, events: events,
                            monitorOverflow: monitorOverflow, monitorLost: monitorLost, drainGap: drainGap, indexChanged: capture.indexChanged,
                            interfaceIndices: capture.interfaceIndices, failure: failure ?? (clockFull ? "clock-capacity" : nil), captureOpened: captureOpened,
                            finalDrainEnded: finalDrainEnded, labels: labels)
        }
    }

    static func selfTest() throws {
        struct Failed: Error {}
        // The first tick is always due, even at the clock's extremes.
        guard due(nil, now: .min, interval: markerInterval), due(nil, now: 0, interval: markerInterval),
              !due(0, now: markerInterval - 1, interval: markerInterval), due(0, now: markerInterval, interval: markerInterval),
              due(.max, now: .min, interval: markerInterval) else { throw Failed() }
        var list: [Int] = []
        guard append(1, to: &list, limit: 2), append(2, to: &list, limit: 2), !append(3, to: &list, limit: 2), list == [1, 2] else { throw Failed() }
    }

    /// A label's record from the capture; nil when its counts do not fit together.
    static func label(_ label: String, _ capture: RootNetworkSpikeCapture) -> NetworkSpikeReadinessCapture.Label? {
        let udp = capture.udpByLabel[label], tcp = capture.tcpByLabel[label]
        guard let udpClasses = NetworkSpikeReadinessCapture.Classes(spikeFixture: udp?.fixture ?? 0, elsewhere: udp?.other ?? 0,
                                                                     readinessServer: capture.udpReadinessServerByLabel[label] ?? 0),
              let tcpClasses = NetworkSpikeReadinessCapture.Classes(spikeFixture: tcp?.fixture ?? 0, elsewhere: tcp?.other ?? 0,
                                                                     readinessServer: capture.tcpReadinessServerByLabel[label] ?? 0)
        else { return nil }
        return .init(udp: udpClasses, udpStamps: capture.udpStampsByLabel[label] ?? [], tcp: tcpClasses)
    }
}
#endif

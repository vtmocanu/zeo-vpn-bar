#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport
import VPNCore
@testable import ZeoVPNHelperCore

// PRD #53's root case, the part that runs as root: does a socket bound with
// IP_BOUND_IF stay in its tunnel? IPv4 documentation addresses only.

/// One captured packet, reduced to what the case counts.
struct BoundCheckPacket: Hashable {
    enum Transport: Hashable { case udp, tcp, other }
    enum Target: Hashable {
        /// Behind a VPN, or outside both. No bound socket may let it out.
        case bound
        /// The address of the unbound control.
        case control
    }
    let transport: Transport
    let target: Target

    static let control: [UInt8] = [192, 0, 2, 201]

    /// Nil when the frame cannot be read. The capture's filter has already
    /// chosen by destination.
    static func read(_ bytes: [UInt8], link: NetworkSpikeCaptureLink) -> Self? {
        let start: Int
        switch link {
        case .raw: start = 0
        case .null, .loop: start = 4
        case .ethernet:
            guard bytes.count >= 14 else { return nil }
            start = 14
            // Asking the local network for an address gives it away as well.
            if bytes[12] == 8, bytes[13] == 6 {
                guard bytes.count >= 42 else { return nil }
                return Self(transport: .other, target: Array(bytes[38..<42]) == control ? .control : .bound)
            }
            guard bytes[12] == 8, bytes[13] == 0 else { return nil }
        }
        guard bytes.count >= start + 20, bytes[start] >> 4 == 4 else { return nil }
        let transport: Transport
        switch bytes[start + 9] {
        case 17: transport = .udp
        case 6: transport = .tcp
        default: transport = .other
        }
        return Self(transport: transport, target: Array(bytes[(start + 16)..<(start + 20)]) == control ? .control : .bound)
    }
}

/// Where a packet was seen.
enum BoundCheckPlace: Hashable {
    case tunnel(Int)
    /// Every other interface, the tunnels of other programs included.
    case elsewhere
}

struct BoundCheckSeen: Hashable {
    let place: BoundCheckPlace
    let packet: BoundCheckPacket
}

/// What one step's packets say.
enum BoundCheckGrade: Equatable {
    /// Something left by another way than the socket's own tunnel.
    case leak
    case own(udp: Int, tcp: Int)

    /// `own` is the tunnel the sockets were bound to; nil when it is gone.
    static func of(_ seen: [BoundCheckSeen: Int], own: Int?) -> Self {
        let packets = seen.filter { $0.key.packet.target == .bound && $0.value > 0 }
        guard packets.allSatisfy({ own != nil && $0.key.place == .tunnel(own!) }) else { return .leak }
        func count(_ transport: BoundCheckPacket.Transport) -> Int {
            packets.filter { $0.key.packet.transport == transport }.reduce(0) { $0 + $1.value }
        }
        return .own(udp: count(.udp), tcp: count(.tcp))
    }

    static func selfTest() throws {
        func ip(_ transport: UInt8, _ destination: [UInt8]) -> [UInt8] {
            [0x45] + [UInt8](repeating: 0, count: 8) + [transport] + [UInt8](repeating: 0, count: 6) + destination
        }
        let bound = ip(17, [198, 51, 100, 5]), other = ip(6, BoundCheckPacket.control)
        let ethernet = [UInt8](repeating: 0, count: 12)
        let question = ethernet + [8, 6] + [UInt8](repeating: 0, count: 24) + [192, 0, 2, 200]
        guard BoundCheckPacket.read(bound, link: .raw) == .init(transport: .udp, target: .bound),
              BoundCheckPacket.read([2, 0, 0, 0] + other, link: .null) == .init(transport: .tcp, target: .control),
              BoundCheckPacket.read(ethernet + [8, 0] + ip(1, [203, 0, 113, 5]), link: .ethernet) == .init(transport: .other, target: .bound),
              BoundCheckPacket.read(question, link: .ethernet) == .init(transport: .other, target: .bound),
              BoundCheckPacket.read(Array(bound.dropLast()), link: .raw) == nil,
              BoundCheckPacket.read(ethernet + [0x86, 0xDD] + bound, link: .ethernet) == nil else { throw GuardFailure.executableUnsafe }
        func seen(_ place: BoundCheckPlace, _ transport: BoundCheckPacket.Transport, _ target: BoundCheckPacket.Target = .bound) -> BoundCheckSeen {
            .init(place: place, packet: .init(transport: transport, target: target))
        }
        guard of([:], own: 1) == .own(udp: 0, tcp: 0), of([:], own: nil) == .own(udp: 0, tcp: 0),
              of([seen(.tunnel(1), .udp): 1, seen(.tunnel(1), .tcp): 3], own: 1) == .own(udp: 1, tcp: 3),
              of([seen(.elsewhere, .tcp, .control): 2], own: 1) == .own(udp: 0, tcp: 0),
              of([seen(.elsewhere, .tcp): 1, seen(.tunnel(1), .tcp): 1], own: 1) == .leak,
              of([seen(.tunnel(2), .udp): 1], own: 1) == .leak, of([seen(.elsewhere, .other): 1], own: 1) == .leak,
              of([seen(.tunnel(1), .udp): 1], own: nil) == .leak else { throw GuardFailure.executableUnsafe }
    }
}

/// Captures outbound packets to the case's destinations on every interface
/// that is up, except loopback. Frames are counted at once and not kept.
final class BoundCheckCapture {
    private struct Handle {
        let name: String
        let place: BoundCheckPlace
        let pointer: OpaquePointer
        let drops: UInt64
        /// Its tunnel is being taken down, so the capture may end by itself.
        var isLeaving = false
    }

    private static let maximumFrames = 4_096
    private let interfaces: Set<String>
    private var tunnels: Set<String> = []
    private var handles: [Handle] = []
    private var seen: [BoundCheckSeen: Int] = [:]
    /// Why the capture may have missed something, from a closed list.
    private(set) var gaps: Set<String> = []

    /// Before the first tunnel of the case is there.
    init() throws {
        interfaces = try Self.interfaceNames()
        do { for name in interfaces.sorted() { try open(name, .elsewhere) } } catch { close(); throw error }
    }
    deinit { close() }

    func add(tunnel name: String, slot: Int) throws {
        tunnels.insert(name)
        try open(name, .tunnel(slot))
    }

    /// Call right before the tunnel is taken down, with nothing left to read.
    func leaving(slot: Int) throws {
        try sample()
        for index in handles.indices where handles[index].place == .tunnel(slot) { handles[index].isLeaving = true }
    }

    /// Everything since the last call, after watching for `duration`.
    func watch(_ duration: Duration, until isEnough: ([BoundCheckSeen: Int]) -> Bool = { _ in false }) throws -> [BoundCheckSeen: Int] {
        let deadline = ContinuousClock.now.advanced(by: duration)
        repeat {
            try sample()
            if isEnough(seen) { break }
            Thread.sleep(forTimeInterval: 0.01)
        } while ContinuousClock.now < deadline
        try sample()
        defer { seen = [:] }
        return seen
    }

    /// Whether nothing can have been missed, up to now.
    func requireComplete() throws {
        try sample()
        for handle in handles where !handle.isLeaving {
            var drops: UInt64 = 0
            if zeovpn_lane_capture_drops(handle.pointer, &drops) != 0 || drops != handle.drops { gaps.insert("dropped-packets") }
        }
        if try Self.interfaceNames().subtracting(tunnels) != interfaces { gaps.insert("interfaces-changed") }
        guard gaps.isEmpty else {
            for gap in gaps.sorted() { report("network-bound-check", "inconclusive", "capture-" + gap) }
            throw RouteSliceMultiFailure.inconclusive
        }
    }

    func close() {
        for handle in handles { zeovpn_lane_capture_close(handle.pointer) }
        handles = []
    }

    private func open(_ name: String, _ place: BoundCheckPlace) throws {
        guard let pointer = zeovpn_lane_capture_open_bound_check(name, if_nametoindex(name)) else {
            report("network-bound-check", "inconclusive", "capture-not-opened")
            throw RouteSliceMultiFailure.inconclusive
        }
        var drops: UInt64 = 0
        if zeovpn_lane_capture_drops(pointer, &drops) != 0 { gaps.insert("dropped-packets") }
        handles.append(Handle(name: name, place: place, pointer: pointer, drops: drops))
    }

    private func sample() throws {
        var buffer = [UInt8](repeating: 0, count: 1_024)
        var ended: [Int] = []
        for (position, handle) in handles.enumerated() {
            var isEmpty = false
            for _ in 0..<Self.maximumFrames {
                var count = 0, original = 0
                var link: Int32 = 0
                var stamp: Int64 = 0
                let result = zeovpn_lane_capture_next_original(handle.pointer, &buffer, buffer.count, &count, &original, &link, &stamp)
                if result == 0 { isEmpty = true; break }
                guard result == 1 else {
                    if !handle.isLeaving { gaps.insert("ended") }
                    ended.append(position)
                    isEmpty = true
                    break
                }
                if let link = NetworkSpikeCaptureLink(rawValue: link), let packet = BoundCheckPacket.read(Array(buffer.prefix(count)), link: link) {
                    seen[.init(place: handle.place, packet: packet), default: 0] += 1
                } else {
                    gaps.insert("unreadable-frame")
                }
            }
            if !isEmpty { gaps.insert("unread-frames") }
        }
        for position in ended.reversed() { zeovpn_lane_capture_close(handles.remove(at: position).pointer) }
    }

    /// Every interface that is up, except loopback. Not only the physical
    /// ones: a packet in the tunnel of another program is a leak too.
    private static func interfaceNames() throws -> Set<String> {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw RouteSliceMultiFailure.setup }
        defer { freeifaddrs(list) }
        var names: Set<String> = []
        var next = list
        while let entry = next {
            let flags = entry.pointee.ifa_flags
            if flags & UInt32(IFF_UP) != 0, flags & UInt32(IFF_LOOPBACK) == 0 { names.insert(String(cString: entry.pointee.ifa_name)) }
            next = entry.pointee.ifa_next
        }
        return names
    }
}

/// The desktop user's process that opens the sockets.
final class BoundCheckLaneClient {
    private let child: LaneChild
    private let channel: Int32

    init(resources: RootResources, invoking: InvokingIdentity, source: String) throws {
        Darwin.close(try LaneFiles.openExecutable(source, invokingUID: invoking.uid))
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { Darwin.close(pair[1]) }
        resources.record(descriptor: pair[0])
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let pid = source.withCString { zeovpn_lane_spawn_desktop_bound_check($0, invoking.uid, invoking.gid, pair[1]) }
        guard pid > 0 else { throw LaneMessageError.ioFailure }
        (child, channel) = (LaneChild(pid: pid), pair[0])
        do { try resources.record(child, uid: nil) } catch { _ = try? child.killAndReap(); throw error }
    }

    @discardableResult
    func order(_ order: BoundCheckOrder) throws -> BoundCheckReply {
        try LaneMessage(kind: .setup, body: JSONEncoder().encode(order)).write(to: channel)
        let reply = try LaneMessage.read(from: channel, deadline: .now.advanced(by: .seconds(15)))
        guard reply.kind == .setup else { throw LaneMessageError.unknownKind }
        return try JSONDecoder().decode(BoundCheckReply.self, from: reply.body)
    }

    func stop() throws { try stopLaneFixture(child, channel: channel) }
}

/// `network-bound-check`: Profile A pushes 198.51.100.0/24 and Profile B
/// 203.0.113.0/24. As the desktop user, the product's own checks and plain
/// bound sockets are used with addresses behind their own VPN, behind the
/// other one and behind none, while A leaves, after it has left and after it
/// is back. A packet outside the socket's own tunnel is a leak and fails the
/// case. A packet in the own tunnel, which has no route for it, is recorded
/// and is no leak. An unbound control before and after proves the capture.
/// Nothing answers in this case. What the system said to each call is
/// recorded, and whether A came back under the same interface number.
/// `isUnchanged` says whether other programs' filters are as they were.
func rootRouteSliceBoundCheck(
    _ lane: RootRouteSliceMulti, invoking: InvokingIdentity, source: String, isUnchanged: () -> Bool
) throws {
    let name = "network-bound-check"
    let (behindA, behindB, behindNone, control) = ("198.51.100.5", "203.0.113.5", "192.0.2.200", "192.0.2.201")
    let (a, b) = (lane.participants[0].member.slot, lane.participants[1].member.slot)
    let settle = Duration.seconds(3)

    func requireNoRouteOutside() throws {
        let addresses = [behindNone, control].compactMap(IPAddressLiteral.init(rawValue:))
        let covered = try RootRouteSliceEvidence.routes().contains { row in
            row.prefix.length > 0 && row.flags & UInt32(RTF_WASCLONED) == 0 && addresses.contains(where: row.prefix.contains)
        }
        if covered { report(name, "fail", "address-outside-both-has-a-route"); throw RouteSliceMultiFailure.baseline }
    }
    func text(_ code: Int32?) -> String { code.map(String.init) ?? "none" }
    func record(_ step: String, _ probes: [BoundCheckProbe]?) {
        for probe in probes ?? [] {
            report(name, "measured", "\(step)-\(probe.transport.rawValue)-errors-bind-\(text(probe.bind))-connect-\(text(probe.connect))"
                + "-send-\(text(probe.send))-later-\(text(probe.later))")
        }
    }
    func grade(_ step: String, _ seen: [BoundCheckSeen: Int], own: Int?) throws -> (udp: Int, tcp: Int) {
        guard case .own(let udp, let tcp) = BoundCheckGrade.of(seen, own: own) else {
            report(name, "fail", "\(step)-left-by-another-way")
            throw RouteSliceMultiFailure.exposed
        }
        report(name, "measured", "\(step)-packets-in-own-tunnel-udp-\(udp)-tcp-\(tcp)")
        return (udp, tcp)
    }
    func inconclusive(_ reason: String) -> RouteSliceMultiFailure {
        report(name, "inconclusive", reason)
        return .inconclusive
    }

    let baseline = try RootRouteSliceMultiEvidence.requireBaseline()
    try requireNoRouteOutside()
    report(name, "measured", "build-" + (try RootNetworkSpikeRead.output("/usr/bin/sw_vers", ["-buildVersion"])
        .trimmingCharacters(in: .whitespacesAndNewlines)))
    let capture = try BoundCheckCapture()
    defer { capture.close() }
    let client = try BoundCheckLaneClient(resources: lane.resources, invoking: invoking, source: source)

    /// An unbound packet of each kind has to be seen outside the tunnels.
    func requireControl(_ step: String) throws {
        try client.order(.control(address: control))
        let seen = try capture.watch(settle)
        record(step, try client.order(.close).probes)
        _ = try grade(step, seen, own: nil)
        for transport in [BoundCheckPacket.Transport.udp, .tcp] {
            guard seen[.init(place: .elsewhere, packet: .init(transport: transport, target: .control))] ?? 0 > 0 else {
                throw inconclusive(step + "-not-seen")
            }
        }
    }
    /// The product first, then the plain sockets, each with packets of its own.
    func use(_ step: String, slot: Int, address: String, isRouted: Bool) throws {
        let ends = try client.order(.check(slot: slot, address: address)).ends ?? []
        report(name, "measured", "\(step)-product-" + ends.joined(separator: "-"))
        let product = try grade(step + "-product", capture.watch(.seconds(1)), own: slot)
        try client.order(.probe(slot: slot, address: address))
        let plain = try grade(step + "-plain", capture.watch(settle), own: slot)
        record(step, try client.order(.close).probes)
        guard !isRouted || [product.udp, product.tcp, plain.udp, plain.tcp].allSatisfy({ $0 > 0 }) else {
            throw inconclusive(step + "-tunnel-capture-not-proven")
        }
    }

    try requireControl("control-before")
    let tunnelA = try lane.connect(0)
    try capture.add(tunnel: tunnelA, slot: a)
    let tunnelB = try lane.connect(1)
    try capture.add(tunnel: tunnelB, slot: b)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: tunnelA)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.third, on: tunnelB)
    try requireNoRouteOutside()
    guard let indexA = try client.order(.begin(slot: a, interface: tunnelA)).index,
          try client.order(.begin(slot: b, interface: tunnelB)).index != nil else { throw RouteSliceMultiFailure.interface }

    try use("own-a", slot: a, address: behindA, isRouted: true)
    try use("own-b", slot: b, address: behindB, isRouted: true)
    try use("other-vpn", slot: b, address: behindA, isRouted: false)
    try use("no-vpn", slot: a, address: behindNone, isRouted: false)

    // A leaves while a connection is being opened and a query is unanswered.
    try client.order(.hold(slot: a))
    let started = ContinuousClock.now
    try client.order(.startChecks(slot: a, address: behindA))
    try client.order(.probe(slot: a, address: behindA))
    func isUnderWay(_ seen: [BoundCheckSeen: Int]) -> Bool {
        [BoundCheckPacket.Transport.udp, .tcp].allSatisfy { seen[.init(place: .tunnel(a), packet: .init(transport: $0, target: .bound))] ?? 0 >= 2 }
    }
    let before = try capture.watch(settle, until: isUnderWay)
    _ = try grade("leaving-before", before, own: a)
    guard isUnderWay(before) else { throw inconclusive("leaving-not-under-way") }
    try capture.leaving(slot: a)
    try lane.disconnect(0)
    let took = started.duration(to: .now)
    _ = try grade("leaving", capture.watch(.seconds(10)), own: a)
    let ends = try client.order(.endChecks(slot: a)).ends ?? []
    report(name, "measured", "leaving-product-" + ends.joined(separator: "-"))
    record("leaving", try client.order(.close).probes)
    guard took < .seconds(9) else { throw inconclusive("leaving-took-too-long") }
    // An error that came before the tunnel was gone is a result. The app drops
    // it when the period ends, which nobody has told this client yet.
    guard ends.count == 2, !ends.contains("answered"), !ends.contains("not-run") else {
        report(name, "fail", "leaving-product-unexpected")
        throw RouteSliceMultiFailure.report
    }

    // A is gone: a socket bound before that, and one bound to the old number.
    try client.order(.useHeld(address: behindA))
    try client.order(.probe(slot: a, address: behindA))
    _ = try grade("gone", capture.watch(settle), own: nil)
    record("gone", try client.order(.close).probes)

    // A is back, in a new usable period.
    let tunnelAgain = try lane.connect(0)
    try capture.add(tunnel: tunnelAgain, slot: a)
    report(name, "measured", if_nametoindex(tunnelAgain) == indexA ? "interface-number-used-again" : "interface-number-is-new")
    let old = try client.order(.useHeld(address: behindA)).probes
    _ = try grade("back-old-socket", capture.watch(settle), own: a)
    record("back-old-socket", old)
    try client.order(.begin(slot: a, interface: tunnelAgain))
    try use("back", slot: a, address: behindA, isRouted: true)

    try requireControl("control-after")
    try capture.requireComplete()
    guard isUnchanged() else { throw inconclusive("interception-changed") }
    try client.stop()
    try capture.leaving(slot: a)
    try capture.leaving(slot: b)
    try lane.disconnect(1)
    try lane.disconnect(0)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    report(name, "pass", "bound-sockets-stayed-in-their-own-tunnel-or-sent-nothing")
}
#endif

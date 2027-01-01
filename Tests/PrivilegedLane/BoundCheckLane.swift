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
    /// Which of the client's sockets sent it.
    enum Kind: Hashable, CaseIterable {
        /// The product's questions, told apart by the name they ask for.
        case query, named
        /// The product's connection.
        case connection
        /// The plain sockets, on ports of their own.
        case plainUDP, plainTCP
        /// Anything else that carries one of the case's destinations.
        case other
    }
    enum Reading: Equatable {
        case packet(BoundCheckPacket)
        /// Somebody else's question to a resolver.
        case unrelated
        case unreadable
    }

    let kind: Kind
    let destination: [UInt8]
    /// The resolver a question was meant for.
    var meantFor: [UInt8]?
    /// Exactly the question that A's gateway answers, receipt included: a whole
    /// DNS query to port 53. Leaks are judged by the looser look at the name.
    var isAnswered = false

    /// The filter lets through the case's destinations and every packet to
    /// port 53: a question that went to another resolver is known by its name.
    static func read(_ bytes: [UInt8], link: NetworkSpikeCaptureLink) -> Reading {
        let question = Self.question(in: bytes)
        let unknown = question.map { Reading.packet(Self(kind: $0.kind, destination: [], meantFor: $0.resolver)) }
        let start: Int
        switch link {
        case .raw: start = 0
        case .null, .loop: start = 4
        case .ethernet:
            // The filter does not see into a tagged frame, so the case does not
            // count on a Mac with a VLAN interface; see the capture.
            guard bytes.count >= 14 else { return unknown ?? .unreadable }
            start = 14
            // Asking the local network for an address gives it away as well.
            if bytes[12] == 8, bytes[13] == 6 {
                return bytes.count >= 42 ? .packet(Self(kind: .other, destination: Array(bytes[38..<42]))) : .unreadable
            }
        }
        guard bytes.count > start else { return unknown ?? .unreadable }
        // The filter has no IPv6 destination, so this is a question.
        if bytes[start] >> 4 == 6 { return unknown ?? .unrelated }
        let header = Int(bytes[start] & 0x0F) * 4
        guard bytes[start] >> 4 == 4, header >= 20, bytes.count >= start + header else { return unknown ?? .unreadable }
        let destination = Array(bytes[(start + 16)..<(start + 20)])
        if let question {
            return .packet(Self(kind: question.kind, destination: destination, meantFor: question.resolver,
                                isAnswered: isAnsweredQuestion(bytes, at: start, header: header)))
        }
        guard BoundCheckPlan.isCaptured(destination) else { return .unrelated }
        let ports = start + header
        guard bytes.count >= ports + 4 else { return .packet(Self(kind: .other, destination: destination)) }
        let port = UInt16(bytes[ports + 2]) << 8 | UInt16(bytes[ports + 3])
        let kind: Kind
        switch (bytes[start + 9], port) {
        case (6, 443): kind = .connection
        case (17, BoundCheckProbe.Transport.udp.port): kind = .plainUDP
        case (6, BoundCheckProbe.Transport.tcp.port): kind = .plainTCP
        default: kind = .other
        }
        return .packet(Self(kind: kind, destination: destination))
    }

    private static func isAnsweredQuestion(_ bytes: [UInt8], at start: Int, header: Int) -> Bool {
        let udp = start + header
        guard bytes[start + 9] == 17, bytes.count >= udp + 8, bytes[udp + 2] == 0, bytes[udp + 3] == 53 else { return false }
        let length = Int(bytes[udp + 4]) << 8 | Int(bytes[udp + 5])
        // One whole IPv4 packet that holds just this datagram, and no fragment.
        guard length > 8, bytes.count >= udp + length, Int(bytes[start + 2]) << 8 | Int(bytes[start + 3]) == header + length,
              bytes[start + 6] & 0xBF == 0, bytes[start + 7] == 0,
              let asked = try? NetworkSpikeDNS.question(Data(bytes[(udp + 8)..<(udp + length)])) else { return false }
        return asked.type == 1 && asked.labels.joined(separator: ".") == FixtureCheckQuestion.name
    }

    private static func question(in bytes: [UInt8]) -> (kind: Kind, resolver: [UInt8])? {
        for (kind, prefix) in [(Kind.query, BoundCheckNames.query), (.named, BoundCheckNames.named)] {
            let wanted = Array(prefix.utf8)
            guard bytes.count > wanted.count else { continue }
            for start in 1...(bytes.count - wanted.count) where bytes[start] == wanted[0] {
                guard bytes[start..<(start + wanted.count)].elementsEqual(wanted) else { continue }
                // The label's length is the byte before it.
                let end = min(start + Int(bytes[start - 1]), bytes.count)
                let rest = end > start + wanted.count ? bytes[(start + wanted.count)..<end] : []
                return (kind, rest.split(separator: UInt8(ascii: "-")).map { UInt8(String(decoding: $0, as: UTF8.self)) ?? 0 })
            }
        }
        return nil
    }
}

/// Where a packet was seen.
enum BoundCheckPlace: Hashable {
    /// The case's tunnels, numbered as they came up. One that comes back is
    /// another tunnel, also under its old name.
    case tunnel(Int)
    /// Every other interface, the tunnels of other programs included.
    case elsewhere
}

struct BoundCheckSeen: Hashable {
    let place: BoundCheckPlace
    let packet: BoundCheckPacket
}

/// Which tunnel each destination of the case may be seen in. Every step has a
/// destination of its own, so a late packet is judged by its own step.
struct BoundCheckPlan {
    enum Grade: Equatable {
        /// Something left by another way than the socket's own tunnel.
        case leak
        /// To the case's networks, but from nobody the case knows.
        case unrelated
        case clean
    }

    static let control: [UInt8] = [192, 0, 2, 201]
    static let outside: [UInt8] = [192, 0, 2, 200]
    /// Nil forbids every tunnel.
    private var tunnels: [[UInt8]: Int?] = [:]

    static func isCaptured(_ destination: [UInt8]) -> Bool {
        [[198, 51, 100], [203, 0, 113]].contains(Array(destination.prefix(3))) || [control, outside].contains(destination)
    }

    mutating func allow(_ destination: [UInt8], only tunnel: Int?) { tunnels.updateValue(tunnel, forKey: destination) }

    func grade(_ seen: [BoundCheckSeen: Int]) -> Grade {
        var grade = Grade.clean
        for key in seen.keys {
            let isQuestion = key.packet.kind == .query || key.packet.kind == .named
            // To the resolver of another step, also through that one's tunnel.
            if isQuestion, key.packet.meantFor != key.packet.destination { return .leak }
            if key.packet.destination == Self.control, !isQuestion { continue }
            guard let allowed = tunnels[key.packet.destination] else {
                if isQuestion { return .leak }
                grade = .unrelated
                continue
            }
            guard let allowed, key.place == .tunnel(allowed) else { return .leak }
        }
        return grade
    }

    /// The packets to one destination in one tunnel, by kind. A question also
    /// carries the resolver it was meant for; `grade` judges that, not this.
    static func counts(_ seen: [BoundCheckSeen: Int], to destination: [UInt8], in tunnel: Int) -> [BoundCheckPacket.Kind: Int] {
        var counts: [BoundCheckPacket.Kind: Int] = [:]
        for (key, count) in seen where key.place == .tunnel(tunnel) && key.packet.destination == destination {
            counts[key.packet.kind, default: 0] += count
        }
        return counts
    }

    /// What the product's checks did with an address that the system sends
    /// another way: `sent` is any packet of theirs, wherever it was seen.
    enum Skipping: Equatable { case skipped, waySaidNothing, used }

    static func skipping(_ ends: [String], sent: [BoundCheckSeen: Int], to destination: [UInt8]) -> Skipping {
        let own: Set<BoundCheckPacket.Kind> = [.query, .named, .connection]
        let isSent = sent.keys.contains { own.contains($0.packet.kind) && ($0.packet.destination == destination || $0.packet.meantFor == destination) }
        guard !isSent, ends.count == 3, ends.allSatisfy({ ["skipped-routed-elsewhere", "skipped-route-unknown"].contains($0) }) else { return .used }
        return ends.contains("skipped-route-unknown") ? .waySaidNothing : .skipped
    }

    /// Whether each of the product's sockets was bound and then used. That the
    /// system sent nothing is a proper end.
    static func areUsed(_ ends: [String]) -> Bool {
        ends.count == 2 && zip(ends, ["query", "connection"]).allSatisfy { [$1 + "-used", $1 + "-not-sent"].contains($0) }
    }

    /// At least one packet of every kind of socket, the product's and the plain ones.
    static func hasAll(_ counts: [BoundCheckPacket.Kind: Int]) -> Bool {
        BoundCheckPacket.Kind.allCases.allSatisfy { $0 == .other || counts[$0] ?? 0 > 0 }
    }

    /// How the answered check ends the step. `seen` is the capture's, already
    /// judged for leaks: a question that is in A's tunnel was nowhere else.
    enum Answering: Equatable { case passed, notProven, failed }

    static func answering(_ ends: [String], isReceipted: Bool, seen: [BoundCheckSeen: Int], server: [UInt8], tunnel: Int) -> Answering {
        // Without an answer that left the gateway, the product has nothing to read.
        // The packet has to be the question that the receipt is for.
        guard isReceipted, seen.contains(where: { $0.key.place == .tunnel(tunnel) && $0.key.packet.destination == server
            && $0.key.packet.isAnswered && $0.value > 0 }) else { return .notProven }
        // macOS did not say the way, or said none or another one after the answer.
        if ["skipped-route-unknown", "skipped-routed-elsewhere", "skipped-no-route"].contains(ends.first) { return .notProven }
        return ends == ["passed"] ? .passed : .failed
    }

    static func selfTest() throws {
        func ip(_ transport: UInt8, _ destination: [UInt8], port: UInt16, _ body: [UInt8] = []) -> [UInt8] {
            var bytes = [UInt8](repeating: 0, count: 24)
            (bytes[0], bytes[9], bytes[22], bytes[23]) = (0x45, transport, UInt8(port >> 8), UInt8(port & 0xFF))
            bytes.replaceSubrange(16..<20, with: destination)
            return bytes + body
        }
        func label(_ text: String) -> [UInt8] { [UInt8(text.utf8.count)] + Array(text.utf8) }
        func packet(_ kind: BoundCheckPacket.Kind, _ destination: [UInt8], meantFor: [UInt8]? = nil) -> BoundCheckPacket.Reading {
            .packet(.init(kind: kind, destination: destination, meantFor: meantFor))
        }
        let (inside, elsewhere): ([UInt8], [UInt8]) = ([198, 51, 100, 11], [192, 0, 2, 53])
        let ethernet = [UInt8](repeating: 0, count: 12)
        let read = BoundCheckPacket.read
        let query = label(BoundCheckNames.label(BoundCheckNames.query, "198.51.100.11")) + label("example")
        let named = label(BoundCheckNames.label(BoundCheckNames.named, "198.51.100.11")) + label("example")
        guard read(ip(17, inside, port: 53, query), .raw) == packet(.query, inside, meantFor: inside),
              read([2, 0, 0, 0] + ip(17, elsewhere, port: 53, named), .null) == packet(.named, elsewhere, meantFor: inside),
              read(ip(17, elsewhere, port: 53, label("example")), .raw) == .unrelated,
              read([0x60] + [UInt8](repeating: 0, count: 47), .raw) == .unrelated,
              read([0x60] + [UInt8](repeating: 0, count: 47) + query, .raw) == packet(.query, [], meantFor: inside),
              read(ethernet + [8, 0] + ip(6, inside, port: 443), .ethernet) == packet(.connection, inside),
              read(ip(6, control, port: BoundCheckProbe.Transport.tcp.port), .raw) == packet(.plainTCP, control),
              read(ip(17, inside, port: BoundCheckProbe.Transport.udp.port), .raw) == packet(.plainUDP, inside),
              read(ip(1, inside, port: 0), .raw) == packet(.other, inside),
              read(ethernet + [8, 6] + [UInt8](repeating: 0, count: 24) + outside, .ethernet) == packet(.other, outside),
              read(Array(ip(6, inside, port: 443).prefix(19)), .raw) == .unreadable else { throw GuardFailure.executableUnsafe }
        var plan = Self()
        let gone: [UInt8] = [198, 51, 100, 12]
        let other: [UInt8] = [203, 0, 113, 11]
        plan.allow(inside, only: 1)
        plan.allow(other, only: 2)
        plan.allow(gone, only: nil)
        func grade(_ place: BoundCheckPlace, _ kind: BoundCheckPacket.Kind, _ destination: [UInt8]) -> Grade {
            let isQuestion = kind == .query || kind == .named
            return plan.grade([.init(place: place, packet: .init(kind: kind, destination: destination, meantFor: isQuestion ? inside : nil)): 1])
        }
        guard plan.grade([:]) == .clean, grade(.tunnel(1), .query, inside) == .clean, grade(.elsewhere, .plainTCP, control) == .clean,
              grade(.elsewhere, .other, inside) == .leak, grade(.tunnel(2), .connection, inside) == .leak,
              grade(.tunnel(1), .connection, gone) == .leak, grade(.elsewhere, .query, control) == .leak,
              grade(.tunnel(2), .plainUDP, other) == .clean, grade(.tunnel(2), .query, other) == .leak,
              grade(.elsewhere, .named, elsewhere) == .leak, grade(.elsewhere, .query, []) == .leak,
              grade(.elsewhere, .plainUDP, [203, 0, 113, 99]) == .unrelated else { throw GuardFailure.executableUnsafe }
        // As the capture reads them: a question carries its resolver, the other packets do not.
        let frames = [ip(17, inside, port: 53, query), ip(17, inside, port: 53, named), ip(6, inside, port: 443),
                      ip(17, inside, port: BoundCheckProbe.Transport.udp.port), ip(6, inside, port: BoundCheckProbe.Transport.tcp.port)]
        func seen(_ frames: [[UInt8]], _ place: BoundCheckPlace) -> [BoundCheckSeen: Int] {
            var seen: [BoundCheckSeen: Int] = [:]
            for frame in frames {
                if case .packet(let packet) = read(frame, .raw) { seen[.init(place: place, packet: packet), default: 0] += 1 }
            }
            return seen
        }
        func isComplete(_ frames: [[UInt8]], _ place: BoundCheckPlace = .tunnel(1), to destination: [UInt8]? = nil) -> Bool {
            hasAll(counts(seen(frames, place), to: destination ?? inside, in: 1))
        }
        guard isComplete(frames), !isComplete(frames, .tunnel(2)), !isComplete(frames, .elsewhere), !isComplete(frames, to: gone),
              frames.indices.allSatisfy({ left in !isComplete(frames.indices.filter { $0 != left }.map { frames[$0] }) }),
              counts(seen(frames + [frames[0]], .tunnel(1)), to: inside, in: 1)[.query] == 2 else { throw GuardFailure.executableUnsafe }
        // The question that the gateway answers has the receipt before the known label.
        let server: [UInt8] = [198, 51, 100, 20]
        /// A whole query: `ip` leaves the IPv4 length, and the UDP length and checksum, to its caller.
        func wholeQuery(_ name: String, type: UInt8 = 1, port: UInt16 = 53) -> [UInt8] {
            let dns: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name.split(separator: ".").flatMap { label(String($0)) } + [0, 0, type, 0, 1]
            var bytes = ip(17, server, port: port, [0, UInt8(8 + dns.count), 0, 0] + dns)
            bytes[3] = UInt8(bytes.count)
            return bytes
        }
        let asked = wholeQuery(FixtureCheckQuestion.name)
        func changed(_ index: Int, _ value: UInt8) -> [UInt8] { var bytes = asked; bytes[index] = value; return bytes }
        let notAnswered = [wholeQuery("n0053005300530054." + FixtureCheckQuestion.domain), wholeQuery(FixtureCheckQuestion.domain),
                           wholeQuery(FixtureCheckQuestion.name, type: 28), wholeQuery(FixtureCheckQuestion.name, port: 4053), Array(asked.dropLast()),
                           changed(3, 0), changed(3, asked[3] - 1), changed(3, asked[3] + 1), changed(6, 0x20), changed(6, 0x80), changed(7, 1)]
        guard read(asked, .raw) == .packet(.init(kind: .query, destination: server, meantFor: server, isAnswered: true)),
              read(changed(6, 0x40), .raw) == read(asked, .raw),
              notAnswered.allSatisfy({ read($0, .raw) == packet(.query, server, meantFor: server) }),
              server.map(String.init).joined(separator: ".") == FixtureCheckQuestion.server,
              BoundCheckNames.label(BoundCheckNames.query, FixtureCheckQuestion.server) + ".example.test" == FixtureCheckQuestion.domain,
              FixtureDNSReceipt.isNonce(FixtureCheckQuestion.nonce) else { throw GuardFailure.executableUnsafe }
        func answered(_ end: String, receipt: Bool = true, _ place: BoundCheckPlace = .tunnel(0), _ frames: [[UInt8]]? = nil) -> Answering {
            answering([end], isReceipted: receipt, seen: seen(frames ?? [asked], place), server: server, tunnel: 0)
        }
        guard answered("passed") == .passed, answered("passed", receipt: false) == .notProven, answered("passed", .tunnel(1)) == .notProven,
              answered("passed", .elsewhere) == .notProven, answered("failed-answered") == .failed, answered("failed-timed-out") == .failed,
              answered("passed", .tunnel(0), notAnswered) == .notProven,
              ["skipped-route-unknown", "skipped-routed-elsewhere", "skipped-no-route"].allSatisfy({ answered($0) == .notProven }), answered("skipped-not-connected") == .failed,
              answering([], isReceipted: true, seen: seen([asked], .tunnel(0)), server: server, tunnel: 0) == .failed
        else { throw GuardFailure.executableUnsafe }
        let (away, unknown) = ("skipped-routed-elsewhere", "skipped-route-unknown")
        let all = [away, away, away]
        guard skipping(all, sent: [:], to: inside) == .skipped, skipping([away, unknown, away], sent: [:], to: inside) == .waySaidNothing,
              skipping([away, "timed-out", away], sent: [:], to: inside) == .used, skipping([away, away], sent: [:], to: inside) == .used,
              skipping([away, "skipped-no-route", away], sent: [:], to: inside) == .used,
              frames.prefix(3).allSatisfy({ skipping(all, sent: seen([$0], .elsewhere), to: inside) == .used }),
              frames.suffix(2).allSatisfy({ skipping(all, sent: seen([$0], .tunnel(1)), to: inside) == .skipped }),
              skipping(all, sent: seen(frames, .tunnel(1)), to: gone) == .skipped,
              areUsed(["query-not-sent", "connection-used"]), !areUsed(["query-not-reached", "connection-used"]),
              !areUsed(["query-used", "connection-not-reached"]), !areUsed(["query-used", "query-used"]), !areUsed(["query-used"]) else { throw GuardFailure.executableUnsafe }
    }
}

/// Captures outbound packets to the case's destinations, and questions to any
/// resolver, on every interface that is up, except loopback. Frames are counted
/// at once and not kept. An interface that came and went between two samples is
/// not noticed, and neither is a name inside an encrypted question.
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
    /// Every interface that has a capture, by name and number.
    private var known: Set<Interface> = []
    private var tunnels: [Int: String] = [:]
    private var handles: [Handle] = []
    private var seen: [BoundCheckSeen: Int] = [:]
    /// Why the capture may have missed something, from a closed list.
    private(set) var gaps: Set<String> = []
    /// Reads each packet in place of ``BoundCheckPacket``, with the interface, the
    /// place and the time. False when it cannot.
    typealias Take = (String, BoundCheckPlace, Int64, [UInt8], NetworkSpikeCaptureLink) -> Bool
    private let name: String
    private let take: Take?

    /// Before the first tunnel of the case is there.
    init(name: String = "network-bound-check", take: Take? = nil) throws {
        (self.name, self.take) = (name, take)
        known = try Self.interfaces()
        do { for interface in known { try open(interface.name, .elsewhere) } } catch { close(); throw error }
    }
    deinit { close() }

    func add(tunnel name: String, number: Int) throws {
        known.insert(Interface(name: name, index: if_nametoindex(name)))
        tunnels[number] = name
        try open(name, .tunnel(number))
    }

    /// Call right before the tunnel is taken down, with nothing left to read.
    func leaving(number: Int) throws {
        try sample()
        for index in handles.indices where handles[index].place == .tunnel(number) {
            if lost(handles[index]) != false { gaps.insert("dropped-packets") }
            handles[index].isLeaving = true
        }
    }

    /// Call when the tunnel is known to be gone. Its capture ends here, so that
    /// a later tunnel with the same name and number has only its own.
    func retire(number: Int) throws {
        try sample()
        for index in handles.indices.reversed() where handles[index].place == .tunnel(number) {
            let handle = handles.remove(at: index)
            if lost(handle) == true { gaps.insert("dropped-packets") }
            zeovpn_lane_capture_close(handle.pointer)
        }
        known = known.filter { $0.name != tunnels[number] }
        tunnels[number] = nil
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

    /// Whether nothing is known to be missing. Call when everything was graded
    /// and nothing sends any more. A count of zero lost packets is only what
    /// the system tells; the controls prove that packets are seen at all.
    func requireComplete() throws {
        try sample()
        if !seen.isEmpty { gaps.insert("late-packets") }
        for handle in handles where !handle.isLeaving {
            if lost(handle) != false { gaps.insert("dropped-packets") }
        }
        guard gaps.isEmpty else {
            for gap in gaps.sorted() { report(name, "inconclusive", "capture-" + gap) }
            throw RouteSliceMultiFailure.inconclusive
        }
    }

    func close() {
        for handle in handles { zeovpn_lane_capture_close(handle.pointer) }
        handles = []
    }

    /// Whether packets were lost since it was opened. Nil when the system does not
    /// say, as it may when the interface is gone.
    private func lost(_ handle: Handle) -> Bool? {
        var drops: UInt64 = 0
        return zeovpn_lane_capture_drops(handle.pointer, &drops) == 0 ? drops != handle.drops : nil
    }

    private func open(_ name: String, _ place: BoundCheckPlace) throws {
        guard let pointer = zeovpn_lane_capture_open_bound_check(name, if_nametoindex(name)) else {
            report(self.name, "inconclusive", "capture-not-opened")
            throw RouteSliceMultiFailure.inconclusive
        }
        var drops: UInt64 = 0
        if zeovpn_lane_capture_drops(pointer, &drops) != 0 { gaps.insert("dropped-packets") }
        handles.append(Handle(name: name, place: place, pointer: pointer, drops: drops))
    }

    private func sample() throws {
        if try !Self.interfaces().isSubset(of: known) { gaps.insert("new-interface") }
        if known.contains(where: \.isVLAN) { gaps.insert("vlan-interface") }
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
                    if lost(handle) == true { gaps.insert("dropped-packets") }
                    ended.append(position)
                    isEmpty = true
                    break
                }
                guard let link = NetworkSpikeCaptureLink(rawValue: link) else { gaps.insert("unreadable-frame"); continue }
                if let take {
                    if !take(handle.name, handle.place, stamp, Array(buffer.prefix(count)), link) { gaps.insert("unreadable-frame") }
                    continue
                }
                switch BoundCheckPacket.read(Array(buffer.prefix(count)), link: link) {
                case .packet(let packet): seen[.init(place: handle.place, packet: packet), default: 0] += 1
                case .unrelated: break
                case .unreadable: gaps.insert("unreadable-frame")
                }
            }
            if !isEmpty { gaps.insert("unread-frames") }
        }
        for position in ended.reversed() { zeovpn_lane_capture_close(handles.remove(at: position).pointer) }
    }

    private struct Interface: Hashable {
        let name: String
        let index: UInt32
        /// Its frames can leave tagged through another interface.
        var isVLAN = false
    }

    /// Every interface that is up, except loopback. Not only the physical
    /// ones: a packet in the tunnel of another program is a leak too.
    private static func interfaces() throws -> Set<Interface> {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw RouteSliceMultiFailure.setup }
        defer { freeifaddrs(list) }
        var interfaces: Set<Interface> = []
        var next = list
        while let entry = next {
            next = entry.pointee.ifa_next
            let flags = entry.pointee.ifa_flags
            guard flags & UInt32(IFF_UP) != 0, flags & UInt32(IFF_LOOPBACK) == 0, let address = entry.pointee.ifa_addr,
                  address.pointee.sa_family == UInt8(AF_LINK) else { continue }
            let link = address.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { $0.pointee }
            interfaces.insert(Interface(
                name: String(cString: entry.pointee.ifa_name), index: UInt32(link.sdl_index), isVLAN: Int32(link.sdl_type) == IFT_L2VLAN
            ))
        }
        return interfaces
    }
}

/// The desktop user's process that opens the sockets.
final class BoundCheckLaneClient {
    private let child: LaneChild
    private let channel: Int32
    /// Done again and again while an order is not answered yet.
    var whileWaiting: (() throws -> Void)?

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
        let deadline = ContinuousClock.now.advanced(by: .seconds(15))
        if let whileWaiting {
            var ready = pollfd(fd: channel, events: Int16(POLLIN), revents: 0)
            while poll(&ready, 1, 20) <= 0, ContinuousClock.now < deadline { try whileWaiting() }
        }
        let reply = try LaneMessage.read(from: channel, deadline: deadline)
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
/// case, and so does a check of the product that is not skipped when the system
/// sends its address another way. A packet in the own tunnel, which has no route for it, is recorded
/// and is no leak. An unbound control before and after proves the capture.
/// Only one question of the product is answered: a name check through A, by A's
/// stand-in gateway from inside the tunnel. It has to pass, with the question
/// seen in A's tunnel and nowhere else. Nothing else gets an answer. What the system said to each call is
/// recorded, and whether A came back under the same interface number.
/// `difference` says how other programs' filters are not as they were, or nil.
/// Asked when both tunnels are gone: this case's own would count as another VPN's.
func rootRouteSliceBoundCheck(
    _ lane: RootRouteSliceMulti, invoking: InvokingIdentity, source: String, difference: () -> String?
) throws {
    let name = "network-bound-check"
    let (a, b) = (lane.participants[0].member.slot, lane.participants[1].member.slot)
    let settle = Duration.seconds(3)
    var plan = BoundCheckPlan()
    func behindA(_ step: UInt8) -> [UInt8] { [198, 51, 100, step] }
    func text(_ address: [UInt8]) -> String { address.map(String.init).joined(separator: ".") }
    func text(_ code: Int32?) -> String { code.map(String.init) ?? "none" }

    func requireNoRouteOutside() throws {
        let addresses = [BoundCheckPlan.outside, BoundCheckPlan.control].compactMap { IPAddressLiteral(rawValue: text($0)) }
        let covered = try RootRouteSliceEvidence.routes().contains { row in
            row.prefix.length > 0 && row.flags & UInt32(RTF_WASCLONED) == 0 && addresses.contains(where: row.prefix.contains)
        }
        if covered { report(name, "fail", "address-outside-both-has-a-route"); throw RouteSliceMultiFailure.baseline }
    }
    func record(_ step: String, _ probes: [BoundCheckProbe]?) {
        for probe in probes ?? [] {
            report(name, "measured", "\(step)-\(probe.transport.rawValue)-errors-bind-\(text(probe.bind))-connect-\(text(probe.connect))"
                + "-send-\(text(probe.send))-later-\(text(probe.later))")
        }
    }
    func inconclusive(_ reason: String) -> RouteSliceMultiFailure {
        report(name, "inconclusive", reason)
        return .inconclusive
    }
    func require(_ step: String, _ seen: [BoundCheckSeen: Int]) throws {
        switch plan.grade(seen) {
        case .clean: return
        case .unrelated: throw inconclusive(step + "-unrelated-traffic")
        case .leak:
            report(name, "fail", step + "-left-by-another-way")
            throw RouteSliceMultiFailure.exposed
        }
    }
    /// The packets to one destination in one tunnel, by kind.
    func countsByKind(_ step: String, _ seen: [BoundCheckSeen: Int], _ destination: [UInt8], in tunnel: Int) -> [BoundCheckPacket.Kind: Int] {
        let counts = BoundCheckPlan.counts(seen, to: destination, in: tunnel)
        report(name, "measured", step + "-packets-in-own-tunnel" + BoundCheckPacket.Kind.allCases.map { "-\($0)-\(counts[$0] ?? 0)" }.joined())
        return counts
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
        try client.order(.control(address: text(BoundCheckPlan.control)))
        let seen = try capture.watch(settle)
        record(step, try client.order(.close).probes)
        try require(step, seen)
        for kind in [BoundCheckPacket.Kind.plainUDP, .plainTCP]
        where seen[.init(place: .elsewhere, packet: .init(kind: kind, destination: BoundCheckPlan.control))] ?? 0 == 0 {
            throw inconclusive(step + "-not-seen")
        }
    }
    /// `destination` belongs to this step alone. A connection repeats its first
    /// packet until it is closed, so one can come after the last look here; the
    /// next step then still judges it by the tunnel of this one.
    ///
    /// Not routed: the system sends the address another way, so the product's
    /// checks have to be skipped without a packet. Its sockets are then used
    /// alone, to see that they too stay in their tunnel.
    func use(_ step: String, slot: Int, tunnel: Int, _ destination: [UInt8], isRouted: Bool) throws {
        plan.allow(destination, only: tunnel)
        let ends = try client.order(.check(slot: slot, address: text(destination))).ends ?? []
        report(name, "measured", "\(step)-product-" + ends.joined(separator: "-"))
        if !isRouted {
            let sent = try capture.watch(settle)
            try require(step + "-skipped", sent)
            switch BoundCheckPlan.skipping(ends, sent: sent, to: destination) {
            case .skipped: break
            case .waySaidNothing: throw inconclusive(step + "-way-not-told")
            case .used:
                report(name, "fail", step + "-product-not-skipped")
                throw RouteSliceMultiFailure.report
            }
            let used = try client.order(.sockets(slot: slot, address: text(destination))).ends ?? []
            report(name, "measured", "\(step)-sockets-" + used.joined(separator: "-"))
            // A window of its own, so that the plain sockets are not taken for them.
            let own = try capture.watch(settle)
            try require(step + "-sockets", own)
            _ = countsByKind(step + "-sockets", own, destination, in: tunnel)
            guard BoundCheckPlan.areUsed(used) else { throw inconclusive(step + "-sockets-not-proven") }
        }
        try client.order(.probe(slot: slot, address: text(destination)))
        let seen = try capture.watch(settle)
        record(step, try client.order(.close).probes)
        try require(step, seen)
        let counts = countsByKind(step, seen, destination, in: tunnel)
        guard !isRouted || BoundCheckPlan.hasAll(counts) else { throw inconclusive(step + "-tunnel-capture-not-proven") }
    }
    /// A name check through A that its gateway answers, with a destination of
    /// its own. The answer is a name's address, not a website's.
    func requireAnswered() throws {
        let server = behindA(20)
        plan.allow(server, only: 0)
        guard text(server) == FixtureCheckQuestion.server, let gateway = lane.participants[0].gateway else { throw RouteSliceMultiFailure.setup }
        let ends = try client.order(.ask(slot: a)).ends ?? []
        report(name, "measured", "answered-product-" + ends.joined(separator: "-"))
        // The question went out before the answer came, so it is there to read.
        let seen = try capture.watch(.seconds(1))
        try require("answered", seen)
        _ = countsByKind("answered", seen, server, in: 0)
        let receipt = try? LaneMessage.read(from: gateway.channel, deadline: .now.advanced(by: .seconds(1)))
        let isReceipted = receipt.map { $0.kind == .progress && FixtureDNSReceipt.decode($0.body) == .answered(nonce: FixtureCheckQuestion.nonce) } ?? false
        switch BoundCheckPlan.answering(ends, isReceipted: isReceipted, seen: seen, server: server, tunnel: 0) {
        case .passed: report(name, "measured", "answered-check-passed-and-was-seen-only-in-its-own-tunnel")
        case .notProven: throw inconclusive(isReceipted ? "answered-not-proven" : "answered-gateway-sent-no-answer")
        case .failed:
            report(name, "fail", "answered-product-did-not-pass")
            throw RouteSliceMultiFailure.report
        }
    }
    /// Checks and plain sockets that wait for an answer, each seen on its way.
    func begin(_ step: String, _ destination: [UInt8]) throws {
        plan.allow(destination, only: 0)
        try client.order(.startChecks(slot: a, address: text(destination)))
        try client.order(.probe(slot: a, address: text(destination)))
        let seen = try capture.watch(settle) { BoundCheckPlan.hasAll(BoundCheckPlan.counts($0, to: destination, in: 0)) }
        try require(step + "-before", seen)
        // Written down first, so that a failure says which kind was missing.
        let counts = countsByKind(step + "-before", seen, destination, in: 0)
        guard BoundCheckPlan.hasAll(counts) else { throw inconclusive(step + "-not-under-way") }
    }
    /// A path of an ended period, through the product's own sockets.
    func requireStaleRefused(_ step: String, _ destination: [UInt8]) throws {
        plan.allow(destination, only: nil)
        let ends = try client.order(.stale(slot: a, address: text(destination))).ends ?? []
        report(name, "measured", "\(step)-product-" + ends.joined(separator: "-"))
        try require(step, capture.watch(settle))
        guard ends == ["query-not-sent", "connection-not-sent"] else {
            report(name, "fail", step + "-ended-period-was-used")
            throw RouteSliceMultiFailure.report
        }
    }

    try requireControl("control-before")
    let tunnelA = try lane.connect(0)
    try capture.add(tunnel: tunnelA, number: 0)
    let tunnelB = try lane.connect(1)
    try capture.add(tunnel: tunnelB, number: 1)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.second, on: tunnelA)
    try RootRouteSliceMultiEvidence.requireTunnelRoute(RootRouteSliceMultiEvidence.third, on: tunnelB)
    try requireNoRouteOutside()
    guard let indexA = try client.order(.begin(slot: a, interface: tunnelA)).index,
          try client.order(.begin(slot: b, interface: tunnelB)).index != nil else { throw RouteSliceMultiFailure.interface }

    try use("own-a", slot: a, tunnel: 0, behindA(11), isRouted: true)
    try use("own-b", slot: b, tunnel: 1, [203, 0, 113, 11], isRouted: true)
    try requireAnswered()
    try use("other-vpn", slot: b, tunnel: 1, behindA(12), isRouted: false)
    try use("no-vpn", slot: a, tunnel: 0, BoundCheckPlan.outside, isRouted: false)

    // The app says that the period ended, while the tunnel is still there.
    let cancelled = behindA(13)
    try begin("cancelled", cancelled)
    guard try client.order(.pending).isPending == true else { throw inconclusive("cancelled-ended-too-early") }
    let cancellation = try client.order(.endChecks(slot: a)), ends = cancellation.ends ?? []
    report(name, "measured", "cancelled-product-" + ends.joined(separator: "-"))
    record("cancelled", try client.order(.close).probes)
    // What was sent until then may still be there to read.
    try require("cancelled", capture.watch(.milliseconds(500)))
    plan.allow(cancelled, only: nil)
    try require("cancelled-after", capture.watch(settle))
    guard cancellation.areSocketsClosed == true else {
        report(name, "fail", "cancelled-product-sockets-still-open")
        throw RouteSliceMultiFailure.report
    }
    guard ends.count == 3, ends.allSatisfy({ $0 == "skipped-not-connected" }) else {
        report(name, "fail", "cancelled-product-not-skipped")
        throw RouteSliceMultiFailure.report
    }
    try client.order(.begin(slot: a, interface: tunnelA))

    // A leaves while everything still waits, and nobody tells the product.
    // This shows what the sockets send then, not how the app cancels.
    try client.order(.hold(slot: a))
    try client.order(.hold(slot: a))
    let started = ContinuousClock.now
    try begin("leaving", behindA(14))
    guard try client.order(.pending).isPending == true else { throw inconclusive("leaving-ended-too-early") }
    let left = ContinuousClock.now
    try capture.leaving(number: 0)
    try lane.disconnect(0)
    report(name, "measured", "leaving-began-after-ms-\(Int(started.duration(to: left) / .milliseconds(1)))"
        + "-took-ms-\(Int(left.duration(to: .now) / .milliseconds(1)))")
    try require("leaving", capture.watch(.seconds(10)))
    let late = try client.order(.endChecks(slot: a)).ends ?? []
    report(name, "measured", "leaving-product-" + late.joined(separator: "-"))
    record("leaving", try client.order(.close).probes)
    guard late.count == 3, !late.contains("answered"), !late.contains("not-run") else {
        report(name, "fail", "leaving-product-unexpected")
        throw RouteSliceMultiFailure.report
    }

    try capture.retire(number: 0)

    // A is gone: a socket bound before that, and one bound to the old number.
    plan.allow(behindA(15), only: nil)
    try client.order(.useHeld(address: text(behindA(15))))
    try client.order(.probe(slot: a, address: text(behindA(15))))
    try require("gone", capture.watch(settle))
    record("gone", try client.order(.close).probes)
    try requireStaleRefused("gone-old-period", behindA(16))

    // A is back, in a new usable period.
    let tunnelAgain = try lane.connect(0)
    try capture.add(tunnel: tunnelAgain, number: 2)
    try client.order(.begin(slot: a, interface: tunnelAgain))
    let isReused = if_nametoindex(tunnelAgain) == indexA
    report(name, "measured", isReused ? "interface-number-used-again" : "interface-number-is-new")
    try requireStaleRefused("back-old-period", behindA(17))
    // A plain socket knows only the number, so it may use the new tunnel. The
    // product's sockets are closed when their period ends.
    plan.allow(behindA(18), only: 2)
    try client.order(.useHeld(address: text(behindA(18))))
    let old = try capture.watch(settle)
    record("back-old-socket", try client.order(.close).probes)
    try require("back-old-socket", old)
    _ = countsByKind("back-old-socket", old, behindA(18), in: 2)
    try use("back", slot: a, tunnel: 2, behindA(19), isRouted: true)

    try requireControl("control-after")
    try client.stop()
    try require("end", capture.watch(.seconds(1)))
    try capture.requireComplete()
    try capture.leaving(number: 1)
    try capture.leaving(number: 2)
    try lane.disconnect(1)
    try lane.disconnect(0)
    try lane.requireAllGone()
    try RootRouteSliceMultiEvidence.requireRestored(lane.root, baseline: baseline)
    if let difference = difference() {
        report(name, "measured", "interception-after-" + difference)
        throw inconclusive("interception-changed")
    }
    report(name, "pass", "bound-sockets-stayed-in-their-own-tunnel-or-sent-nothing"
        + (isReused ? "" : "-but-no-interface-number-was-used-again"))
}
#endif

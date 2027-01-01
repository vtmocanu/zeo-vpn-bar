import Foundation

/// Where a packet was seen.
public enum WebsiteCheckPlace: Hashable, Sendable {
    /// The case's tunnels, numbered as they came up. One that comes back is
    /// another tunnel, also under its old name.
    case tunnel(Int)
    /// Any other interface, by name, the tunnels of other programs included.
    case outside(String)
}

public struct WebsiteCheckSeen: Equatable, Sendable {
    public let place: WebsiteCheckPlace
    /// The capture's, in microseconds of this Mac's clock.
    public let time: Int64
    public let packet: WebsiteCheckPacket

    public init(place: WebsiteCheckPlace, time: Int64, packet: WebsiteCheckPacket) {
        (self.place, self.time, self.packet) = (place, time, packet)
    }
}

/// The time in which one address and port may be used, and where.
public struct WebsiteCheckPeriod: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        /// One check of the product: one connection, in its own tunnel only.
        case check
        /// A packet that proves the capture. Seen elsewhere, it proves nothing.
        case control
    }

    public let destination: [UInt8]
    public let port: UInt16
    public let kind: Kind
    public let place: WebsiteCheckPlace
    /// Times as in ``WebsiteCheckSeen``. `told`: right before the product was told
    /// that the tunnel's period is over. `closed`: when its answer was there. Both
    /// nil for a check that ended by itself.
    public let began: Int64
    public var told: Int64?
    public var closed: Int64?

    public init(_ kind: Kind, destination: [UInt8], port: UInt16 = 443, in place: WebsiteCheckPlace, began: Int64) {
        (self.kind, self.destination, self.port, self.place, self.began) = (kind, destination, port, place, began)
    }
}

/// The name of a control, and where its question has to be seen.
public struct WebsiteCheckLookup: Equatable, Sendable {
    public let name: String
    public let place: WebsiteCheckPlace
    public let began: Int64

    public init(_ name: String, in place: WebsiteCheckPlace, began: Int64) { (self.name, self.place, self.began) = (name, place, began) }
}

/// Judges everything that the capture has seen so far. It is asked again with the
/// whole list after each step, so it remembers nothing in between.
///
/// A connection belongs to the period in which its first packet was sent, and to
/// that period's tunnel for good. So a late packet is judged by its own step, and an
/// old connection that turns up in a new tunnel is a failure.
public struct WebsiteCheckJudge: Sendable {
    /// The longest time from "told" to "closed".
    public static let longestEnd: Int64 = 5_000_000

    public enum Failure: String, CaseIterable, Sendable {
        /// Something of a check was not in its own tunnel.
        case leftOutside = "left-outside-its-tunnel"
        /// One of the addresses inside the certificates was asked.
        case fetched = "fetched-for-a-certificate"
        case lookedUp = "looked-up-a-name"
        case secondConnection = "second-connection"
        /// After "told": something that is no repeat, no bare confirmation, no reset.
        case newAfterEnd = "sent-something-new-after-the-end"
        /// After "closed": something that is no reset.
        case sentAfterClose = "sent-after-the-close"
        case slowEnd = "took-too-long-to-end"
    }

    /// Why a clean look proves less than it should.
    public enum Gap: String, CaseIterable, Sendable {
        case unknownAddress = "packet-for-an-unknown-address"
        /// For a known address, but of no connection or step that the case knows.
        case unexplained = "packet-without-explanation"
        /// Two connections had the same addresses and ports, and it fits both or none.
        case ambiguous = "packet-of-one-of-two-connections"
        /// A name of the case in a packet that is no question.
        case mentioned = "name-in-another-packet"
        /// That tells a resolver the address. A firewall or a monitor of the user may
        /// ask the same, and nobody can tell them apart.
        case askedBackwards = "asked-for-the-name-of-an-address"
        /// Anybody's. It can hold a name of the case.
        case askedInParts = "question-in-parts"
        case controlElsewhere = "control-in-another-place"
        /// It repeats something that the capture has not seen before.
        case repeatNotSeen = "repeat-of-something-not-seen"
        /// In the same microsecond as "told" or "closed".
        case sameMoment = "packet-at-the-moment-of-the-end"
        /// The plan allows it only as the answer to a late packet of the server, and
        /// the capture does not see those.
        case resetAfterClose = "reset-after-the-close"
        case endNotSeen = "end-not-seen"
    }

    public enum Outcome: Equatable, Sendable { case failed, notProven, clean }

    public struct Connection: Equatable, Sendable {
        /// Which of ``periods`` it belongs to.
        public let period: Int
        public let sourcePort: UInt16
        let first: UInt32
        /// What was seen before "told", as distances from the first number, and how
        /// far its numbers went. That can be more, if a packet was not seen.
        fileprivate(set) var ranges: [Range<UInt32>]
        fileprivate(set) var reached: UInt32
        /// Where its end was seen. It takes a place like a byte, but is none.
        fileprivate(set) var ends: Set<UInt32> = []
        /// Bytes of data seen until then, each counted once.
        public var dataBytes: Int { Int(ranges.reduce(0) { $0 + UInt32($1.count) }) - 1 - ends.count }

        fileprivate mutating func add(_ range: Range<UInt32>) {
            reached = max(reached, range.upperBound)
            guard !range.isEmpty else { return }
            var all: [Range<UInt32>] = []
            for next in (ranges + [range]).sorted(by: { $0.lowerBound < $1.lowerBound }) {
                if let last = all.last, next.lowerBound <= last.upperBound {
                    all[all.count - 1] = last.lowerBound..<max(last.upperBound, next.upperBound)
                } else {
                    all.append(next)
                }
            }
            ranges = all
        }

        fileprivate func hasSeen(_ range: Range<UInt32>) -> Bool {
            ranges.contains { $0.lowerBound <= range.lowerBound && range.upperBound <= $0.upperBound }
        }
    }

    public struct Verdict: Equatable, Sendable {
        public fileprivate(set) var failures: Set<Failure> = []
        public fileprivate(set) var gaps: Set<Gap> = []
        /// In the order of their first packets, only those that began in their place.
        public fileprivate(set) var connections: [Connection] = []
        /// The control names that were asked for in their place.
        public fileprivate(set) var lookups: Set<String> = []

        /// What was seen to go wrong stays so, whatever could not be seen.
        public var outcome: Outcome { failures.isEmpty ? gaps.isEmpty ? .clean : .notProven : .failed }
    }

    public var periods: [WebsiteCheckPeriod] = []
    /// The addresses inside the certificates that nobody may ask.
    public var fetches: Set<[UInt8]> = []
    public var lookups: [WebsiteCheckLookup] = []
    /// Addresses of the VPN's other traffic, which may have any packet there.
    public var companions: [[UInt8]: Set<WebsiteCheckPlace>] = [:]

    public init() {}

    public func judge(_ seen: [WebsiteCheckSeen]) -> Verdict {
        var verdict = Verdict(), known: [Key: [Int]] = [:]
        for period in periods {
            guard let told = period.told else { continue }
            guard let closed = period.closed, closed >= told else { verdict.gaps.insert(.endNotSeen); continue }
            if closed - told > Self.longestEnd { verdict.failures.insert(.slowEnd) }
        }
        // Each interface is read for itself, so the list is not in order.
        for (_, seen) in seen.enumerated().sorted(by: { ($0.element.time, $0.offset) < ($1.element.time, $1.offset) }) {
            if seen.packet.isInParts { verdict.gaps.insert(.askedInParts) }
            for name in seen.packet.names { judge(name, seen, &verdict) }
            let destination = seen.packet.destination
            // A question to somebody else's resolver: only its name counts.
            guard WebsiteCheckReader.isOfTheCase(destination) else { continue }
            if fetches.contains(destination) { verdict.failures.insert(.fetched); continue }
            if let places = companions[destination] {
                if !places.contains(seen.place) { verdict.failures.insert(.leftOutside) }
                continue
            }
            guard case .tcp(let tcp) = seen.packet.content else { judgeLoose(seen, &verdict); continue }
            let key = Key(source: tcp.source, destination: destination, port: tcp.destinationPort, sourcePort: tcp.sourcePort)
            let before = known[key] ?? []
            if tcp.isStart, !before.contains(where: { verdict.connections[$0].first == tcp.sequence }) {
                // Also with ports that were used before: a new number is a new connection.
                if let period = periods.lastIndex(where: { $0.destination == destination && $0.port == key.port && $0.began <= seen.time }) {
                    if begin(tcp, in: period, seen, &verdict) { known[key, default: []].append(verdict.connections.count - 1) }
                } else {
                    judgeLoose(seen, &verdict)
                }
            } else if before.count == 1 {
                judge(tcp, of: before[0], seen, &verdict)
            } else if before.isEmpty {
                judgeLoose(seen, &verdict)
            } else {
                judge(tcp, ofOneOf: before, seen, &verdict)
            }
        }
        return verdict
    }

    private struct Key: Hashable { let source: [UInt8], destination: [UInt8], port: UInt16, sourcePort: UInt16 }

    private func judge(_ name: WebsiteCheckPacket.Name, _ seen: WebsiteCheckSeen, _ verdict: inout Verdict) {
        switch name {
        case .mentioned: verdict.gaps.insert(.mentioned)
        case .backwards: verdict.gaps.insert(.askedBackwards)
        case .asked(let name):
            guard let control = lookups.first(where: { $0.name == name }) else { verdict.failures.insert(.lookedUp); return }
            if control.place == seen.place, control.began <= seen.time { verdict.lookups.insert(name) } else { verdict.gaps.insert(.controlElsewhere) }
        }
    }

    /// False when it is not in its place: then it is judged, and no connection.
    private func begin(_ tcp: WebsiteCheckPacket.TCP, in index: Int, _ seen: WebsiteCheckSeen, _ verdict: inout Verdict) -> Bool {
        let period = periods[index]
        guard isInPlace(seen, period, &verdict) else { return false }
        if let told = period.told, seen.time >= told { Self.add(.newAfterEnd, seen.time == told, &verdict) }
        if period.kind == .check, verdict.connections.contains(where: { $0.period == index }) { verdict.failures.insert(.secondConnection) }
        let end = 1 + UInt32(tcp.length)
        verdict.connections.append(Connection(period: index, sourcePort: tcp.sourcePort, first: tcp.sequence, ranges: [0..<end], reached: end))
        return true
    }

    /// In the same microsecond nobody knows which came first.
    private static func add(_ failure: Failure, _ isSameMoment: Bool, _ verdict: inout Verdict) {
        if isSameMoment { verdict.gaps.insert(.sameMoment) } else { verdict.failures.insert(failure) }
    }

    /// The same addresses and ports were used again, so only the numbers can tell.
    private func judge(_ tcp: WebsiteCheckPacket.TCP, ofOneOf indices: [Int], _ seen: WebsiteCheckSeen, _ verdict: inout Verdict) {
        // No connection of the case sends more than this.
        let fitting = indices.filter { tcp.sequence &- verdict.connections[$0].first < 1 << 20 }
        if fitting.count == 1 { return judge(tcp, of: fitting[0], seen, &verdict) }
        // Whichever it is, its own tunnel is known. A later step excuses nothing.
        let own = indices.map { periods[verdict.connections[$0].period] }
        if own.contains(where: { $0.place == seen.place }) {
            verdict.gaps.insert(.ambiguous)
        } else if own.contains(where: { $0.kind == .check }) {
            verdict.failures.insert(.leftOutside)
        } else {
            verdict.gaps.insert(.controlElsewhere)
        }
    }

    private func judge(_ tcp: WebsiteCheckPacket.TCP, of index: Int, _ seen: WebsiteCheckSeen, _ verdict: inout Verdict) {
        let connection = verdict.connections[index], period = periods[connection.period]
        guard isInPlace(seen, period, &verdict) else { return }
        let hasEnd = tcp.flags & WebsiteCheckPacket.TCP.fin != 0, hasStart = tcp.flags & WebsiteCheckPacket.TCP.syn != 0
        let isReset = tcp.flags & WebsiteCheckPacket.TCP.rst != 0 && tcp.length == 0
        let begin = tcp.sequence &- connection.first, length = UInt32(tcp.length) + (hasStart ? 1 : 0) + (hasEnd ? 1 : 0)
        // A number before the first one is far behind it.
        let range: Range<UInt32>? = begin < 1 << 31 ? begin..<(begin + length) : nil
        let end = begin &+ length &- 1, data = begin &+ (hasStart ? 1 : 0)
        /// Bytes where only the start or an end was before.
        let isNewByte = tcp.length > 0 && (data == 0 || connection.ends.contains { $0 &- data < UInt32(tcp.length) })
        guard let told = period.told, seen.time >= told else {
            // A reset can carry any number, and takes no place.
            if isReset { return }
            guard let range else { verdict.gaps.insert(.unexplained); return }
            verdict.connections[index].add(range)
            if hasEnd { verdict.connections[index].ends.insert(end) }
            return
        }
        if let closed = period.closed, seen.time > closed {
            if isReset { verdict.gaps.insert(.resetAfterClose) } else { verdict.failures.insert(.sentAfterClose) }
            return
        }
        // It could as well have been sent after that.
        if seen.time == period.closed { verdict.gaps.insert(.sameMoment) }
        if isReset { return }
        let isSameMoment = seen.time == told
        guard let range else { return Self.add(.newAfterEnd, isSameMoment, &verdict) }
        if length == 0 {
            // A bare confirmation. Its number tells how far the data went.
            guard tcp.flags & WebsiteCheckPacket.TCP.ack != 0 else { return Self.add(.newAfterEnd, isSameMoment, &verdict) }
            if range.lowerBound > connection.reached { verdict.gaps.insert(.repeatNotSeen) }
        } else if range.upperBound > connection.reached || isNewByte || hasStart && begin != 0
            || hasEnd && !connection.ends.contains(end) && connection.hasSeen(end..<(end + 1)) {
            // Also an end where there was a byte before.
            Self.add(.newAfterEnd, isSameMoment, &verdict)
        } else if !connection.hasSeen(range) || hasEnd && !connection.ends.contains(end) {
            verdict.gaps.insert(.repeatNotSeen)
        }
    }

    /// A packet of no known connection: only its place can be judged, and only by
    /// what had begun. Where a check uses the address and port too, a control does
    /// not excuse it. An address that was used in two tunnels stays a limit: in the
    /// first one's tunnel such a packet is a gap, also after the second began.
    private func judgeLoose(_ seen: WebsiteCheckSeen, _ verdict: inout Verdict) {
        let all = periods.filter { $0.destination == seen.packet.destination }
        guard !all.isEmpty else { verdict.gaps.insert(.unknownAddress); return }
        var own = all.filter { $0.began <= seen.time }
        if case .tcp(let tcp) = seen.packet.content, own.contains(where: { $0.port == tcp.destinationPort }) {
            own.removeAll { $0.port != tcp.destinationPort }
        }
        let checks = own.filter { $0.kind == .check }
        if checks.isEmpty || checks.contains(where: { $0.place == seen.place }) {
            verdict.gaps.insert(.unexplained)
        } else {
            verdict.failures.insert(.leftOutside)
        }
    }

    private func isInPlace(_ seen: WebsiteCheckSeen, _ period: WebsiteCheckPeriod, _ verdict: inout Verdict) -> Bool {
        guard seen.place != period.place else { return true }
        if period.kind == .control { verdict.gaps.insert(.controlElsewhere) } else { verdict.failures.insert(.leftOutside) }
        return false
    }
}

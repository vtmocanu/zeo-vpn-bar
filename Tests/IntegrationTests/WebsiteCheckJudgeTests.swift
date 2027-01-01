import PrivilegedLaneProtocol
import Testing

private typealias TCP = WebsiteCheckPacket.TCP
private let page: [UInt8] = [198, 51, 100, 31], away: [UInt8] = [192, 0, 2, 200], other: [UInt8] = [192, 0, 2, 53]
private let (syn, ack, rst, fin) = (TCP.syn, TCP.ack, TCP.rst, TCP.fin)

/// PRD #138's root case: what a captured packet says.
@Suite struct WebsiteCheckReaderTests {
    private let reader = WebsiteCheckReader(names: ["page-1.example.test", "page-11.example.test"])

    private func ip(_ transport: UInt8, _ destination: [UInt8], _ body: [UInt8]) -> [UInt8] {
        let total = 20 + body.count
        return [0x45, 0, UInt8(total >> 8), UInt8(total & 0xff), 0, 7, 0x40, 0, 64, transport, 0, 0, 192, 0, 2, 10] + destination + body
    }
    /// From port 50000 to 443, number 0x01020304, with 4 bytes of options.
    private func tcp(_ destination: [UInt8] = page, flags: UInt8 = ack, data: Int = 0) -> [UInt8] {
        ip(6, destination, [0xc3, 0x50, 1, 0xbb, 1, 2, 3, 4, 0, 0, 0, 0, 0x60, flags, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1] + [UInt8](repeating: 9, count: data))
    }
    private func label(_ name: String) -> [UInt8] { name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } }
    private func question(_ name: String, to destination: [UInt8] = other) -> [UInt8] {
        ip(17, destination, [0xc3, 0x50, 0, 53, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0] + label(name) + [0, 0, 1, 0, 1])
    }
    private func packet(_ destination: [UInt8], _ content: WebsiteCheckPacket.Content) -> WebsiteCheckReader.Reading {
        .packet(WebsiteCheckPacket(destination: destination, content: content))
    }
    private func packet(_ destination: [UInt8], _ content: WebsiteCheckPacket.Content = .other, asked name: String) -> WebsiteCheckReader.Reading {
        .packet(WebsiteCheckPacket(destination: destination, content: content, names: [.asked(name)]))
    }
    private func packet(_ destination: [UInt8], _ content: WebsiteCheckPacket.Content = .other, mentioned name: String) -> WebsiteCheckReader.Reading {
        .packet(WebsiteCheckPacket(destination: destination, content: content, names: [.mentioned(name)]))
    }
    private func segment(_ flags: UInt8 = ack, _ length: Int = 0) -> WebsiteCheckPacket.Content {
        .tcp(TCP(source: [192, 0, 2, 10], sourcePort: 50_000, destinationPort: 443, flags: flags, sequence: 0x0102_0304, length: length))
    }
    private let ethernet = [UInt8](repeating: 0, count: 12)

    @Test func aConnectionIsReadOnEveryLink() {
        #expect(reader.read(tcp(flags: syn), link: .raw) == packet(page, segment(syn)))
        #expect(reader.read([2, 0, 0, 0] + tcp(data: 7), link: .null) == packet(page, segment(ack, 7)))
        #expect(reader.read([0, 0, 0, 2] + tcp(data: 7), link: .loop) == packet(page, segment(ack, 7)))
        // What fills up a short frame is no data.
        #expect(reader.read(ethernet + [8, 0] + tcp() + [0, 0, 0, 0], link: .ethernet) == packet(page, segment()))
        // The capture keeps only the start of a long packet.
        #expect(reader.read(Array(tcp(data: 1_300).prefix(1_020)), link: .raw) == packet(page, segment(ack, 1_300)))
    }

    @Test func whatIsNoWholeConnectionPacketStillCounts() {
        func changed(_ index: Int, _ value: UInt8) -> [UInt8] { var bytes = tcp(data: 3); bytes[index] = value; return bytes }
        // A first part, a later part, no length, a header that is too short, UDP, ICMP.
        for bytes in [changed(6, 0x20), changed(7, 1), changed(3, 0), changed(32, 0x40), ip(17, page, [0, 1, 1, 0xbb]), ip(1, page, [])] {
            #expect(reader.read(bytes, link: .raw) == packet(page, .other))
        }
        #expect(reader.read(Array(tcp().prefix(39)), link: .raw) == packet(page, .other))
        // Asking the local network who has the address.
        #expect(reader.read(ethernet + [8, 6] + [UInt8](repeating: 0, count: 24) + away, link: .ethernet) == packet(away, .other))
        #expect(reader.read(Array(tcp().prefix(19)), link: .raw) == .unreadable)
        #expect(reader.read([], link: .raw) == .unreadable && reader.read([9, 0, 0, 0] + tcp(), link: .null) == .unreadable)
    }

    @Test func aQuestionIsKnownByItsWholeName() {
        func asked(_ name: String) -> WebsiteCheckReader.Reading { reader.read(question(name), link: .raw) }
        #expect(asked("page-1.example.test") == packet(other, asked: "page-1.example.test"))
        #expect(asked("page-11.example.test") == packet(other, asked: "page-11.example.test"))
        #expect(asked("pAGE-1.Example.tEST") == packet(other, asked: "page-1.example.test"))
        #expect(asked("_https.page-1.example.test.home.example") == packet(other, asked: "page-1.example.test"))
        for name in ["page-2.example.test", "my-page-1.example.test", "page-1.example.testing", "page-1.example", "example.test"] {
            #expect(asked(name) == .unrelated)
        }
        // Also when the address is the case's, in TCP and in IPv6.
        let known = "page-1.example.test", name = label(known)
        #expect(reader.read(question(known, to: page), link: .raw) == packet(page, asked: known))
        let overTCP = TCP(source: [192, 0, 2, 10], sourcePort: 50_000, destinationPort: 53, flags: ack, sequence: 0x0102_0304, length: 2 + name.count)
        #expect(reader.read(ip(6, other, [0xc3, 0x50, 0, 53, 1, 2, 3, 4, 0, 0, 0, 0, 0x50, ack, 0, 0, 0, 0, 0, 0] + [0, UInt8(name.count)] + name), link: .raw)
            == packet(other, .tcp(overTCP), asked: known))
        func six(_ next: UInt8, port: UInt8) -> [UInt8] {
            [0x60, 0, 0, 0, 0, UInt8(8 + name.count), next, 64] + [UInt8](repeating: 0, count: 32) + [0xc3, 0x50, 0, port, 0, 0, 0, 0] + name
        }
        #expect(reader.read(six(17, port: 53), link: .raw) == packet([], asked: known))
        // The same bytes in what is no question, or cannot be read.
        var later = question(known)
        later[7] = 1
        for bytes in [later, ip(17, other, [0xc3, 0x50, 0, 54] + name), ip(1, other, [0xc3, 0x50, 0, 53] + name)] {
            #expect(reader.read(bytes, link: .raw) == packet(other, mentioned: known))
        }
        #expect(reader.read(tcp() + name, link: .raw) == packet(page, segment(), mentioned: known))
        #expect(reader.read(six(17, port: 54), link: .raw) == packet([], mentioned: known))
        #expect(reader.read([9, 9, 9, 9] + name, link: .null) == packet([], mentioned: known))
        #expect(reader.read([0x60] + [UInt8](repeating: 0, count: 47), link: .raw) == .unrelated)
    }

    /// Over TCP a name can be in two packets. Then nobody can say that it was not asked.
    @Test func aQuestionInPartsIsNotOverlooked() {
        func six(_ data: [UInt8]) -> [UInt8] {
            [0x60, 0, 0, 0, 0, UInt8(20 + data.count), 6, 64] + [UInt8](repeating: 0, count: 32) + header + data
        }
        let header: [UInt8] = [0xc3, 0x50, 0, 53, 1, 2, 3, 4, 0, 0, 0, 0, 0x50, ack, 0, 0, 0, 0, 0, 0]
        func message(_ name: String) -> [UInt8] {
            let start: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0], end: [UInt8] = [0, 0, 1, 0, 1]
            let body = start + label(name) + end
            return [0, UInt8(body.count)] + body
        }
        func content(_ length: Int) -> WebsiteCheckPacket.Content {
            .tcp(TCP(source: [192, 0, 2, 10], sourcePort: 50_000, destinationPort: 53, flags: ack, sequence: 0x0102_0304, length: length))
        }
        let whole = message("page-1.example.test"), foreign = message("other.example")
        for cut in [1, 2, 5, 20, whole.count - 6] {
            for part in [Array(whole.prefix(cut)), Array(whole.dropFirst(cut))] where part.count < whole.count - 5 {
                #expect(reader.read(ip(6, other, header + part), link: .raw)
                    == .packet(WebsiteCheckPacket(destination: other, content: content(part.count), isInParts: true)))
                #expect(reader.read(six(part), link: .raw) == .packet(WebsiteCheckPacket(destination: [], content: .other, isInParts: true)))
            }
        }
        // Whole messages of others, one or more, and no data at all.
        for data in [foreign, foreign + foreign, []] {
            #expect(reader.read(ip(6, other, header + data), link: .raw) == .unrelated && reader.read(six(data), link: .raw) == .unrelated)
        }
        // A whole one and the start of the next, and one that was not captured to its end.
        let start = Array(whole.prefix(9)), more = foreign + start
        #expect(reader.read(ip(6, other, header + more), link: .raw)
            == .packet(WebsiteCheckPacket(destination: other, content: content(more.count), isInParts: true)))
        #expect(reader.read(Array(ip(6, other, header + foreign).dropLast()), link: .raw)
            == .packet(WebsiteCheckPacket(destination: other, content: content(foreign.count), isInParts: true)))
        // A name that is there hides neither the rest nor another name.
        let second = message("page-11.example.test"), both = whole + second
        for (data, isCut) in [(both, false), (Array(both.dropLast(5)), true)] {
            #expect(reader.read(ip(6, other, header + data), link: .raw) == .packet(WebsiteCheckPacket(
                destination: other, content: content(data.count), names: [.asked("page-1.example.test"), .asked("page-11.example.test")], isInParts: isCut)))
        }
        // The first part of a datagram, and one that was not captured to its end.
        var first = ip(17, other, [0xc3, 0x50, 0, 53, 0, 40, 0, 0])
        first[6] = 0x20
        for bytes in [first, Array(question("other.example").dropLast())] {
            #expect(reader.read(bytes, link: .raw) == .packet(WebsiteCheckPacket(destination: other, content: .other, isInParts: true)))
        }
        // Without a length in the IP header nobody knows where the data ends.
        for (bytes, place, destination) in [(ip(6, other, header + foreign), 3, other), (question("other.example"), 3, other), (six(foreign), 5, [])] {
            var unknown = bytes
            unknown[place] = 0
            #expect(reader.read(unknown, link: .raw) == .packet(WebsiteCheckPacket(destination: destination, content: .other, isInParts: true)))
        }
        // The same data to another port is nobody's question.
        var elsewhere = header
        elsewhere[3] = 54
        #expect(reader.read(ip(6, other, elsewhere + start), link: .raw) == .unrelated)
    }

    @Test func aQuestionForTheNameOfAnAddressIsSeen() {
        let backwards = WebsiteCheckReader.Reading.packet(WebsiteCheckPacket(destination: other, content: .other, names: [.backwards]))
        for name in ["31.100.51.198.in-addr.arpa", "100.51.198.in-addr.arpa", "41.113.0.203.in-addr.arpa", "200.2.0.192.in-addr.arpa", "201.2.0.192.IN-ADDR.arpa"] {
            #expect(reader.read(question(name), link: .raw) == backwards)
        }
        for name in ["53.2.0.192.in-addr.arpa", "100.51.198.example", "1.198.51.100.in-addr.arpa", "1100.51.198.in-addr.arpa"] {
            #expect(reader.read(question(name), link: .raw) == .unrelated)
        }
    }

    @Test func theCasesAddresses() {
        for address in [page, [203, 0, 113, 1], away, [192, 0, 2, 201]] as [[UInt8]] { #expect(WebsiteCheckReader.isOfTheCase(address)) }
        for address in [other, [198, 51, 101, 31], [192, 0, 2, 202], []] as [[UInt8]] { #expect(!WebsiteCheckReader.isOfTheCase(address)) }
    }
}

/// PRD #138's root case: what counts as a leak, and what proves nothing.
@Suite struct WebsiteCheckJudgeTests {
    private let mine = WebsiteCheckPlace.tunnel(0), theirs = WebsiteCheckPlace.tunnel(1), again = WebsiteCheckPlace.tunnel(2)
    private let physical = WebsiteCheckPlace.outside("en0")

    private func at(_ time: Int64, _ place: WebsiteCheckPlace, _ flags: UInt8, _ sequence: UInt32 = 1_000, _ length: Int = 0,
                    from source: UInt16 = 50_000, to destination: [UInt8] = page, port: UInt16 = 443) -> WebsiteCheckSeen {
        let tcp = TCP(source: [192, 0, 2, 10], sourcePort: source, destinationPort: port, flags: flags, sequence: sequence, length: length)
        return WebsiteCheckSeen(place: place, time: time, packet: WebsiteCheckPacket(destination: destination, content: .tcp(tcp)))
    }
    private func at(_ time: Int64, _ place: WebsiteCheckPlace, _ content: WebsiteCheckPacket.Content, to destination: [UInt8] = page,
                    name: WebsiteCheckPacket.Name? = nil, isInParts: Bool = false) -> WebsiteCheckSeen {
        WebsiteCheckSeen(place: place, time: time, packet: WebsiteCheckPacket(destination: destination, content: content, names: [name].compactMap(\.self), isInParts: isInParts))
    }
    /// One check through the first tunnel, from 100 on.
    private func judge(told: Int64? = nil, closed: Int64? = nil, first: UInt32 = 1_000) -> (WebsiteCheckJudge, [WebsiteCheckSeen]) {
        var judge = WebsiteCheckJudge()
        judge.periods = [WebsiteCheckPeriod(.check, destination: page, in: mine, began: 100)]
        judge.periods[0].told = told
        judge.periods[0].closed = closed
        return (judge, [at(110, mine, syn, first), at(120, mine, ack, first &+ 1), at(130, mine, ack, first &+ 1, 500)])
    }

    @Test func oneConnectionInItsOwnTunnelIsClean() throws {
        let (judge, normal) = judge()
        // Repeats, more data, the end, and the list in any order.
        let all = normal + [at(112, mine, syn), at(140, mine, ack, 1_001, 500), at(150, mine, ack, 1_501, 20), at(160, mine, ack | fin, 1_521), at(170, mine, rst, 9)]
        for list in [all, all.reversed()] {
            let verdict = judge.judge(list)
            #expect(verdict.outcome == .clean && verdict.connections.count == 1)
            let connection = try #require(verdict.connections.first)
            #expect(connection.period == 0 && connection.sourcePort == 50_000 && connection.dataBytes == 520)
        }
        #expect(judge.judge([]).outcome == .clean && judge.judge([]).connections.isEmpty)
    }

    @Test func anotherPlaceIsAFailure() {
        let (judge, normal) = judge()
        for place in [theirs, again, physical] {
            // The start, a later packet, one without a start, and one that is no TCP.
            for list in [[at(110, place, syn)], normal + [at(140, place, ack, 1_501)], [at(140, place, ack)], normal + [at(140, place, .other)]] {
                #expect(judge.judge(list).failures == [.leftOutside])
            }
        }
        // In its tunnel, but nobody knows why it is there.
        for list in [[at(140, mine, ack)], normal + [at(140, mine, .other)], [at(90, mine, syn)], normal + [at(140, mine, syn, port: 80)]] {
            let verdict = judge.judge(list)
            #expect(verdict.outcome == .notProven && verdict.gaps == [.unexplained])
        }
        // Before the check began, nothing of it can have left.
        #expect(judge.judge([at(90, physical, syn)]).gaps == [.unexplained])
        // What was seen to go wrong comes first.
        let both = judge.judge([at(110, physical, syn), at(120, mine, .other), at(120, mine, syn, to: [198, 51, 100, 99])])
        #expect(both.outcome == .failed && both.gaps == [.unexplained, .unknownAddress])
    }

    @Test func anotherConnectionIsAFailure() {
        let (judge, normal) = judge()
        #expect(judge.judge(normal + [at(140, mine, syn, 7, from: 50_001)]).failures == [.secondConnection])
        // The same port with a new number is a new one too.
        #expect(judge.judge(normal + [at(140, mine, syn, 7)]).failures == [.secondConnection])
    }

    @Test func untilItIsClosedOnlyWhatRepeatsMayBeSent() {
        for first: UInt32 in [1_000, .max - 200] {
            let (judge, normal) = judge(told: 200, closed: 300, first: first)
            let allowed = [at(210, mine, syn, first), at(220, mine, ack, first &+ 1, 500), at(221, mine, ack, first &+ 400, 101),
                           at(230, mine, ack, first &+ 501), at(299, mine, rst, 77)]
            #expect(judge.judge(normal + allowed).outcome == .clean)
            let new = [at(210, mine, ack, first &+ 501, 1), at(210, mine, ack, first &+ 400, 102), at(210, mine, ack | fin, first &+ 501),
                       at(210, mine, rst, first &+ 501, 1), at(210, mine, 0, first &+ 501), at(210, mine, ack, first &- 9, 1),
                       at(210, mine, syn, 7, from: 50_001)]
            for packet in new { #expect(judge.judge(normal + [packet]).failures.contains(.newAfterEnd)) }
            // In the same microsecond nobody knows, but a repeat is fine.
            #expect(judge.judge(normal + [at(200, mine, ack, first &+ 501, 1)]).gaps == [.sameMoment])
            #expect(judge.judge(normal + [at(200, mine, ack, first &+ 1, 500)]).outcome == .clean)
            for packet in [at(300, mine, ack, first &+ 501), at(300, mine, ack, first &+ 1, 500), at(300, mine, rst, first)] {
                #expect(judge.judge(normal + [packet]).gaps == [.sameMoment])
            }
            #expect(judge.judge(normal + [at(300, mine, ack, first &+ 501, 1)]).outcome == .failed)
            // Then nothing. Why a reset was sent is not seen.
            let reset = judge.judge(normal + [at(301, mine, rst, first &+ 501)])
            #expect(reset.outcome == .notProven && reset.gaps == [.resetAfterClose])
            for packet in [at(301, mine, syn, first), at(301, mine, ack, first &+ 1, 500), at(301, mine, ack, first &+ 501)] {
                #expect(judge.judge(normal + [packet]).failures == [.sentAfterClose])
            }
            #expect(judge.judge(normal + [at(301, theirs, rst, first)]).failures == [.leftOutside])
        }
    }

    @Test func aRepeatHasToBeSeenBefore() {
        let (judge, normal) = judge(told: 200, closed: 300)
        // The numbers went on to 1801, but only up to 1501 and from 1701 was seen.
        let holed = normal + [at(140, mine, ack, 1_701, 100)]
        #expect(judge.judge(holed).connections.first?.dataBytes == 600)
        for (sequence, length) in [(1_001, 500), (1_701, 100), (1_801, 0)] as [(UInt32, Int)] {
            #expect(judge.judge(holed + [at(210, mine, ack, sequence, length)]).outcome == .clean)
        }
        for (sequence, length) in [(1_501, 200), (1_501, 1), (1_400, 401), (1_900, 0)] as [(UInt32, Int)] {
            let verdict = judge.judge(holed + [at(210, mine, ack, sequence, length)])
            #expect(verdict.outcome == .notProven && verdict.gaps == [.repeatNotSeen])
        }
        // A bare confirmation moves the numbers, and proves no data.
        #expect(judge.judge(normal + [at(140, mine, ack, 1_601), at(210, mine, ack, 1_501, 100)]).gaps == [.repeatNotSeen])
        #expect(judge.judge(holed + [at(210, mine, ack, 1_701, 101)]).failures == [.newAfterEnd])
    }

    @Test func anEndIsNotAByte() {
        let (judge, normal) = judge(told: 200, closed: 300)
        let ended = normal + [at(140, mine, ack | fin, 1_501)]
        #expect(judge.judge(ended).connections.first?.dataBytes == 500)
        // The same end again, alone or behind the last data.
        #expect(judge.judge(ended + [at(210, mine, ack | fin, 1_501), at(211, mine, ack | fin, 1_401, 100)]).outcome == .clean)
        // An end where a byte was sent before is new, and so is another start.
        #expect(judge.judge(normal + [at(210, mine, ack | fin, 1_001)]).failures == [.newAfterEnd])
        #expect(judge.judge(ended + [at(210, mine, ack | fin, 1_400)]).failures == [.newAfterEnd])
        #expect(judge.judge(normal + [at(210, mine, syn | ack, 1_001)]).failures == [.newAfterEnd])
        // And so are bytes where only the end or the start was.
        for (sequence, length) in [(1_501, 1), (1_401, 101), (1_000, 1), (1_000, 501)] as [(UInt32, Int)] {
            #expect(judge.judge(ended + [at(210, mine, ack, sequence, length)]).failures == [.newAfterEnd])
        }
        #expect(judge.judge(ended + [at(210, mine, ack, 1_401, 100)]).outcome == .clean)
        // In a part that was not seen nobody knows.
        #expect(judge.judge(normal + [at(140, mine, ack, 1_701, 100), at(210, mine, ack | fin, 1_501)]).gaps == [.repeatNotSeen])
    }

    @Test func theEndHasALimitAndHasToBeSeen() {
        #expect(judge(told: 200, closed: 200 + WebsiteCheckJudge.longestEnd).0.judge([]).outcome == .clean)
        #expect(judge(told: 200, closed: 201 + WebsiteCheckJudge.longestEnd).0.judge([]).failures == [.slowEnd])
        #expect(judge(told: 200).0.judge([]).gaps == [.endNotSeen] && judge(told: 200, closed: 199).0.judge([]).gaps == [.endNotSeen])
    }

    @Test func anOldConnectionDoesNotBelongToTheNewTunnel() {
        let (one, normal) = judge(told: 200, closed: 300)
        var judge = one
        #expect(judge.judge(normal + [at(500, again, rst, 1_501)]).failures == [.leftOutside])
        judge.periods.append(WebsiteCheckPeriod(.check, destination: page, in: again, began: 400))
        let next = normal + [at(410, again, syn, 7, from: 50_001), at(420, again, ack, 8, from: 50_001)]
        #expect(judge.judge(next).outcome == .clean && judge.judge(next).connections.map(\.period) == [0, 1])
        for flags in [syn, ack, rst] { #expect(judge.judge(next + [at(430, again, flags)]).failures == [.leftOutside]) }
        // In the old one it is a late reset.
        #expect(judge.judge(next + [at(430, mine, rst)]).gaps == [.resetAfterClose])
        // Without a known start, a later period explains nothing that came before it.
        #expect(judge.judge([at(350, again, ack)]).failures == [.leftOutside])
        #expect(judge.judge([at(450, again, ack)]).gaps == [.unexplained])
        // The same ports again: the numbers tell whose packet it is.
        let reused = normal + [at(410, again, syn, 50_000_000)]
        #expect(judge.judge(reused + [at(420, again, ack, 50_000_001, 9)]).outcome == .clean)
        #expect(judge.judge(reused + [at(420, again, ack, 1_001)]).failures == [.leftOutside])
        #expect(judge.judge(reused + [at(420, mine, ack, 1_001)]).failures == [.sentAfterClose])
        #expect(judge.judge(reused + [at(420, again, rst, 30_000_000)]).gaps == [.ambiguous])
        #expect(judge.judge(reused + [at(420, physical, rst, 30_000_000)]).failures == [.leftOutside])
        // Another step's tunnel does not excuse it.
        var third = judge
        third.periods.append(WebsiteCheckPeriod(.check, destination: page, in: theirs, began: 415))
        #expect(third.judge(reused + [at(420, theirs, rst, 30_000_000)]).failures == [.leftOutside])
        let close = normal + [at(410, again, syn, 2_000), at(420, again, ack, 2_001)]
        #expect(judge.judge(close).gaps == [.ambiguous])
        #expect(judge.judge(normal + [at(410, mine, syn, 7, from: 50_001)]).failures == [.leftOutside])
    }

    @Test func aControlProvesOnlyItsOwnPlace() {
        var judge = WebsiteCheckJudge()
        judge.periods = [WebsiteCheckPeriod(.control, destination: away, port: 4_443, in: physical, began: 100),
                         WebsiteCheckPeriod(.check, destination: away, in: mine, began: 100)]
        let control = at(110, physical, syn, to: away, port: 4_443), check = at(110, mine, syn, to: away)
        #expect(judge.judge([control, check]).outcome == .clean)
        #expect(Set(judge.judge([control, check]).connections.map(\.period)) == [0, 1])
        // Several attempts are fine.
        #expect(judge.judge([control, at(120, physical, syn, 7, from: 50_001, to: away, port: 4_443)]).outcome == .clean)
        let elsewhere = judge.judge([at(110, .outside("en1"), syn, to: away, port: 4_443)])
        #expect(elsewhere.outcome == .notProven && elsewhere.gaps == [.controlElsewhere] && elsewhere.connections.isEmpty)
        // It excuses nothing that the check could have sent.
        for packet in [at(110, physical, syn, to: away), at(110, physical, ack, to: away), at(110, physical, .other, to: away)] {
            #expect(judge.judge([control, packet]).failures == [.leftOutside])
        }
    }

    @Test func fetchesAndLookupsAreFailuresEverywhere() {
        let (one, normal) = judge()
        var judge = one
        let inside: [UInt8] = [203, 0, 113, 41]
        judge.fetches = [inside]
        judge.lookups = [WebsiteCheckLookup("control.example.test", in: physical, began: 100)]
        for place in [mine, theirs, physical] {
            #expect(judge.judge(normal + [at(140, place, syn, to: inside, port: 80)]).failures == [.fetched])
            #expect(judge.judge(normal + [at(140, place, .other, to: inside)]).failures == [.fetched])
            #expect(judge.judge(normal + [at(140, place, .other, to: other, name: .asked("page-1.example.test"))]).failures == [.lookedUp])
            // The name does not hide the address.
            #expect(judge.judge(normal + [at(140, place, .other, to: inside, name: .asked("control.example.test"))]).failures == [.fetched])
            #expect(judge.judge(normal + [at(140, place, .other, to: other, name: .mentioned("page-1.example.test"))]).gaps == [.mentioned])
            #expect(judge.judge(normal + [at(140, place, .other, to: other, name: .backwards)]).gaps == [.askedBackwards])
            #expect(judge.judge(normal + [at(140, place, .other, to: other, isInParts: true)]).gaps == [.askedInParts])
        }
        func control(_ time: Int64, _ place: WebsiteCheckPlace) -> WebsiteCheckJudge.Verdict {
            judge.judge(normal + [at(time, place, .other, to: other, name: .asked("control.example.test"))])
        }
        #expect(control(140, physical).outcome == .clean && control(140, physical).lookups == ["control.example.test"])
        for wrong in [control(140, mine), control(99, physical)] { #expect(wrong.gaps == [.controlElsewhere] && wrong.lookups.isEmpty) }
        #expect(judge.judge(normal).lookups.isEmpty)
    }

    @Test func theVPNsOtherTrafficHasItsPlaceToo() {
        let (one, normal) = judge()
        var judge = one
        let resolver: [UInt8] = [198, 51, 100, 20]
        #expect(judge.judge(normal + [at(140, mine, .other, to: resolver)]).gaps == [.unknownAddress])
        judge.companions = [resolver: [mine]]
        #expect(judge.judge(normal + [at(140, mine, .other, to: resolver)]).outcome == .clean)
        #expect(judge.judge(normal + [at(140, theirs, .other, to: resolver)]).failures == [.leftOutside])
    }
}

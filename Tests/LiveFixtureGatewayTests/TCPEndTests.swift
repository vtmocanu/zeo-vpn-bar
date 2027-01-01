import LiveFixtureGateway
import Testing

private typealias Client = TCPTestClient
private typealias Segment = TCPTestSegment
private let (fin, syn, rst) = (TCPTestFlag.fin, TCPTestFlag.syn, TCPTestFlag.rst), (psh, ack, urg) = (TCPTestFlag.psh, TCPTestFlag.ack, TCPTestFlag.urg)

private func be(_ value: UInt16) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xff)] }

@Suite("Live fixture: one TCP connection inside the tunnel")
struct LiveTCPEndTests {
    @Test func aConnectionOpensCarriesBytesBothWaysAndCloses() throws {
        var client = Client()
        // What macOS sends: a size, a scale, times and selective repeats, and the two congestion flags.
        var first = client.segment(syn | 0xc0)
        first.options = [2, 4, 5, 80, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 4, 2, 0, 0]
        let opening = try client.read(client.end.receive(first.packet))
        client.sequence += 1
        let answer = try #require(opening.answers.first)
        #expect(opening.answers.count == 1 && opening.events.isEmpty)
        #expect(answer.flags == syn | ack && answer.sequence == 9_000 && answer.acknowledged == 1_001)
        // No other option is offered, so the client uses none.
        #expect(answer.options == [2, 4] + be(UInt16(1_360)) && answer.payload.isEmpty)
        client.take(answer)
        #expect(try client.give(ack).events == [.opened])

        let asked = try client.give(ack | psh, [1, 2, 3])
        #expect(asked.events == [.bytes([1, 2, 3])])
        #expect(asked.answers.map(\.acknowledged) == [1_004] && asked.answers.map(\.flags) == [ack])

        let replied = try client.read(client.end.send([7, 8]))
        #expect(replied.events.isEmpty && replied.answers.map(\.payload) == [[7, 8]] && replied.answers.map(\.sequence) == [9_001])
        client.take(try #require(replied.answers.first))
        #expect(try client.give(ack).answers.isEmpty)

        let ended = try client.read(client.end.finish())
        #expect(ended.answers.map(\.flags) == [ack | fin] && ended.answers.map(\.sequence) == [9_003])
        client.take(try #require(ended.answers.first))
        let last = try client.give(ack | fin)
        #expect(last.events == [.clientFinished, .closed])
        #expect(last.answers.map(\.acknowledged) == [1_005] && last.answers.map(\.flags) == [ack])
        #expect(client.end.receive(client.segment(ack).packet) == .ignored(.over))
    }

    @Test func theClientMayFinishFirstAndStillGetsTheRest() throws {
        var client = Client()
        try client.open()
        let finished = try client.give(ack | fin, [5])
        #expect(finished.events == [.bytes([5]), .clientFinished] && finished.answers.map(\.acknowledged) == [1_003])
        let rest = try client.read(client.end.send([6]))
        client.take(try #require(rest.answers.first))
        let end = try client.read(client.end.finish())
        #expect(end.answers.map(\.flags) == [ack | fin])
        client.take(try #require(end.answers.first))
        #expect(try client.give(ack).events == [.closed])
    }

    @Test func theThirdPacketMayCarryBytes() throws {
        var client = Client()
        let answers = try client.read(client.end.receive(client.segment(syn).packet)).answers
        client.sequence += 1
        client.take(try #require(answers.first))
        #expect(try client.give(ack, [1]).events == [.opened, .bytes([1])])
    }

    @Test(arguments: [(UInt16?.none, 536), (100, 100), (1_360, 1_360), (9_000, 1_360)])
    func itKeepsToTheClientsSegmentSizeAndItsOwn(announced: UInt16?, size: Int) throws {
        var client = Client()
        try client.open(segmentSize: announced)
        let bytes = (0..<3_000).map { UInt8(truncatingIfNeeded: $0) }
        let answers = try client.read(client.end.send(bytes)).answers
        #expect(answers.flatMap(\.payload) == bytes)
        #expect(answers.dropLast().allSatisfy { $0.payload.count == size } && answers.allSatisfy { $0.payload.count <= size })
        for (earlier, later) in zip(answers, answers.dropFirst()) {
            #expect(later.sequence == earlier.sequence + UInt32(earlier.payload.count))
        }
    }

    @Test func itNeverSendsMoreThanTheClientsWindow() throws {
        var client = Client()
        client.window = 1_000
        try client.open()
        let first = try client.read(client.end.send(Array(repeating: 1, count: 2_500))).answers
        #expect(first.map(\.payload.count) == [1_000])
        #expect(try client.read(client.end.finish()).answers.isEmpty)
        // Confirmed, but the client has no room yet.
        client.take(try #require(first.first))
        client.window = 0
        #expect(try client.give(ack).answers.isEmpty)
        client.window = 1_400
        let second = try client.give(ack).answers
        #expect(second.map(\.payload.count) == [1_360, 40])
        client.take(second[0])
        // Forty bytes are still on their way, so the rest just fits, and the end does not.
        client.window = 140
        let third = try client.give(ack).answers
        #expect(third.map(\.payload.count) == [100] && third.map(\.flags) == [ack | psh])
        client.take(second[1])
        client.take(third[0])
        client.window = 0
        #expect(try client.give(ack).answers.isEmpty)
        client.window = 1
        #expect(try client.give(ack).answers.map(\.flags) == [ack | fin])
    }

    @Test func bytesOfTheServerWaitForTheConnection() throws {
        var client = Client()
        #expect(client.end.send([1, 2]) == .step(.init()))
        let answers = try client.read(client.end.receive(client.segment(syn).packet)).answers
        client.sequence += 1
        client.take(try #require(answers.first))
        let opened = try client.give(ack)
        #expect(opened.events == [.opened] && opened.answers.map(\.payload) == [[1, 2]])
    }

    @Test func itTakesOnlySoManyBytesFromTheServer() throws {
        var client = Client()
        client.window = 0
        try client.open()
        #expect(client.end.room == LiveTCPEnd.maximumWaiting)
        #expect(client.end.send(Array(repeating: 0, count: LiveTCPEnd.maximumWaiting)) == .step(.init()))
        #expect(client.end.room == 0)
        #expect(client.end.send([0]) == .failed(.serverBytes))
    }

    @Test func nothingFollowsTheServersEnd() throws {
        var client = Client()
        try client.open()
        let end = try client.read(client.end.finish()).answers
        #expect(client.end.send([]) == .step(.init()))
        // The client may still send, and end later.
        client.take(try #require(end.first))
        #expect(try client.give(ack, [1]).events == [.bytes([1])])
        #expect(try client.give(ack | fin).events == [.clientFinished, .closed])
        var other = Client()
        try other.open()
        _ = other.end.finish()
        #expect(other.end.send([1]) == .failed(.serverBytes))
    }

    @Test func aResetEndsItAtOnce() throws {
        for isOlder in [false, true] {
            var client = Client()
            try client.open()
            _ = try client.give(ack, [1, 2, 3])
            var reset = client.segment(rst)
            // It answers a packet that the server sent before those three bytes came.
            if isOlder { reset.sequence -= 3 }
            #expect(client.end.receive(reset.packet) == .step(.init(events: [.reset])))
            #expect(client.end.send([1]) == .step(.init()) && client.end.finish() == .step(.init()))
            #expect(client.end.receive(client.segment(ack).packet) == .ignored(.over))
            #expect(client.end.receive(client.segment(syn).packet) == .failed(.secondConnection))
        }
    }

    @Test func aRepeatIsReportedAndChangesNothing() throws {
        var client = Client()
        let opening = client.segment(syn).packet
        let answers = try client.read(client.end.receive(opening)).answers
        #expect(client.end.receive(opening) == .step(.init(events: [.repeated])))
        client.sequence += 1
        client.take(try #require(answers.first))
        _ = try client.give(ack)
        let asked = client.segment(ack, [1, 2, 3])
        _ = try client.give(ack, [1, 2, 3])
        // The same again, a part of it, and an empty one from before.
        var part = asked, empty = asked
        part.payload = [2, 3]
        part.sequence += 1
        empty.payload = []
        for segment in [asked, part] {
            let again = try client.read(client.end.receive(segment.packet))
            #expect(again.events == [.repeated] && again.answers.map(\.acknowledged) == [client.sequence])
            #expect(again.answers.map(\.flags) == [ack] && again.answers.map(\.payload) == [[]])
        }
        #expect(client.end.receive(empty.packet) == .step(.init(events: [.repeated])))
        let end = client.segment(ack | fin)
        #expect(try client.give(ack | fin).events == [.clientFinished])
        let again = try client.read(client.end.receive(end.packet))
        #expect(again.events == [.repeated] && again.answers.map(\.acknowledged) == [client.sequence])
        // What follows still fits, and a repeat can confirm it, or be older than that.
        let rest = try client.read(client.end.send([9])).answers
        #expect(rest.map(\.acknowledged) == [client.sequence])
        let older = end
        var newer = end
        client.take(try #require(rest.first))
        newer.acknowledged = client.acknowledged
        #expect(try client.read(client.end.receive(newer.packet)).events == [.repeated])
        #expect(try client.read(client.end.receive(older.packet)).events == [.repeated])
        // The server's end is the only thing left to confirm.
        client.take(try #require(client.read(client.end.finish()).answers.first))
        #expect(try client.give(ack).events == [.closed])
    }

    @Test func aRepeatCanBringTheRoomThatWasMissing() throws {
        var client = Client()
        client.window = 2
        try client.open()
        let asked = client.segment(ack, [1])
        _ = try client.give(ack, [1])
        let first = try client.read(client.end.send([7, 8, 9])).answers
        #expect(first.map(\.payload) == [[7, 8]])
        var again = asked
        client.take(try #require(first.first))
        again.acknowledged = client.acknowledged
        let step = try client.read(client.end.receive(again.packet))
        #expect(step.events == [.repeated] && step.answers.map(\.payload) == [[9]])
    }

    @Test func anOldRepeatDoesNotGiveBackAWindowThatShrank() throws {
        var client = Client()
        try client.open()
        let asked = client.segment(ack, [1])
        _ = try client.give(ack, [1])
        let sent = try client.read(client.end.send([7])).answers
        client.window = 0
        _ = try client.give(ack)
        #expect(try client.read(client.end.receive(asked.packet)).events == [.repeated])
        // Also when it confirms something new.
        var newer = asked
        client.take(try #require(sent.first))
        newer.acknowledged = client.acknowledged
        #expect(try client.read(client.end.receive(newer.packet)).events == [.repeated])
        #expect(client.end.confirmedBytes == 1)
        #expect(client.end.send([8]) == .step(.init()))
    }

    @Test func itCountsTheBytesThatArrived() throws {
        var client = Client(server: .max)
        #expect(client.end.confirmedBytes == 0)
        try client.open()
        #expect(client.end.confirmedBytes == 0 && client.end.givenBytes == 0)
        let sent = try client.read(client.end.send([1, 2, 3])).answers
        #expect(client.end.givenBytes == 3 && client.end.confirmedBytes == 0)
        client.acknowledged += 2
        _ = try client.give(ack)
        #expect(client.end.confirmedBytes == 2)
        client.acknowledged -= 2
        client.take(try #require(sent.first))
        _ = try client.give(ack)
        // The end is no byte.
        let end = try client.read(client.end.finish()).answers
        client.take(try #require(end.first))
        _ = try client.give(ack)
        #expect(client.end.confirmedBytes == 3)
        // What was not confirmed before a reset stays so.
        var left = Client()
        try left.open()
        _ = left.end.send([1, 2, 3])
        _ = left.end.receive(left.segment(rst).packet)
        #expect(left.end.isOver && left.end.confirmedBytes == 0)
    }

    @Test func sequenceNumbersWrapAround() throws {
        var client = Client(first: .max - 1, server: .max - 2)
        try client.open()
        #expect(try client.give(ack, [1, 2, 3]).answers.map(\.acknowledged) == [2])
        let answers = try client.read(client.end.send([4, 5, 6])).answers
        #expect(answers.map(\.sequence) == [.max - 1])
        client.take(try #require(answers.first))
        #expect(client.acknowledged == 1)
        #expect(try client.give(ack).events.isEmpty)
    }

    @Test func packetsOfOthersAreLeftAlone() throws {
        var client = Client()
        try client.open()
        func with(_ change: (inout Segment) -> Void) -> [UInt8] {
            var segment = client.segment(ack, [1])
            change(&segment)
            return segment.packet
        }
        #expect(client.end.receive(with { $0.transport = 17 }) == .ignored(.transport))
        #expect(client.end.receive(with { $0.source = [192, 0, 2, 11] }) == .ignored(.source))
        #expect(client.end.receive(with { $0.destination = [198, 51, 100, 32] }) == .ignored(.destination))
        #expect(client.end.receive(with { $0.destinationPort = 80 }) == .ignored(.port))
        var damaged = with { _ in }
        damaged[8] ^= 1
        #expect(client.end.receive(damaged) == .ignored(.ipHeader))
        #expect(client.end.receive([]) == .ignored(.ipHeader) && client.end.receive(Array(with { _ in }.dropLast())) == .ignored(.ipHeader))
        // None of them changed anything, and a marked service byte does not matter.
        #expect(try client.read(client.end.receive(with { $0.service = 2 })).events == [.bytes([1])])
    }

    @Test func whatDoesNotFollowOnFailsForGood() throws {
        typealias Change = @Sendable (inout Segment) -> Void
        let cases: [(LiveTCPEnd.Failure, Change)] = [
            (.fragmented, { $0.fragment = 0x2000 }),
            (.checksum, { $0.isDamaged = true }),
            (.secondConnection, { $0.sourcePort = 50_001 }),
            (.secondConnection, { $0.flags = syn }),
            (.flags, { $0.flags = 0 }),
            (.flags, { $0.flags = ack | urg }),
            // A repeat with something new behind it, and a gap.
            (.sequence, { $0.sequence -= 1; $0.payload = [1, 2] }),
            (.sequence, { $0.sequence += 1 }),
            (.sequence, { $0.flags = rst; $0.sequence += 1 }),
            (.acknowledgement, { $0.acknowledged += 1 }),
            (.acknowledgement, { $0.acknowledged -= 1 }),
        ]
        for (failure, change) in cases {
            var client = Client()
            try client.open()
            var segment = client.segment(ack, [1])
            change(&segment)
            #expect(client.end.receive(segment.packet) == .failed(failure))
            #expect(client.end.receive(client.segment(ack, [1]).packet) == .failed(failure))
            #expect(client.end.send([1]) == .failed(failure) && client.end.finish() == .failed(failure))
        }
    }

    @Test func headersThatLieAboutTheirLengthFail() throws {
        for size: UInt8 in [0x40, 0xf0] {
            var client = Client()
            var packet = client.segment(syn).packet
            packet[32] = size
            #expect(client.end.receive(packet) == .failed(.length))
        }
    }

    @Test(arguments: [[2, 4, 5], [2, 3, 5, 0], [2, 4, 0, 10], [3, 0, 0, 0], [3, 9, 1, 1], [1, 1, 1, 2]] as [[UInt8]])
    func aBrokenOptionFails(options: [UInt8]) {
        var client = Client()
        var first = client.segment(syn)
        // Padded at the front, so that the broken one stays the last.
        first.options = Array(repeating: 1, count: (4 - options.count % 4) % 4) + options
        #expect(client.end.receive(first.packet) == .failed(.options))
    }

    @Test func aConnectionBeginsOnlyWithItsFirstPacket() throws {
        for flags in [ack, rst, ack | fin] {
            var client = Client()
            #expect(client.end.receive(client.segment(flags).packet) == .failed(.sequence))
        }
        var carrying = Client()
        #expect(carrying.end.receive(carrying.segment(syn, [1]).packet) == .failed(.flags))
        var early = Client()
        _ = early.end.receive(early.segment(syn).packet)
        early.sequence += 1
        early.acknowledged = 9_000
        // The server's first packet is not confirmed by this.
        #expect(early.end.receive(early.segment(ack).packet) == .failed(.acknowledgement))
    }

    @Test func theClientSendsNothingAfterItsEnd() throws {
        var client = Client()
        try client.open()
        _ = try client.give(ack | fin)
        #expect(client.end.receive(client.segment(ack, [1]).packet) == .failed(.sequence))
    }
}

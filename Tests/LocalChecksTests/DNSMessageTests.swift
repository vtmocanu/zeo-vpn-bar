import Testing
import VPNCore
@testable import LocalChecks

/// Builds DNS messages byte by byte, right and wrong ones.
enum DNSBytes {
    static let id: UInt16 = 0xBEEF

    static func pair(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)] }

    static func name(_ text: String) -> [UInt8] {
        text.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
    }

    /// A pointer to the question's name.
    static let questionName: [UInt8] = [0xC0, 12]

    static func header(id: UInt16 = id, flags: Int = 0x8180, questions: Int = 1, answers: Int, authority: Int = 0, additional: Int = 0) -> [UInt8] {
        pair(Int(id)) + pair(flags) + pair(questions) + pair(answers) + pair(authority) + pair(additional)
    }

    static func question(_ text: String = "git.example.com", type: Int = 1, recordClass: Int = 1) -> [UInt8] {
        name(text) + pair(type) + pair(recordClass)
    }

    static func record(_ owner: [UInt8] = questionName, type: Int = 1, recordClass: Int = 1, data: [UInt8], length: Int? = nil) -> [UInt8] {
        owner + pair(type) + pair(recordClass) + [0, 0, 0, 60] + pair(length ?? data.count) + data
    }

    static func answer(_ records: [[UInt8]], flags: Int = 0x8180, count: Int? = nil) -> [UInt8] {
        header(flags: flags, answers: count ?? records.count) + question() + records.flatMap { $0 }
    }
}

@Suite("DNS message")
struct DNSMessageTests {
    typealias B = DNSBytes

    static func query(_ type: DNSQuestion.RecordType = .a) throws -> DNSQuestion {
        DNSQuestion(name: try CheckDefinition.name("git.example.com"), type: type)
    }

    static func read(_ bytes: [UInt8], type: DNSQuestion.RecordType = .a) throws -> DNSReply {
        DNSReply(bytes, to: try query(type), id: B.id)
    }

    static func addresses(_ texts: String...) throws -> DNSReply {
        .addresses(try texts.map { try #require(IPAddressLiteral(rawValue: $0)) })
    }

    @Test("the query is one recursive question")
    func query() throws {
        #expect(try Self.query().encoded(id: B.id) == B.header(flags: 0x0100, answers: 0) + B.question())
        #expect(try Self.query(.aaaa).encoded(id: 1) == B.header(id: 1, flags: 0x0100, answers: 0) + B.question(type: 28))
    }

    @Test("addresses at the question's name are read, each once and in order")
    func addresses() throws {
        let records = [B.record(data: [198, 51, 100, 7]), B.record(data: [192, 0, 2, 1]), B.record(data: [198, 51, 100, 7])]
        #expect(try Self.read(B.answer(records)) == Self.addresses("198.51.100.7", "192.0.2.1"))
        #expect(try Self.read(B.answer([])) == .addresses([]))
    }

    @Test("an IPv6 question reads IPv6 addresses only")
    func ipv6() throws {
        let long: [UInt8] = [0x20, 0x01, 0x0D, 0xB8] + [UInt8](repeating: 0, count: 11) + [1]
        let bytes = B.header(answers: 2) + B.question(type: 28) + B.record(type: 28, data: long) + B.record(data: [192, 0, 2, 1])
        #expect(try Self.read(bytes, type: .aaaa) == Self.addresses("2001:db8::1"))
        #expect(try Self.read(bytes) == .notMatching)
    }

    @Test("the question's name matches in any case")
    func upperCase() throws {
        let bytes = B.header(answers: 1) + B.question("GIT.Example.COM") + B.record(data: [192, 0, 2, 1])
        #expect(try Self.read(bytes) == Self.addresses("192.0.2.1"))
    }

    // MARK: The border between "ignored" and "malformed"

    static let strayAnswers: [[UInt8]] = {
        var list: [[UInt8]] = []
        list.append([])
        list.append(Array(B.answer([B.record(data: [192, 0, 2, 1])]).prefix(11)))
        list.append(Array(B.answer([B.record(data: [192, 0, 2, 1])]).prefix(20)))
        list.append(B.header(id: B.id ^ 1, answers: 0) + B.question())
        list.append(B.header(flags: 0x0100, answers: 0) + B.question())
        list.append(B.header(flags: 0x9180, answers: 0) + B.question())
        list.append(B.header(questions: 0, answers: 0))
        list.append(B.header(questions: 2, answers: 0) + B.question() + B.question())
        list.append(B.header(answers: 0) + B.question("other.example.com"))
        list.append(B.header(answers: 0) + B.question("git.example.com.evil.example"))
        list.append(B.header(answers: 0) + B.question(type: 28))
        list.append(B.header(answers: 0) + B.question(recordClass: 3))
        list.append(B.header(id: B.id ^ 1, answers: 0) + B.question() + [UInt8](repeating: 0, count: 600))
        return list
    }()

    @Test("what does not answer this question is ignored", arguments: strayAnswers)
    func ignored(bytes: [UInt8]) throws {
        #expect(try Self.read(bytes) == .notMatching)
    }

    /// One statement each: a single literal is too much for the compiler.
    static let malformedAnswers: [[UInt8]] = {
        var list: [[UInt8]] = []
        // Too large, and one byte too large.
        list.append(B.answer([B.record(data: [192, 0, 2, 1])]) + [UInt8](repeating: 0, count: 600))
        list.append(B.answer([]) + [UInt8](repeating: 0, count: 513 - B.answer([]).count))
        // Bytes after the last record, and other sections that are not there
        // or break the rules.
        list.append(B.answer([B.record(data: [192, 0, 2, 1])]) + [0])
        list.append(B.header(answers: 1, authority: 1) + B.question() + B.record(data: [192, 0, 2, 1]))
        list.append(B.header(answers: 1, additional: 1) + B.question() + B.record(data: [192, 0, 2, 1]) + B.record(type: 16, data: [1], length: 9))
        list.append(B.header(answers: 1, authority: 1) + B.question() + B.record(data: [192, 0, 2, 1]) + B.record(type: 2, data: [3, 65]))
        list.append(B.header(flags: 0x8183, answers: 0, authority: 1) + B.question())
        // An extension that was not asked for: it can hide an error code.
        list.append(B.header(answers: 1, additional: 1) + B.question() + B.record(data: [192, 0, 2, 1]) + B.record([0], type: 41, recordClass: 1232, data: []))
        // Pointers into the header, and into the middle of a label.
        list.append(B.answer([B.record([0xC0, 0], data: [192, 0, 2, 1])]))
        list.append(B.answer([B.record([0xC0, 13], data: [192, 0, 2, 1])]))
        // Fewer records than announced, and more than allowed.
        list.append(B.answer([B.record(data: [192, 0, 2, 1])], count: 2))
        list.append(B.answer([[UInt8]](repeating: B.record(data: [192, 0, 2, 1]), count: 17)))
        // Wrong lengths.
        list.append(B.answer([B.record(data: [192, 0, 2])]))
        list.append(B.answer([B.record(data: [192, 0, 2, 1, 9])]))
        list.append(B.answer([B.record(data: [192, 0, 2, 1], length: 400)]))
        list.append(B.answer([B.record(type: 16, data: [1], length: 400)]))
        // An alias that ends before or after its record says.
        list.append(B.answer([B.record(type: 5, data: B.name("a.example"), length: 4)]))
        list.append(B.answer([B.record(type: 5, data: B.name("a.example") + [0])]))
        // Names that point at themselves, forwards or nowhere, or are too long.
        list.append(B.answer([B.record([0xC0, 33], data: [192, 0, 2, 1])]))
        list.append(B.answer([B.record([0xC0, 200], data: [192, 0, 2, 1])]))
        list.append(B.answer([B.record([0xFF, 0xFF], data: [192, 0, 2, 1])]))
        list.append(B.answer([B.record([0x80, 0], data: [192, 0, 2, 1])]))
        list.append(B.answer([B.record(B.name(Array(repeating: String(repeating: "a", count: 63), count: 4).joined(separator: ".")), data: [192, 0, 2, 1])]))
        // Aliases that are not one chain.
        list.append(B.answer([B.record(type: 5, data: B.name("a.example")), B.record(type: 5, data: B.name("b.example"))]))
        list.append(B.answer([B.record(type: 5, data: B.questionName)]))
        list.append(B.answer([B.record(type: 5, data: B.name("a.example")), B.record(B.name("a.example"), type: 5, data: B.questionName)]))
        list.append(B.answer([B.record(type: 5, data: B.name("a.example")), B.record(data: [192, 0, 2, 1])]))
        return list
    }()

    @Test("what answers it and then breaks the rules is malformed", arguments: malformedAnswers)
    func malformed(bytes: [UInt8]) throws {
        #expect(try Self.read(bytes) == .malformed)
    }

    @Test("a datagram of exactly 512 bytes is read")
    func largestDatagram() throws {
        func padded(to size: Int) -> [UInt8] {
            let start = B.header(answers: 1, additional: 1) + B.question() + B.record(data: [192, 0, 2, 1])
            let empty = B.record(type: 16, data: [])
            return start + B.record(type: 16, data: [UInt8](repeating: 0, count: size - start.count - empty.count))
        }
        #expect(padded(to: 512).count == 512)
        #expect(try Self.read(padded(to: 512)) == Self.addresses("192.0.2.1"))
        #expect(try Self.read(padded(to: 513)) == .malformed)
    }

    // MARK: Whose address it is

    @Test("only addresses at the end of the alias chain count")
    func aliases() throws {
        let chain = [
            B.record(B.name("b.example"), data: [198, 51, 100, 9]),
            B.record(type: 5, data: B.name("a.example")),
            B.record(B.name("a.example"), type: 5, data: B.name("b.example")),
            B.record(B.name("other.example"), data: [203, 0, 113, 1]),
        ]
        #expect(try Self.read(B.answer(chain)) == Self.addresses("198.51.100.9"))
        #expect(try Self.read(B.answer([B.record(B.name("other.example"), data: [203, 0, 113, 1])])) == .addresses([]))
        // An alias without its address: the name exists, no address came.
        #expect(try Self.read(B.answer([B.record(type: 5, data: B.name("a.example"))])) == .addresses([]))
    }

    @Test("records of another class or type are passed over")
    func otherRecords() throws {
        let records = [B.record(recordClass: 3, data: [203, 0, 113, 1]), B.record(type: 16, data: [1, 65]), B.record(data: [192, 0, 2, 1])]
        #expect(try Self.read(B.answer(records)) == Self.addresses("192.0.2.1"))
    }

    @Test("the usual other sections are read, with names that point into their data, and give no address")
    func otherSections() throws {
        // ns1.example.com, written as "ns1" and a pointer to "example.com".
        let server: [UInt8] = [3] + Array("ns1".utf8) + [0xC0, 16]
        let start = B.header(answers: 1, authority: 2, additional: 1) + B.question() + B.record(data: [192, 0, 2, 1])
        let serverRecord = B.record([0xC0, 16], type: 2, data: server)
        let serverName = start.count + serverRecord.count - server.count
        let authority = B.record([0xC0, 16], type: 6, data: server + server + [UInt8](repeating: 1, count: 20))
        let glue = B.record([0xC0, UInt8(serverName)], data: [203, 0, 113, 1])
        #expect(try Self.read(start + serverRecord + authority + glue) == Self.addresses("192.0.2.1"))
    }

    // MARK: Errors a resolver reports

    @Test("a truncated answer and an error win over any record", arguments: [
        (0x8380, DNSReply.truncated), (0x8183, .nameNotFound), (0x8182, .serverFailure), (0x8185, .serverFailure),
    ])
    func errors(flags: Int, expected: DNSReply) throws {
        #expect(try Self.read(B.answer([B.record(data: [192, 0, 2, 1])], flags: flags)) == expected)
    }

    @Test("no cut or changed byte of a good answer can crash the reader or bring in an address that was not sent")
    func damaged() throws {
        let good = B.answer([B.record(type: 5, data: B.name("a.example")), B.record(B.name("a.example"), data: [192, 0, 2, 1])])
        for count in 0..<good.count { #expect(try Self.read(Array(good.prefix(count))) != Self.addresses("192.0.2.1")) }
        for index in good.indices {
            for value in [0x00, 0x01, 0x3F, 0x40, 0x80, 0xC0, 0xFF] as [UInt8] {
                var bytes = good
                bytes[index] = value
                if case .addresses(let found) = try Self.read(bytes), let first = found.first {
                    #expect(found.count == 1)
                    #expect(first.bytes == Array(bytes.suffix(4)))
                }
            }
        }
    }
}

import VPNCore

/// The one question a resolver check asks.
struct DNSQuestion: Equatable, Sendable {
    enum RecordType: UInt16, Sendable {
        case a = 1
        case aaaa = 28

        var addressBytes: Int { self == .a ? 4 : 16 }
    }

    let name: DNSDomain
    let type: RecordType

    var labels: [[UInt8]] { name.rawValue.split(separator: ".").map { Array($0.utf8) } }

    /// A standard query that asks the resolver to recurse.
    func encoded(id: UInt16) -> [UInt8] { Self.encoded(labels, type: type.rawValue, id: id) }

    static func encoded(_ labels: [[UInt8]], type: UInt16, id: UInt16) -> [UInt8] {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in labels {
            bytes.append(UInt8(label.count))
            bytes += label
        }
        return bytes + [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1]
    }
}

/// What one datagram means for one question. The datagram is untrusted: every
/// read is bounded, the whole message must follow the rules, and a record counts
/// only at the end of the alias chain that starts at the question.
enum DNSReply: Equatable, Sendable {
    /// Not a response to this question; the caller goes on waiting.
    case notMatching
    case malformed
    case truncated
    case nameNotFound
    case serverFailure
    /// Empty when the name has no address of the asked type.
    case addresses([IPAddressLiteral])

    static let maximumBytes = 512
    static let maximumAnswers = 16

    private static let classInternet: UInt16 = 1

    private enum RecordType {
        static let alias: UInt16 = 5
        /// Name server, pointer and subtree alias: the data is one name.
        static let oneName: Set<UInt16> = [2, 12, 39]
        static let authority: UInt16 = 6
        static let mailExchange: UInt16 = 15
        static let service: UInt16 = 33
        /// Extends the response code, among others. The query never offers it,
        /// so an answer must not have it.
        static let options: UInt16 = 41
    }

    init(_ datagram: [UInt8], to question: DNSQuestion, id: UInt16) {
        // An oversized datagram is judged by its first bytes only: enough to
        // see whether it claims to answer this question.
        let isOversized = datagram.count > Self.maximumBytes
        var reader = Reader(bytes: Array(datagram.prefix(Self.maximumBytes)))
        guard let header = reader.header(), header.id == id, header.isResponse, header.opcode == 0, header.questions == 1,
              let name = reader.name(), name == question.labels,
              reader.uint16() == question.type.rawValue, reader.uint16() == Self.classInternet
        else {
            self = .notMatching
            return
        }
        if isOversized {
            self = .malformed
        } else if header.isTruncated {
            // Cut off by its own account, so the rest cannot be judged.
            self = .truncated
        } else if header.answers <= Self.maximumAnswers,
                  let answers = Self.records(&reader, count: header.answers, question: question),
                  Self.records(&reader, count: header.others, question: question) != nil, reader.remaining == 0,
                  let addresses = Self.addresses(in: answers, question: question) {
            switch header.code {
            case 0: self = .addresses(addresses)
            case 3: self = .nameNotFound
            default: self = .serverFailure
            }
        } else {
            self = .malformed
        }
    }

    private struct Records {
        var aliases: [(owner: [[UInt8]], target: [[UInt8]])] = []
        var addresses: [(owner: [[UInt8]], address: IPAddressLiteral)] = []
    }

    /// Reads `count` records to their exact ends; nil when one breaks the rules.
    /// Names inside the data of the common types are read too, because later
    /// names may point into them.
    private static func records(_ reader: inout Reader, count: Int, question: DNSQuestion) -> Records? {
        var records = Records()
        for _ in 0..<count {
            guard let owner = reader.name(), let type = reader.uint16(), let recordClass = reader.uint16(),
                  reader.skip(4), let length = reader.uint16().map(Int.init), length <= reader.remaining
            else { return nil }
            let end = reader.offset + length
            guard type != RecordType.options else { return nil }
            guard recordClass == classInternet else {
                reader.offset = end
                continue
            }
            switch type {
            case RecordType.alias:
                guard let target = reader.name() else { return nil }
                records.aliases.append((owner, target))
            case question.type.rawValue:
                guard length == question.type.addressBytes, let bytes = reader.take(length),
                      let address = IPAddressLiteral(bytes: bytes)
                else { return nil }
                records.addresses.append((owner, address))
            case _ where RecordType.oneName.contains(type):
                guard reader.name() != nil else { return nil }
            case RecordType.authority:
                guard reader.name() != nil, reader.name() != nil, reader.skip(20) else { return nil }
            case RecordType.mailExchange:
                guard reader.skip(2), reader.name() != nil else { return nil }
            case RecordType.service:
                guard reader.skip(6), reader.name() != nil else { return nil }
            default:
                reader.offset = end
            }
            guard reader.offset == end else { return nil }
        }
        return records
    }

    /// Nil when the aliases do not form one chain.
    private static func addresses(in records: Records, question: DNSQuestion) -> [IPAddressLiteral]? {
        var aliases: [[[UInt8]]: [[UInt8]]] = [:]
        for (owner, target) in records.aliases {
            // The same alias twice is harmless; two targets are not one chain.
            guard aliases[owner] == nil || aliases[owner] == target else { return nil }
            aliases[owner] = target
        }
        // A name is an alias or has addresses, never both.
        guard !records.addresses.contains(where: { aliases[$0.owner] != nil }) else { return nil }
        var last = question.labels
        var steps = 0
        while let next = aliases[last] {
            steps += 1
            guard steps <= aliases.count else { return nil }
            last = next
        }
        var addresses: [IPAddressLiteral] = []
        for record in records.addresses where record.owner == last && !addresses.contains(record.address) {
            addresses.append(record.address)
        }
        return addresses
    }

    // MARK: Bounded reading

    private struct Header {
        let id: UInt16
        let flags: UInt16
        let questions: Int
        let answers: Int
        /// Authority and additional records.
        let others: Int

        var isResponse: Bool { flags & 0x8000 != 0 }
        var opcode: UInt16 { flags >> 11 & 0xF }
        var isTruncated: Bool { flags & 0x0200 != 0 }
        var code: UInt16 { flags & 0xF }
    }

    private struct Reader {
        let bytes: [UInt8]
        var offset = 0
        /// Where a label, a pointer or the end of a name that was read begins.
        /// Only these are places a later name may point to.
        private var nameParts: Set<Int> = []

        init(bytes: [UInt8]) { self.bytes = bytes }

        var remaining: Int { bytes.count - offset }

        mutating func take(_ count: Int) -> [UInt8]? {
            guard count <= remaining else { return nil }
            defer { offset += count }
            return Array(bytes[offset..<offset + count])
        }

        mutating func skip(_ count: Int) -> Bool { take(count) != nil }

        mutating func uint16() -> UInt16? {
            take(2).map { UInt16($0[0]) << 8 | UInt16($0[1]) }
        }

        mutating func header() -> Header? {
            guard let id = uint16(), let flags = uint16(), let questions = uint16(), let answers = uint16(),
                  let authority = uint16(), let additional = uint16()
            else { return nil }
            return Header(
                id: id, flags: flags, questions: Int(questions), answers: Int(answers), others: Int(authority) + Int(additional)
            )
        }

        /// A name as its labels, with ASCII letters in lower case. A
        /// compression pointer must lead to a part of a name read before, which
        /// is always further back, so the walk cannot loop; the whole name
        /// stays within 255 bytes.
        mutating func name() -> [[UInt8]]? {
            var labels: [[UInt8]] = []
            var parts: [Int] = []
            var length = 1
            var position = offset
            var afterName: Int?
            while position < bytes.count {
                if afterName == nil { parts.append(position) }
                let size = Int(bytes[position])
                if size == 0 {
                    offset = afterName ?? position + 1
                    nameParts.formUnion(parts)
                    return labels
                }
                switch size & 0xC0 {
                case 0x00:
                    let end = position + 1 + size
                    length += size + 1
                    guard end <= bytes.count, length <= 255 else { return nil }
                    labels.append(bytes[position + 1..<end].map { (65...90).contains($0) ? $0 + 32 : $0 })
                    position = end
                case 0xC0:
                    guard position + 1 < bytes.count else { return nil }
                    let target = (size & 0x3F) << 8 | Int(bytes[position + 1])
                    // This name's own parts are not in the set yet.
                    guard nameParts.contains(target) else { return nil }
                    if afterName == nil { afterName = position + 2 }
                    position = target
                default:
                    return nil
                }
            }
            return nil
        }
    }
}

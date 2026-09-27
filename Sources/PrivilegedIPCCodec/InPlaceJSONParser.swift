import Foundation
import PrivilegedIPC

/// What the parser does with one value, as decided by a ``SecretPathSink``.
package enum ValueRole: Equatable, Sendable {
    /// An ordinary value: it and everything below it become a ``JSONValue``.
    case plain
    /// An object or array whose members may be secret paths; the sink is
    /// asked about each member or element, identifying the container by this
    /// sink-defined tag. Any other JSON type is parsed as `plain`.
    case container(Int)
    /// A secret path. Its value never becomes a ``JSONValue`` or a `String`:
    /// the sink receives the raw in-place bytes of an escape-free string, or
    /// an event naming the JSON type it found instead.
    case secret(slot: Int, shape: SecretShape)
}

/// The JSON type a secret path must have.
package enum SecretShape: Sendable {
    /// One string.
    case string
    /// An array of strings (SecretChunks).
    case chunks
}

/// Receives the secret paths of one parse. The parser reports each secret
/// value once, in document order, before it checks the member for a
/// duplicate key; a failed parse throws after that, and the caller drops the
/// sink (wiping what it built).
package protocol SecretPathSink: ~Copyable {
    func role(ofMember key: String, inContainer tag: Int) -> ValueRole
    func role(ofElement index: Int, inContainer tag: Int) -> ValueRole
    /// A string at a secret path (`element` is its index for `chunks`). `text`
    /// is the string's bytes in place, without quotes, or nil when the string
    /// contains an escape; secret grammars are escape-free.
    mutating func secretString(slot: Int, element: Int?, text: UnsafeRawBufferPointer?)
    mutating func secretNull(slot: Int)
    /// A `chunks` secret opened its array.
    mutating func secretArray(slot: Int)
    /// A value of the wrong JSON type (`element` set for a chunk element). It
    /// was validated and skipped without building a `String`.
    mutating func secretWrongType(slot: Int, element: Int?)
}

/// A sink with no secret paths: every value is plain.
package struct NoSecretPaths: SecretPathSink {
    /// Gives the type a size. Measured under the thread sanitizer (Phase 1
    /// A23): with no stored property, every `inout` pass of this sink was
    /// reported as a modifying access to one fixed, non-stack address shared
    /// by all threads ("Swift access race" at each `sink: &sink` site), and
    /// some runs then took a SEGV inside the sanitizer and hung. With this
    /// byte the reports stopped. Nothing reads it.
    private var size: UInt8 = 0

    package init() {}
    package func role(ofMember key: String, inContainer tag: Int) -> ValueRole { .plain }
    package func role(ofElement index: Int, inContainer tag: Int) -> ValueRole { .plain }
    package mutating func secretString(slot: Int, element: Int?, text: UnsafeRawBufferPointer?) {}
    package mutating func secretNull(slot: Int) {}
    package mutating func secretArray(slot: Int) {}
    package mutating func secretWrongType(slot: Int, element: Int?) {}
}

/// The strict, allocation-bounded JSON grammar of every frame, parsed in
/// place over the caller's bytes.
///
/// It rejects a leading UTF-8 BOM, leading whitespace and trailing bytes;
/// accepts integer number tokens only; rejects duplicate object keys, compared
/// by their UTF-8 bytes after unescaping in every object; bounds depth, members per object, elements per array,
/// total nodes and the decoded bytes of each string and number token; and
/// validates UTF-8 (no overlong forms, surrogates or values above U+10FFFF).
/// A key is kept byte for byte: a leading U+FEFF is part of the key.
///
/// One consequence of the tree's `String` keys: two keys that differ in bytes
/// but are canonically equivalent (`é` precomposed and decomposed) cannot both
/// be held by a ``JSONValue`` object, so a plain object refuses the second as
/// `duplicateKey`; inside a skipped secret value, which builds no tree, they
/// are distinct. No contract key contains a non-ASCII byte.
///
/// Secret paths, chosen by a ``SecretPathSink``, obey the same rules and count
/// toward the same limits, but their values are handed to the sink in place
/// and never enter a ``JSONValue``, a `String` or a growable buffer. A value of
/// the wrong type at a secret path is validated and skipped the same way;
/// keys inside it are compared for duplicates without being materialised.
package struct InPlaceJSONParser {
    private let bytes: UnsafeRawBufferPointer
    private let nodeLimit: Int
    private var index = 0
    package private(set) var nodeCount = 0
    /// Every `String` the parse created (keys, plain strings, number tokens).
    /// Tests pin it to show that no secret value becomes one.
    private var materializedStrings = 0

    private init(bytes: UnsafeRawBufferPointer, nodeLimit: Int) {
        self.bytes = bytes
        self.nodeLimit = nodeLimit
    }

    /// Parses one document. Returns the plain tree (secret members omitted;
    /// nil when the root itself is a secret), the number of nodes charged and
    /// the number of `String` values created.
    package static func parse<Sink: SecretPathSink & ~Copyable>(
        _ bytes: UnsafeRawBufferPointer,
        rootRole: ValueRole,
        sink: inout Sink,
        nodeLimit: Int = PrivilegedIPCWireContract.maximumTotalNodes
    ) throws -> (value: JSONValue?, nodeCount: Int, materializedStrings: Int) {
        guard !bytes.isEmpty else { throw CodecParseError.empty }
        if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF {
            throw CodecParseError.byteOrderMark
        }
        if isWhitespace(bytes[0]) { throw CodecParseError.leadingWhitespace }
        var parser = InPlaceJSONParser(bytes: bytes, nodeLimit: nodeLimit)
        let value = try parser.parseValue(depth: 1, role: rootRole, sink: &sink)
        // No trailing whitespace and no second document are tolerated.
        guard parser.index == bytes.count else { throw CodecParseError.trailingData }
        return (value, parser.nodeCount, parser.materializedStrings)
    }

    // MARK: Values

    private func peek() -> UInt8? { index < bytes.count ? bytes[index] : nil }

    private mutating func advance() { index += 1 }

    private mutating func skipInteriorWhitespace() {
        while let byte = peek(), Self.isWhitespace(byte) { advance() }
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private mutating func chargeNode() throws {
        nodeCount += 1
        guard nodeCount <= nodeLimit else { throw CodecParseError.tooManyNodes }
    }

    /// Parses one value in `role`; nil when it was a secret.
    private mutating func parseValue<Sink: SecretPathSink & ~Copyable>(
        depth: Int,
        role: ValueRole,
        sink: inout Sink
    ) throws -> JSONValue? {
        skipInteriorWhitespace()
        guard let byte = peek() else { throw CodecParseError.malformed }
        try chargeNode()
        switch role {
        case .secret(let slot, let shape):
            try parseSecret(depth: depth, slot: slot, shape: shape, sink: &sink)
            return nil
        case .plain, .container:
            let tag: Int? = if case .container(let tag) = role { tag } else { nil }
            switch byte {
            case UInt8(ascii: "{"): return try parseObject(depth: depth, tag: tag, sink: &sink)
            case UInt8(ascii: "["): return try parseArray(depth: depth, tag: tag, sink: &sink)
            case UInt8(ascii: "\""): return .string(try parseString())
            case UInt8(ascii: "t"), UInt8(ascii: "f"): return .bool(try parseBool())
            case UInt8(ascii: "n"): try parseLiteral("null"); return .null
            case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"):
                let range = try scanInteger()
                materializedStrings += 1
                return .number(String(decoding: UnsafeRawBufferPointer(rebasing: bytes[range]), as: UTF8.self))
            default: throw CodecParseError.malformed
            }
        }
    }

    private mutating func parseObject<Sink: SecretPathSink & ~Copyable>(
        depth: Int,
        tag: Int?,
        sink: inout Sink
    ) throws -> JSONValue {
        guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else { throw CodecParseError.depthExceeded }
        advance()
        var members: [String: JSONValue] = [:]
        var keys: Set<[UInt8]> = []
        var memberCount = 0
        skipInteriorWhitespace()
        if peek() == UInt8(ascii: "}") {
            advance()
            return .object(members)
        }
        while true {
            skipInteriorWhitespace()
            guard peek() == UInt8(ascii: "\"") else { throw CodecParseError.malformed }
            let key = try parseString()
            skipInteriorWhitespace()
            guard peek() == UInt8(ascii: ":") else { throw CodecParseError.malformed }
            advance()
            let role = tag.map { sink.role(ofMember: key, inContainer: $0) } ?? .plain
            let value = try parseValue(depth: depth + 1, role: role, sink: &sink)
            guard keys.insert(Array(key.utf8)).inserted else { throw CodecParseError.duplicateKey }
            if let value {
                // A canonically equivalent key the tree already holds.
                guard members[key] == nil else { throw CodecParseError.duplicateKey }
                members[key] = value
            }
            memberCount += 1
            guard memberCount <= PrivilegedIPCWireContract.maximumObjectMembers else {
                throw CodecParseError.tooManyMembers
            }
            skipInteriorWhitespace()
            guard let byte = peek() else { throw CodecParseError.malformed }
            if byte == UInt8(ascii: ",") { advance(); continue }
            if byte == UInt8(ascii: "}") { advance(); break }
            throw CodecParseError.malformed
        }
        return .object(members)
    }

    private mutating func parseArray<Sink: SecretPathSink & ~Copyable>(
        depth: Int,
        tag: Int?,
        sink: inout Sink
    ) throws -> JSONValue {
        guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else { throw CodecParseError.depthExceeded }
        advance()
        var elements: [JSONValue] = []
        var count = 0
        skipInteriorWhitespace()
        if peek() == UInt8(ascii: "]") {
            advance()
            return .array(elements)
        }
        while true {
            let role = tag.map { sink.role(ofElement: count, inContainer: $0) } ?? .plain
            if let value = try parseValue(depth: depth + 1, role: role, sink: &sink) {
                elements.append(value)
            }
            count += 1
            guard count <= PrivilegedIPCWireContract.maximumArrayElements else {
                throw CodecParseError.tooManyElements
            }
            skipInteriorWhitespace()
            guard let byte = peek() else { throw CodecParseError.malformed }
            if byte == UInt8(ascii: ",") { advance(); continue }
            if byte == UInt8(ascii: "]") { advance(); break }
            throw CodecParseError.malformed
        }
        return .array(elements)
    }

    // MARK: Secret paths

    /// The node for the secret value itself is already charged.
    private mutating func parseSecret<Sink: SecretPathSink & ~Copyable>(
        depth: Int,
        slot: Int,
        shape: SecretShape,
        sink: inout Sink
    ) throws {
        switch (peek(), shape) {
        case (UInt8(ascii: "\"")?, .string):
            let span = try scanString()
            sink.secretString(slot: slot, element: nil, text: span.escaped ? nil : span.text)
        case (UInt8(ascii: "n")?, _):
            try parseLiteral("null")
            sink.secretNull(slot: slot)
        case (UInt8(ascii: "[")?, .chunks):
            guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else { throw CodecParseError.depthExceeded }
            advance()
            sink.secretArray(slot: slot)
            skipInteriorWhitespace()
            if peek() == UInt8(ascii: "]") {
                advance()
                return
            }
            var count = 0
            while true {
                skipInteriorWhitespace()
                guard peek() != nil else { throw CodecParseError.malformed }
                try chargeNode()
                if peek() == UInt8(ascii: "\"") {
                    let span = try scanString()
                    sink.secretString(slot: slot, element: count, text: span.escaped ? nil : span.text)
                } else {
                    try skipValueCharged(depth: depth + 1)
                    sink.secretWrongType(slot: slot, element: count)
                }
                count += 1
                guard count <= PrivilegedIPCWireContract.maximumArrayElements else {
                    throw CodecParseError.tooManyElements
                }
                skipInteriorWhitespace()
                guard let byte = peek() else { throw CodecParseError.malformed }
                if byte == UInt8(ascii: ",") { advance(); continue }
                if byte == UInt8(ascii: "]") { advance(); break }
                throw CodecParseError.malformed
            }
        default:
            try skipValueCharged(depth: depth)
            sink.secretWrongType(slot: slot, element: nil)
        }
    }

    // MARK: Validate-and-skip (no String, no stored bytes)

    private mutating func skipValue(depth: Int) throws {
        skipInteriorWhitespace()
        guard peek() != nil else { throw CodecParseError.malformed }
        try chargeNode()
        try skipValueCharged(depth: depth)
    }

    /// Skips the value at `index`, whose own node is already charged.
    private mutating func skipValueCharged(depth: Int) throws {
        guard let byte = peek() else { throw CodecParseError.malformed }
        switch byte {
        case UInt8(ascii: "{"):
            guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else { throw CodecParseError.depthExceeded }
            advance()
            var keys: [Range<Int>] = []
            skipInteriorWhitespace()
            if peek() == UInt8(ascii: "}") {
                advance()
                return
            }
            while true {
                skipInteriorWhitespace()
                guard peek() == UInt8(ascii: "\"") else { throw CodecParseError.malformed }
                let key = try scanString()
                skipInteriorWhitespace()
                guard peek() == UInt8(ascii: ":") else { throw CodecParseError.malformed }
                advance()
                try skipValue(depth: depth + 1)
                let range = key.range
                guard !keys.contains(where: { Self.decodedEqual(bytes[$0], bytes[range]) }) else {
                    throw CodecParseError.duplicateKey
                }
                keys.append(range)
                guard keys.count <= PrivilegedIPCWireContract.maximumObjectMembers else {
                    throw CodecParseError.tooManyMembers
                }
                skipInteriorWhitespace()
                guard let next = peek() else { throw CodecParseError.malformed }
                if next == UInt8(ascii: ",") { advance(); continue }
                if next == UInt8(ascii: "}") { advance(); return }
                throw CodecParseError.malformed
            }
        case UInt8(ascii: "["):
            guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else { throw CodecParseError.depthExceeded }
            advance()
            var count = 0
            skipInteriorWhitespace()
            if peek() == UInt8(ascii: "]") {
                advance()
                return
            }
            while true {
                try skipValue(depth: depth + 1)
                count += 1
                guard count <= PrivilegedIPCWireContract.maximumArrayElements else {
                    throw CodecParseError.tooManyElements
                }
                skipInteriorWhitespace()
                guard let next = peek() else { throw CodecParseError.malformed }
                if next == UInt8(ascii: ",") { advance(); continue }
                if next == UInt8(ascii: "]") { advance(); return }
                throw CodecParseError.malformed
            }
        case UInt8(ascii: "\""): _ = try scanString()
        case UInt8(ascii: "t"), UInt8(ascii: "f"): _ = try parseBool()
        case UInt8(ascii: "n"): try parseLiteral("null")
        case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"): _ = try scanInteger()
        default: throw CodecParseError.malformed
        }
    }

    // MARK: Scalars

    private mutating func parseBool() throws -> Bool {
        if peek() == UInt8(ascii: "t") {
            try parseLiteral("true")
            return true
        }
        try parseLiteral("false")
        return false
    }

    private mutating func parseLiteral(_ literal: StaticString) throws {
        let expected = UnsafeRawBufferPointer(start: literal.utf8Start, count: literal.utf8CodeUnitCount)
        for byte in expected {
            guard peek() == byte else { throw CodecParseError.malformed }
            advance()
        }
    }

    /// Scans an integer token. Fraction and exponent forms, leading zeros and
    /// negative zero are rejected; the token is capped like a string.
    private mutating func scanInteger() throws -> Range<Int> {
        let start = index
        var hadMinus = false
        if peek() == UInt8(ascii: "-") {
            advance()
            hadMinus = true
        }
        guard let lead = peek(), Self.isDigit(lead) else { throw CodecParseError.invalidNumber }
        if lead == UInt8(ascii: "0") {
            advance()
            if let next = peek(), Self.isDigit(next) { throw CodecParseError.invalidNumber }
            if hadMinus { throw CodecParseError.invalidNumber }
        } else {
            while let digit = peek(), Self.isDigit(digit) { advance() }
        }
        if let next = peek(), next == UInt8(ascii: ".") || next == UInt8(ascii: "e") || next == UInt8(ascii: "E") {
            throw CodecParseError.invalidNumber
        }
        guard index - start <= PrivilegedIPCWireContract.maximumStringBytes else {
            throw CodecParseError.numberTooLong
        }
        return start..<index
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }

    // MARK: Strings

    /// A scanned string: the bytes between its quotes and whether any escape
    /// occurs in them.
    private struct StringSpan {
        let range: Range<Int>
        let escaped: Bool
        let text: UnsafeRawBufferPointer
    }

    /// A plain string. Only plain values and keys come through here.
    private mutating func parseString() throws -> String {
        let span = try scanString()
        materializedStrings += 1
        guard span.escaped else { return String(decoding: span.text, as: UTF8.self) }
        var decoded: [UInt8] = []
        decoded.reserveCapacity(span.text.count)
        var iterator = DecodedStringBytes(span.text)
        while let byte = iterator.next() { decoded.append(byte) }
        return String(decoding: decoded, as: UTF8.self)
    }

    /// Validates one string (escapes, UTF-8, raw controls, decoded length)
    /// and returns where it lies, reading nothing into memory.
    private mutating func scanString() throws -> StringSpan {
        advance()
        let start = index
        var escaped = false
        var decodedCount = 0
        while true {
            guard let byte = peek() else { throw CodecParseError.malformed }
            if byte == UInt8(ascii: "\"") { break }
            if byte == UInt8(ascii: "\\") {
                escaped = true
                advance()
                decodedCount += try scanEscape()
            } else if byte < 0x20 {
                throw CodecParseError.malformed
            } else if byte < 0x80 {
                advance()
                decodedCount += 1
            } else {
                decodedCount += try scanUTF8Sequence()
            }
            guard decodedCount <= PrivilegedIPCWireContract.maximumStringBytes else {
                throw CodecParseError.stringTooLong
            }
        }
        let range = start..<index
        advance()
        return StringSpan(range: range, escaped: escaped, text: UnsafeRawBufferPointer(rebasing: bytes[range]))
    }

    /// Validates the escape after a backslash; returns its decoded byte count.
    private mutating func scanEscape() throws -> Int {
        guard let escape = peek() else { throw CodecParseError.malformed }
        advance()
        switch escape {
        case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"), UInt8(ascii: "b"),
             UInt8(ascii: "f"), UInt8(ascii: "n"), UInt8(ascii: "r"), UInt8(ascii: "t"):
            return 1
        case UInt8(ascii: "u"):
            let high = try scanHex4()
            if (0xD800...0xDBFF).contains(high) {
                guard peek() == UInt8(ascii: "\\") else { throw CodecParseError.malformed }
                advance()
                guard peek() == UInt8(ascii: "u") else { throw CodecParseError.malformed }
                advance()
                let low = try scanHex4()
                guard (0xDC00...0xDFFF).contains(low) else { throw CodecParseError.malformed }
                return 4
            }
            if (0xDC00...0xDFFF).contains(high) { throw CodecParseError.malformed }
            return high < 0x80 ? 1 : high < 0x800 ? 2 : 3
        default:
            throw CodecParseError.malformed
        }
    }

    private mutating func scanHex4() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = peek(), let digit = Self.hexValue(byte) else { throw CodecParseError.malformed }
            advance()
            value = value << 4 | digit
        }
        return value
    }

    fileprivate static func hexValue(_ byte: UInt8) -> UInt32? {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): UInt32(byte - UInt8(ascii: "0"))
        case UInt8(ascii: "a")...UInt8(ascii: "f"): UInt32(byte - UInt8(ascii: "a") + 10)
        case UInt8(ascii: "A")...UInt8(ascii: "F"): UInt32(byte - UInt8(ascii: "A") + 10)
        default: nil
        }
    }

    /// Validates one multi-byte UTF-8 sequence at `index` (Unicode Table
    /// 3-7) and returns its length. Running out of input is `malformed`, like
    /// an unterminated string.
    private mutating func scanUTF8Sequence() throws -> Int {
        guard let lead = peek() else { throw CodecParseError.malformed }
        let length: Int
        var secondRange: ClosedRange<UInt8> = 0x80...0xBF
        switch lead {
        case 0xC2...0xDF: length = 2
        case 0xE0: length = 3; secondRange = 0xA0...0xBF
        case 0xE1...0xEC, 0xEE...0xEF: length = 3
        case 0xED: length = 3; secondRange = 0x80...0x9F
        case 0xF0: length = 4; secondRange = 0x90...0xBF
        case 0xF1...0xF3: length = 4
        case 0xF4: length = 4; secondRange = 0x80...0x8F
        default: throw CodecParseError.invalidUTF8
        }
        advance()
        for position in 1..<length {
            guard let byte = peek() else { throw CodecParseError.malformed }
            let allowed = position == 1 ? secondRange : 0x80...0xBF
            guard allowed.contains(byte) else { throw CodecParseError.invalidUTF8 }
            advance()
        }
        return length
    }

    /// Whether two already-validated string bodies decode to the same bytes.
    private static func decodedEqual(_ lhs: Slice<UnsafeRawBufferPointer>, _ rhs: Slice<UnsafeRawBufferPointer>) -> Bool {
        var left = DecodedStringBytes(UnsafeRawBufferPointer(rebasing: lhs))
        var right = DecodedStringBytes(UnsafeRawBufferPointer(rebasing: rhs))
        while true {
            let (a, b) = (left.next(), right.next())
            if a != b { return false }
            if a == nil { return true }
        }
    }
}

/// The decoded UTF-8 bytes of a string body the parser has already validated,
/// produced one at a time.
private struct DecodedStringBytes: IteratorProtocol {
    private let text: UnsafeRawBufferPointer
    private var index = 0
    private var pending: (UInt8, UInt8, UInt8) = (0, 0, 0)
    private var pendingCount = 0

    init(_ text: UnsafeRawBufferPointer) {
        self.text = text
    }

    mutating func next() -> UInt8? {
        if pendingCount > 0 {
            let byte: UInt8
            switch pendingCount {
            case 3: byte = pending.0
            case 2: byte = pending.1
            default: byte = pending.2
            }
            pendingCount -= 1
            return byte
        }
        guard index < text.count else { return nil }
        let byte = text[index]
        index += 1
        guard byte == UInt8(ascii: "\\") else { return byte }
        let escape = text[index]
        index += 1
        switch escape {
        case UInt8(ascii: "b"): return 0x08
        case UInt8(ascii: "f"): return 0x0C
        case UInt8(ascii: "n"): return 0x0A
        case UInt8(ascii: "r"): return 0x0D
        case UInt8(ascii: "t"): return 0x09
        case UInt8(ascii: "u"): break
        default: return escape
        }
        var scalar = hex4()
        if (0xD800...0xDBFF).contains(scalar) {
            index += 2
            let low = hex4()
            scalar = 0x10000 + ((scalar - 0xD800) << 10) + (low - 0xDC00)
        }
        return emit(scalar)
    }

    private mutating func hex4() -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            value = value << 4 | (InPlaceJSONParser.hexValue(text[index]) ?? 0)
            index += 1
        }
        return value
    }

    /// Returns the first UTF-8 byte of `scalar` and queues the rest.
    private mutating func emit(_ scalar: UInt32) -> UInt8 {
        switch scalar {
        case ..<0x80:
            return UInt8(scalar)
        case ..<0x800:
            pending = (0, 0, UInt8(0x80 | scalar & 0x3F))
            pendingCount = 1
            return UInt8(0xC0 | scalar >> 6)
        case ..<0x10000:
            pending = (0, UInt8(0x80 | (scalar >> 6) & 0x3F), UInt8(0x80 | scalar & 0x3F))
            pendingCount = 2
            return UInt8(0xE0 | scalar >> 12)
        default:
            pending = (UInt8(0x80 | (scalar >> 12) & 0x3F), UInt8(0x80 | (scalar >> 6) & 0x3F), UInt8(0x80 | scalar & 0x3F))
            pendingCount = 3
            return UInt8(0xF0 | scalar >> 18)
        }
    }
}

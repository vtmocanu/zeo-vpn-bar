import Foundation
import PrivilegedIPC

/// Categorised strict-parse failures. Every case maps to a transport
/// `invalidFrame` at the wire boundary; the granularity exists so tests can
/// prove *why* a hostile frame was rejected instead of asserting a single code.
public enum CodecParseError: Error, Equatable, Sendable {
    case empty
    case byteOrderMark
    case leadingWhitespace
    case trailingData
    case malformed
    case duplicateKey
    case depthExceeded
    case tooManyMembers
    case tooManyElements
    case tooManyNodes
    case stringTooLong
    case invalidUTF8
    case invalidNumber
    case numberTooLong
}

/// A strict, allocation-bounded JSON scanner for untrusted XPC frames.
///
/// Unlike `JSONDecoder`/`JSONSerialization`, this scanner:
/// - rejects a leading UTF-8 BOM, leading whitespace, and any trailing bytes,
/// - accepts integer number tokens only (no fraction or exponent form),
/// - rejects duplicate object keys (last-wins is a tamper vector),
/// - bounds depth, per-object members, per-array elements, total nodes, and
///   per-string UTF-8 bytes *before* building the value tree,
/// - validates every string as well-formed UTF-8 (rejecting overlong forms and
///   lone surrogates).
///
/// The caller charges the 65,536-byte frame cap before invoking `parse`.
public struct StrictJSONParser {
    private let bytes: [UInt8]
    private var index = 0
    private var nodeCount = 0

    private init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    public static func parse(_ data: Data) throws -> JSONValue {
        guard !data.isEmpty else { throw CodecParseError.empty }
        let bytes = [UInt8](data)
        if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF {
            throw CodecParseError.byteOrderMark
        }
        if isWhitespace(bytes[0]) {
            throw CodecParseError.leadingWhitespace
        }
        var parser = StrictJSONParser(bytes: bytes)
        let value = try parser.parseValue(depth: 1)
        // No trailing whitespace and no second document are tolerated.
        guard parser.index == bytes.count else { throw CodecParseError.trailingData }
        return value
    }

    private func peek() -> UInt8? { index < bytes.count ? bytes[index] : nil }

    private mutating func advance() { index += 1 }

    private mutating func skipInteriorWhitespace() {
        while let byte = peek(), Self.isWhitespace(byte) {
            advance()
        }
    }

    private static func isWhitespace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }

    private func isWhitespace(_ byte: UInt8) -> Bool { Self.isWhitespace(byte) }

    private mutating func chargeNode() throws {
        nodeCount += 1
        guard nodeCount <= PrivilegedIPCWireContract.maximumTotalNodes else {
            throw CodecParseError.tooManyNodes
        }
    }

    private mutating func parseValue(depth: Int) throws -> JSONValue {
        skipInteriorWhitespace()
        guard let byte = peek() else { throw CodecParseError.malformed }
        try chargeNode()
        switch byte {
        case UInt8(ascii: "{"): return try parseObject(depth: depth)
        case UInt8(ascii: "["): return try parseArray(depth: depth)
        case UInt8(ascii: "\""): return .string(try parseString())
        case UInt8(ascii: "t"), UInt8(ascii: "f"): return .bool(try parseBool())
        case UInt8(ascii: "n"): try parseLiteral("null"); return .null
        case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"):
            return .number(try parseInteger())
        default: throw CodecParseError.malformed
        }
    }

    private mutating func parseObject(depth: Int) throws -> JSONValue {
        guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else {
            throw CodecParseError.depthExceeded
        }
        advance()
        var members: [String: JSONValue] = [:]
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
            let value = try parseValue(depth: depth + 1)
            guard members[key] == nil else { throw CodecParseError.duplicateKey }
            members[key] = value
            guard members.count <= PrivilegedIPCWireContract.maximumObjectMembers else {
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

    private mutating func parseArray(depth: Int) throws -> JSONValue {
        guard depth <= PrivilegedIPCWireContract.maximumNestingDepth else {
            throw CodecParseError.depthExceeded
        }
        advance()
        var elements: [JSONValue] = []
        skipInteriorWhitespace()
        if peek() == UInt8(ascii: "]") {
            advance()
            return .array(elements)
        }
        while true {
            let value = try parseValue(depth: depth + 1)
            elements.append(value)
            guard elements.count <= PrivilegedIPCWireContract.maximumArrayElements else {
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

    private mutating func parseBool() throws -> Bool {
        if peek() == UInt8(ascii: "t") {
            try parseLiteral("true")
            return true
        }
        try parseLiteral("false")
        return false
    }

    private mutating func parseLiteral(_ literal: String) throws {
        for expected in literal.utf8 {
            guard peek() == expected else { throw CodecParseError.malformed }
            advance()
        }
    }

    /// Parses an integer token. Fraction and exponent forms, leading zeros, and
    /// negative zero are rejected outright, so no float and no non-canonical
    /// integer can enter the wire grammar. A per-token byte cap (mirroring the
    /// per-string cap) bounds the token so a number is not limited only by the
    /// frame size.
    private mutating func parseInteger() throws -> String {
        let start = index
        var hadMinus = false
        if peek() == UInt8(ascii: "-") {
            advance()
            hadMinus = true
        }
        guard let lead = peek(), isDigit(lead) else { throw CodecParseError.invalidNumber }
        if lead == UInt8(ascii: "0") {
            advance()
            if let next = peek(), isDigit(next) { throw CodecParseError.invalidNumber }
            // Reject `-0`: a leading minus with a zero magnitude is non-canonical.
            if hadMinus { throw CodecParseError.invalidNumber }
        } else {
            while let digit = peek(), isDigit(digit) { advance() }
        }
        // Any fraction or exponent marker is a hard rejection.
        if let next = peek(),
           next == UInt8(ascii: ".")
               || next == UInt8(ascii: "e")
               || next == UInt8(ascii: "E") {
            throw CodecParseError.invalidNumber
        }
        guard index - start <= PrivilegedIPCWireContract.maximumStringBytes else {
            throw CodecParseError.numberTooLong
        }
        return String(decoding: bytes[start..<index], as: UTF8.self)
    }

    private mutating func parseString() throws -> String {
        advance()
        var out: [UInt8] = []
        while true {
            guard let byte = peek() else { throw CodecParseError.malformed }
            advance()
            if byte == UInt8(ascii: "\"") { break }
            if byte == UInt8(ascii: "\\") {
                try appendEscape(to: &out)
            } else if byte < 0x20 {
                throw CodecParseError.malformed
            } else {
                out.append(byte)
            }
            guard out.count <= PrivilegedIPCWireContract.maximumStringBytes else {
                throw CodecParseError.stringTooLong
            }
        }
        guard out.count <= PrivilegedIPCWireContract.maximumStringBytes else {
            throw CodecParseError.stringTooLong
        }
        guard let string = String(bytes: out, encoding: .utf8) else {
            throw CodecParseError.invalidUTF8
        }
        return string
    }

    private mutating func appendEscape(to out: inout [UInt8]) throws {
        guard let escape = peek() else { throw CodecParseError.malformed }
        advance()
        switch escape {
        case UInt8(ascii: "\""): out.append(UInt8(ascii: "\""))
        case UInt8(ascii: "\\"): out.append(UInt8(ascii: "\\"))
        case UInt8(ascii: "/"): out.append(UInt8(ascii: "/"))
        case UInt8(ascii: "b"): out.append(0x08)
        case UInt8(ascii: "f"): out.append(0x0C)
        case UInt8(ascii: "n"): out.append(0x0A)
        case UInt8(ascii: "r"): out.append(0x0D)
        case UInt8(ascii: "t"): out.append(0x09)
        case UInt8(ascii: "u"): try appendUnicodeEscape(to: &out)
        default: throw CodecParseError.malformed
        }
    }

    private mutating func appendUnicodeEscape(to out: inout [UInt8]) throws {
        let high = try parseHex4()
        let scalar: UInt32
        if high >= 0xD800, high <= 0xDBFF {
            guard peek() == UInt8(ascii: "\\") else { throw CodecParseError.malformed }
            advance()
            guard peek() == UInt8(ascii: "u") else { throw CodecParseError.malformed }
            advance()
            let low = try parseHex4()
            guard low >= 0xDC00, low <= 0xDFFF else { throw CodecParseError.malformed }
            scalar = 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        } else if high >= 0xDC00, high <= 0xDFFF {
            throw CodecParseError.malformed
        } else {
            scalar = high
        }
        guard let usable = Unicode.Scalar(scalar) else { throw CodecParseError.malformed }
        for byte in String(usable).utf8 { out.append(byte) }
    }

    private mutating func parseHex4() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = peek() else { throw CodecParseError.malformed }
            advance()
            let digit: UInt32
            switch byte {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = UInt32(byte - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = UInt32(byte - UInt8(ascii: "a") + 10)
            case UInt8(ascii: "A")...UInt8(ascii: "F"): digit = UInt32(byte - UInt8(ascii: "A") + 10)
            default: throw CodecParseError.malformed
            }
            value = value << 4 | digit
        }
        return value
    }

    private func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }
}

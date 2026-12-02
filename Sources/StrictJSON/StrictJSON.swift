import Foundation

/// A structurally validated JSON value tree.
///
/// The tree deliberately keeps numbers as their raw token so integer-only
/// fields can reject `1.0`, `1e0`, and out-of-range values that a lossy decode
/// would silently coerce.
public enum JSONValue: Equatable, Sendable {
    case object([String: JSONValue])
    case array([JSONValue])
    case string(String)
    case number(String)
    case bool(Bool)
    case null
}

/// A strict, allocation-bounded JSON scanner.
///
/// Unlike `JSONDecoder`, this scanner rejects duplicate object keys (last-wins
/// is a tamper vector), bounds nesting depth before recursing, and preserves
/// number tokens verbatim. Callers charge the byte cap before invoking it.
public struct JSONScanner {
    public enum Failure: Error, Equatable, Sendable {
        case malformed
        case duplicateKey
        case depthExceeded
        case trailingData
    }

    private let bytes: [UInt8]
    private var index = 0
    private let maxDepth: Int

    private init(bytes: [UInt8], maxDepth: Int) {
        self.bytes = bytes
        self.maxDepth = maxDepth
    }

    public static func parse(_ data: Data, maxDepth: Int) throws -> JSONValue {
        var scanner = JSONScanner(bytes: Array(data), maxDepth: maxDepth)
        return try scanner.parseDocument()
    }

    private mutating func parseDocument() throws -> JSONValue {
        skipWhitespace()
        let value = try parseValue(depth: 1)
        skipWhitespace()
        guard index == bytes.count else { throw Failure.trailingData }
        return value
    }

    private func peek() -> UInt8? { index < bytes.count ? bytes[index] : nil }

    private mutating func advance() { index += 1 }

    private mutating func skipWhitespace() {
        while let b = peek(), b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D {
            advance()
        }
    }

    private mutating func parseValue(depth: Int) throws -> JSONValue {
        skipWhitespace()
        guard let b = peek() else { throw Failure.malformed }
        switch b {
        case UInt8(ascii: "{"): return try parseObject(depth: depth)
        case UInt8(ascii: "["): return try parseArray(depth: depth)
        case UInt8(ascii: "\""): return .string(try parseString())
        case UInt8(ascii: "t"), UInt8(ascii: "f"): return .bool(try parseBool())
        case UInt8(ascii: "n"): try parseLiteral("null"); return .null
        case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"): return try parseNumber()
        default: throw Failure.malformed
        }
    }

    private mutating func parseObject(depth: Int) throws -> JSONValue {
        guard depth <= maxDepth else { throw Failure.depthExceeded }
        advance()
        var result: [String: JSONValue] = [:]
        skipWhitespace()
        if peek() == UInt8(ascii: "}") { advance(); return .object(result) }
        while true {
            skipWhitespace()
            guard peek() == UInt8(ascii: "\"") else { throw Failure.malformed }
            let key = try parseString()
            skipWhitespace()
            guard peek() == UInt8(ascii: ":") else { throw Failure.malformed }
            advance()
            let value = try parseValue(depth: depth + 1)
            guard result[key] == nil else { throw Failure.duplicateKey }
            result[key] = value
            skipWhitespace()
            guard let b = peek() else { throw Failure.malformed }
            if b == UInt8(ascii: ",") { advance(); continue }
            if b == UInt8(ascii: "}") { advance(); break }
            throw Failure.malformed
        }
        return .object(result)
    }

    private mutating func parseArray(depth: Int) throws -> JSONValue {
        guard depth <= maxDepth else { throw Failure.depthExceeded }
        advance()
        var result: [JSONValue] = []
        skipWhitespace()
        if peek() == UInt8(ascii: "]") { advance(); return .array(result) }
        while true {
            let value = try parseValue(depth: depth + 1)
            result.append(value)
            skipWhitespace()
            guard let b = peek() else { throw Failure.malformed }
            if b == UInt8(ascii: ",") { advance(); continue }
            if b == UInt8(ascii: "]") { advance(); break }
            throw Failure.malformed
        }
        return .array(result)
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
            guard peek() == expected else { throw Failure.malformed }
            advance()
        }
    }

    private mutating func parseNumber() throws -> JSONValue {
        let start = index
        if peek() == UInt8(ascii: "-") { advance() }
        guard let lead = peek(), isDigit(lead) else { throw Failure.malformed }
        if lead == UInt8(ascii: "0") {
            advance()
            if let next = peek(), isDigit(next) { throw Failure.malformed }
        } else {
            while let d = peek(), isDigit(d) { advance() }
        }
        if peek() == UInt8(ascii: ".") {
            advance()
            guard let d = peek(), isDigit(d) else { throw Failure.malformed }
            while let d = peek(), isDigit(d) { advance() }
        }
        if let e = peek(), e == UInt8(ascii: "e") || e == UInt8(ascii: "E") {
            advance()
            if let sign = peek(), sign == UInt8(ascii: "+") || sign == UInt8(ascii: "-") {
                advance()
            }
            guard let d = peek(), isDigit(d) else { throw Failure.malformed }
            while let d = peek(), isDigit(d) { advance() }
        }
        return .number(String(decoding: bytes[start..<index], as: UTF8.self))
    }

    private mutating func parseString() throws -> String {
        advance()
        var out: [UInt8] = []
        while true {
            guard let b = peek() else { throw Failure.malformed }
            advance()
            if b == UInt8(ascii: "\"") { break }
            if b == UInt8(ascii: "\\") {
                guard let esc = peek() else { throw Failure.malformed }
                advance()
                switch esc {
                case UInt8(ascii: "\""): out.append(UInt8(ascii: "\""))
                case UInt8(ascii: "\\"): out.append(UInt8(ascii: "\\"))
                case UInt8(ascii: "/"): out.append(UInt8(ascii: "/"))
                case UInt8(ascii: "b"): out.append(0x08)
                case UInt8(ascii: "f"): out.append(0x0C)
                case UInt8(ascii: "n"): out.append(0x0A)
                case UInt8(ascii: "r"): out.append(0x0D)
                case UInt8(ascii: "t"): out.append(0x09)
                case UInt8(ascii: "u"): appendUTF8(try parseUnicodeEscape(), to: &out)
                default: throw Failure.malformed
                }
            } else if b < 0x20 {
                throw Failure.malformed
            } else {
                out.append(b)
            }
        }
        guard let string = String(bytes: out, encoding: .utf8) else { throw Failure.malformed }
        return string
    }

    private mutating func parseUnicodeEscape() throws -> UInt32 {
        let high = try parseHex4()
        if high >= 0xD800, high <= 0xDBFF {
            guard peek() == UInt8(ascii: "\\") else { throw Failure.malformed }
            advance()
            guard peek() == UInt8(ascii: "u") else { throw Failure.malformed }
            advance()
            let low = try parseHex4()
            guard low >= 0xDC00, low <= 0xDFFF else { throw Failure.malformed }
            return 0x10000 + ((high - 0xD800) << 10) + (low - 0xDC00)
        }
        if high >= 0xDC00, high <= 0xDFFF { throw Failure.malformed }
        return high
    }

    private mutating func parseHex4() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let b = peek() else { throw Failure.malformed }
            advance()
            let digit: UInt32
            switch b {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = UInt32(b - UInt8(ascii: "0"))
            case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = UInt32(b - UInt8(ascii: "a") + 10)
            case UInt8(ascii: "A")...UInt8(ascii: "F"): digit = UInt32(b - UInt8(ascii: "A") + 10)
            default: throw Failure.malformed
            }
            value = value << 4 | digit
        }
        return value
    }

    private func appendUTF8(_ scalar: UInt32, to out: inout [UInt8]) {
        guard let usable = Unicode.Scalar(scalar) else { return }
        for byte in String(usable).utf8 { out.append(byte) }
    }

    private func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }
}

/// Parses a JSON number token as a strict integer, rejecting fractional and
/// exponent forms. The scanner already forbids leading zeros.
public func integerValue(from token: String) -> Int? {
    if token.contains(".") || token.contains("e") || token.contains("E") { return nil }
    return Int(token)
}

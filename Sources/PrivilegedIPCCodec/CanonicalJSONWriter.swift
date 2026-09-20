import Foundation

/// Serializes a `JSONValue` tree to project-canonical bytes.
///
/// Canonical form is compact (no insignificant whitespace), sorts object keys by
/// their raw UTF-8 byte sequence, and emits integer number tokens verbatim (the
/// tree never carries a float). This is project-canonical JSON, not a claim of
/// RFC 8785 conformance. Strings receive minimal, standard JSON escaping; no v1
/// schema value contains a quote, backslash, control, or non-ASCII byte, but the
/// writer stays correct if one ever appears.
public enum CanonicalJSONWriter {
    public static func data(from value: JSONValue) -> Data {
        var out: [UInt8] = []
        write(value, into: &out)
        return Data(out)
    }

    private static func write(_ value: JSONValue, into out: inout [UInt8]) {
        switch value {
        case .object(let members):
            writeObject(members, into: &out)
        case .array(let elements):
            writeArray(elements, into: &out)
        case .string(let string):
            writeString(string, into: &out)
        case .number(let token):
            out.append(contentsOf: token.utf8)
        case .bool(let flag):
            out.append(contentsOf: (flag ? "true" : "false").utf8)
        case .null:
            out.append(contentsOf: "null".utf8)
        }
    }

    private static func writeObject(_ members: [String: JSONValue], into out: inout [UInt8]) {
        out.append(UInt8(ascii: "{"))
        let sortedKeys = members.keys.sorted { lhs, rhs in
            utf8LexicographicallyPrecedes(lhs, rhs)
        }
        for (offset, key) in sortedKeys.enumerated() {
            if offset > 0 { out.append(UInt8(ascii: ",")) }
            writeString(key, into: &out)
            out.append(UInt8(ascii: ":"))
            write(members[key]!, into: &out)
        }
        out.append(UInt8(ascii: "}"))
    }

    private static func writeArray(_ elements: [JSONValue], into out: inout [UInt8]) {
        out.append(UInt8(ascii: "["))
        for (offset, element) in elements.enumerated() {
            if offset > 0 { out.append(UInt8(ascii: ",")) }
            write(element, into: &out)
        }
        out.append(UInt8(ascii: "]"))
    }

    private static func writeString(_ string: String, into out: inout [UInt8]) {
        out.append(UInt8(ascii: "\""))
        for byte in string.utf8 {
            switch byte {
            case UInt8(ascii: "\""):
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "\"")])
            case UInt8(ascii: "\\"):
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "\\")])
            case 0x08:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "b")])
            case 0x0C:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "f")])
            case 0x0A:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "n")])
            case 0x0D:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "r")])
            case 0x09:
                out.append(contentsOf: [UInt8(ascii: "\\"), UInt8(ascii: "t")])
            case 0x00...0x1F:
                out.append(contentsOf: unicodeEscape(byte))
            default:
                out.append(byte)
            }
        }
        out.append(UInt8(ascii: "\""))
    }

    private static func unicodeEscape(_ byte: UInt8) -> [UInt8] {
        let hexDigits = Array("0123456789abcdef".utf8)
        return [
            UInt8(ascii: "\\"),
            UInt8(ascii: "u"),
            UInt8(ascii: "0"),
            UInt8(ascii: "0"),
            hexDigits[Int(byte >> 4)],
            hexDigits[Int(byte & 0x0F)],
        ]
    }

    /// Orders two strings by their raw UTF-8 byte sequence, which for the ASCII
    /// wire keys matches the frozen, already lexicographic contract key lists.
    static func utf8LexicographicallyPrecedes(_ lhs: String, _ rhs: String) -> Bool {
        var left = lhs.utf8.makeIterator()
        var right = rhs.utf8.makeIterator()
        while true {
            switch (left.next(), right.next()) {
            case (nil, nil): return false
            case (nil, _): return true
            case (_, nil): return false
            case (let leftByte?, let rightByte?):
                if leftByte != rightByte { return leftByte < rightByte }
            }
        }
    }
}

import Foundation
import Testing
@testable import PrivilegedIPCCodec

private func parse(_ string: String) throws -> JSONValue {
    try StrictJSONParser.parse(Data(string.utf8))
}

private func parse(_ bytes: [UInt8]) throws -> JSONValue {
    try StrictJSONParser.parse(Data(bytes))
}

@Test
func acceptsWellFormedDocuments() throws {
    #expect(try parse("{}") == .object([:]))
    #expect(try parse("[]") == .array([]))
    #expect(try parse("{\"a\":1,\"b\":2}") == .object(["a": .number("1"), "b": .number("2")]))
    #expect(try parse("{\"a\":-5}") == .object(["a": .number("-5")]))
    #expect(try parse("{\"a\":0}") == .object(["a": .number("0")]))
    #expect(try parse("{\"a\":\"é\"}") == .object(["a": .string("é")]))
    #expect(try parse("{\"a\":true,\"b\":false,\"c\":null}")
        == .object(["a": .bool(true), "b": .bool(false), "c": .null]))
}

@Test
func rejectsByteOrderMark() {
    #expect(throws: CodecParseError.byteOrderMark) {
        _ = try parse([0xEF, 0xBB, 0xBF, 0x7B, 0x7D])
    }
    // Positive control: same document without the BOM.
    #expect(throws: Never.self) { _ = try parse([0x7B, 0x7D]) }
}

@Test
func rejectsLeadingWhitespace() {
    #expect(throws: CodecParseError.leadingWhitespace) { _ = try parse(" {}") }
    #expect(throws: CodecParseError.leadingWhitespace) { _ = try parse("\n{}") }
    #expect(throws: Never.self) { _ = try parse("{}") }
}

@Test
func rejectsTrailingBytesAndSecondDocument() {
    #expect(throws: CodecParseError.trailingData) { _ = try parse("{} ") }
    #expect(throws: CodecParseError.trailingData) { _ = try parse("{}x") }
    #expect(throws: CodecParseError.trailingData) { _ = try parse("{}{}") }
    #expect(throws: Never.self) { _ = try parse("{}") }
}

@Test
func rejectsDuplicateKeys() {
    #expect(throws: CodecParseError.duplicateKey) { _ = try parse("{\"a\":1,\"a\":2}") }
    // Positive control: distinct keys parse.
    #expect(throws: Never.self) { _ = try parse("{\"a\":1,\"b\":2}") }
}

@Test
func rejectsFloatAndExponentAndLeadingZero() {
    #expect(throws: CodecParseError.invalidNumber) { _ = try parse("{\"a\":1.5}") }
    #expect(throws: CodecParseError.invalidNumber) { _ = try parse("{\"a\":1e3}") }
    #expect(throws: CodecParseError.invalidNumber) { _ = try parse("{\"a\":1E3}") }
    #expect(throws: CodecParseError.invalidNumber) { _ = try parse("{\"a\":01}") }
    // Positive controls: the integer forms those hostile tokens tried to smuggle.
    #expect(throws: Never.self) { _ = try parse("{\"a\":15}") }
    #expect(throws: Never.self) { _ = try parse("{\"a\":1000}") }
    #expect(throws: Never.self) { _ = try parse("{\"a\":1}") }
}

@Test
func rejectsExcessiveNestingDepth() {
    let tooDeep = String(repeating: "[", count: 9) + String(repeating: "]", count: 9)
    let atLimit = String(repeating: "[", count: 8) + String(repeating: "]", count: 8)
    #expect(throws: CodecParseError.depthExceeded) { _ = try parse(tooDeep) }
    #expect(throws: Never.self) { _ = try parse(atLimit) }
}

@Test
func rejectsTooManyObjectMembers() {
    func object(memberCount: Int) -> String {
        let members = (0..<memberCount).map { "\"k\($0)\":0" }.joined(separator: ",")
        return "{\(members)}"
    }
    #expect(throws: CodecParseError.tooManyMembers) { _ = try parse(object(memberCount: 33)) }
    #expect(throws: Never.self) { _ = try parse(object(memberCount: 32)) }
}

@Test
func rejectsTooManyArrayElements() {
    func array(elementCount: Int) -> String {
        "[" + Array(repeating: "0", count: elementCount).joined(separator: ",") + "]"
    }
    #expect(throws: CodecParseError.tooManyElements) { _ = try parse(array(elementCount: 129)) }
    #expect(throws: Never.self) { _ = try parse(array(elementCount: 128)) }
}

@Test
func rejectsTooManyTotalNodes() {
    func nested(subArrays: Int) -> String {
        let inner = "[" + Array(repeating: "0", count: 128).joined(separator: ",") + "]"
        return "[" + Array(repeating: inner, count: subArrays).joined(separator: ",") + "]"
    }
    // 8*128 numbers + 8 sub-arrays + 1 root = 1033 nodes > 1024.
    #expect(throws: CodecParseError.tooManyNodes) { _ = try parse(nested(subArrays: 8)) }
    // 7*128 numbers + 7 + 1 = 904 nodes stays within the total-node budget.
    #expect(throws: Never.self) { _ = try parse(nested(subArrays: 7)) }
}

@Test
func rejectsOverlongStrings() {
    func document(stringLength: Int) -> String {
        "{\"a\":\"" + String(repeating: "x", count: stringLength) + "\"}"
    }
    #expect(throws: CodecParseError.stringTooLong) { _ = try parse(document(stringLength: 4097)) }
    #expect(throws: Never.self) { _ = try parse(document(stringLength: 4096)) }
}

@Test
func rejectsInvalidUTF8AndRawControls() throws {
    // 0xFF is never valid UTF-8.
    #expect(throws: CodecParseError.invalidUTF8) {
        _ = try parse([0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xFF, 0x22, 0x7D])
    }
    // A raw control byte inside a string is rejected structurally.
    #expect(throws: CodecParseError.malformed) {
        _ = try parse([0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0x01, 0x22, 0x7D])
    }
    // Positive control: the same control expressed as a valid escape decodes.
    #expect(try parse("{\"a\":\"\\u0001\"}") == .object(["a": .string("\u{0001}")]))
}

@Test
func rejectsLoneSurrogateAndUnknownEscape() throws {
    #expect(throws: CodecParseError.malformed) { _ = try parse("{\"a\":\"\\uD800\"}") }
    #expect(throws: CodecParseError.malformed) { _ = try parse("{\"a\":\"\\x\"}") }
    // Positive controls: a valid escape and a valid surrogate pair.
    #expect(try parse("{\"a\":\"\\u0041\"}") == .object(["a": .string("A")]))
    #expect(try parse("{\"a\":\"\\uD83D\\uDE00\"}") == .object(["a": .string("😀")]))
}

@Test
func rejectsEmptyInput() {
    #expect(throws: CodecParseError.empty) { _ = try parse([]) }
}

@Test
func rejectsNegativeZero() {
    #expect(throws: CodecParseError.invalidNumber) { _ = try parse("{\"a\":-0}") }
    // Positive controls: canonical zero and a valid negative integer parse.
    #expect(throws: Never.self) { _ = try parse("{\"a\":0}") }
    #expect(throws: Never.self) { _ = try parse("{\"a\":-5}") }
}

@Test
func rejectsOverlongNumberTokens() {
    func document(digitCount: Int) -> String {
        // A leading nonzero digit keeps the token grammatical at any length.
        "{\"a\":1" + String(repeating: "0", count: digitCount - 1) + "}"
    }
    #expect(throws: CodecParseError.numberTooLong) { _ = try parse(document(digitCount: 4097)) }
    #expect(throws: Never.self) { _ = try parse(document(digitCount: 4096)) }
}

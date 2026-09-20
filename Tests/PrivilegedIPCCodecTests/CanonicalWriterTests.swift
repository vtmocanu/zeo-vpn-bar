import Foundation
import Testing
@testable import PrivilegedIPCCodec

private func canonical(_ value: JSONValue) -> String {
    String(decoding: CanonicalJSONWriter.data(from: value), as: UTF8.self)
}

@Test
func emitsSortedCompactObjects() {
    let value = JSONValue.object([
        "wireEnvelopeVersion": .number("1"),
        "operation": .string("health"),
        "protocolVersion": .number("0"),
    ])
    #expect(canonical(value) == "{\"operation\":\"health\",\"protocolVersion\":0,\"wireEnvelopeVersion\":1}")
}

@Test
func emitsIntegersAndLiteralsAndArrays() {
    let value = JSONValue.array([.number("1"), .bool(true), .null, .string("x")])
    #expect(canonical(value) == "[1,true,null,\"x\"]")
}

@Test
func escapesOnlyWhereRequired() {
    let value = JSONValue.string("a\"b\\c\n\t\u{0001}/")
    #expect(canonical(value) == "\"a\\\"b\\\\c\\n\\t\\u0001/\"")
}

@Test
func sortsKeysByUTF8ByteOrder() {
    // Uppercase precedes lowercase in byte order; the frozen response payload
    // key list ["error","result","status"] is already in this order.
    let value = JSONValue.object(["status": .null, "error": .null, "result": .null])
    #expect(canonical(value) == "{\"error\":null,\"result\":null,\"status\":null}")
}

@Test
func writeThenParseRoundTripsRepresentativeTrees() throws {
    let trees: [JSONValue] = [
        .object([:]),
        .object([
            "operation": .string("negotiate"),
            "payload": .object(["supportedProtocolVersions": .array([.number("1"), .number("2")])]),
            "protocolVersion": .number("0"),
            "requestID": .string("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            "wireEnvelopeVersion": .number("1"),
        ]),
        .array([.bool(true), .bool(false), .null, .number("-42")]),
    ]
    for tree in trees {
        let bytes = CanonicalJSONWriter.data(from: tree)
        #expect(try StrictJSONParser.parse(bytes) == tree)
    }
}

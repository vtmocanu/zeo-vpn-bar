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

/// A strict, allocation-bounded JSON parser for untrusted XPC frames.
///
/// Unlike `JSONDecoder`/`JSONSerialization`, this parser:
/// - rejects a leading UTF-8 BOM, leading whitespace, and any trailing bytes,
/// - accepts integer number tokens only (no fraction or exponent form),
/// - rejects duplicate object keys (last-wins is a tamper vector),
/// - bounds depth, per-object members, per-array elements, total nodes, and
///   per-string UTF-8 bytes *before* building the value tree,
/// - validates every string as well-formed UTF-8 (rejecting overlong forms and
///   lone surrogates).
///
/// It is ``InPlaceJSONParser`` with no secret paths, parsing over the bytes of
/// `data` in place. The caller charges the 65,536-byte frame cap before
/// invoking `parse`.
public enum StrictJSONParser {
    public static func parse(_ data: Data) throws -> JSONValue {
        try data.withUnsafeBytes { bytes in
            var sink = NoSecretPaths()
            // With no secret paths every value is plain, so the root is present.
            return try InPlaceJSONParser.parse(bytes, rootRole: .plain, sink: &sink).value ?? .null
        }
    }
}

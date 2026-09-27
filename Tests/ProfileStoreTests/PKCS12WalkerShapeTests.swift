import Foundation
import Testing
@testable import ProfileStore

/// An indefinite-length PFX whose certificate bag value is `depth` nested
/// indefinite-length SEQUENCEs around a NULL.
private func pfxWithNestedBagValue(depth: Int) -> Data {
    func oid(_ content: [UInt8]) -> [UInt8] { [0x06, UInt8(content.count)] + content }
    func octets(_ content: [UInt8]) -> [UInt8] {
        content.count < 0x80 ? [0x04, UInt8(content.count)] + content
            : [0x04, 0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)] + content
    }
    let pkcs: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01]
    var value: [UInt8] = [0x05, 0x00]
    for _ in 0..<depth { value = [0x30, 0x80] + value + [0, 0] }
    let bag = [0x30, 0x80] + oid(pkcs + [0x0C, 0x0A, 0x01, 0x03]) + [0xA0, 0x80] + value + [0, 0, 0, 0]
    let safeContents = [0x30, 0x80] + bag + [0, 0]
    let content = [0x30, 0x80] + oid(pkcs + [0x07, 0x01]) + [0xA0, 0x80] + octets(safeContents) + [0, 0, 0, 0]
    let authenticatedSafe = [0x30, 0x80] + content + [0, 0]
    let authSafe = [0x30, 0x80] + oid(pkcs + [0x07, 0x01]) + [0xA0, 0x80] + octets(authenticatedSafe) + [0, 0, 0, 0]
    return Data([0x30, 0x80, 0x02, 0x01, 0x03] + authSafe + [0, 0])
}

@Suite("ProfileStore: PKCS#12 walker nesting bounds")
struct PKCS12WalkerNestingTests {
    /// Element nesting beyond the bound is refused, even where the walker
    /// does not otherwise look (a certificate bag's value).
    @Test
    func nestingBeyondTheElementBoundIsRefused() throws {
        try pfxWithNestedBagValue(depth: 8).withUnsafeBytes { try PKCS12IterationBound.check($0) }
        #expect(throws: ClientIdentityError.notPKCS12) {
            try pfxWithNestedBagValue(depth: 40).withUnsafeBytes { try PKCS12IterationBound.check($0) }
        }
    }

    /// A file at the size cap made of nesting alone is refused promptly from
    /// a concurrency thread (where validation runs), without exhausting its stack.
    @Test(.timeLimit(.minutes(1)))
    func capSizedNestingIsRefusedOnAConcurrencyThread() async throws {
        let file = pfxWithNestedBagValue(depth: (ClientIdentityContract.maximumFileBytes - 200) / 4)
        #expect(file.count <= ClientIdentityContract.maximumFileBytes)
        let outcome = await Task.detached {
            do {
                try file.withUnsafeBytes { try PKCS12IterationBound.check($0) }
                return "accepted"
            } catch {
                return "\(error)"
            }
        }.value
        #expect(outcome == "notPKCS12")
    }
}

/// Minimal DER builders for walker shape cases.
private enum Shape {
    static let pkcs: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01]

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let n = content.count
        let length: [UInt8] = n < 0x80 ? [UInt8(n)] : n < 0x100 ? [0x81, UInt8(n)] : [0x82, UInt8(n >> 8), UInt8(n & 0xFF)]
        return [tag] + length + content
    }

    static func sequence(_ parts: [UInt8]...) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
    static func oid(_ content: [UInt8]) -> [UInt8] { tlv(0x06, content) }

    /// A certificate bag whose `[0]` holds exactly `value` (raw bytes).
    static func certBag(value: [UInt8]) -> [UInt8] {
        sequence(oid(pkcs + [0x0C, 0x0A, 0x01, 0x03]), tlv(0xA0, value))
    }

    static func safeContentsBag(_ bags: [UInt8]) -> [UInt8] {
        sequence(oid(pkcs + [0x0C, 0x0A, 0x01, 0x06]), tlv(0xA0, tlv(0x30, bags)))
    }

    /// A plain content whose OCTET STRING holds `octets` verbatim.
    static func plain(octets: [UInt8]) -> [UInt8] {
        sequence(oid(pkcs + [0x07, 0x01]), tlv(0xA0, tlv(0x04, octets)))
    }

    /// A PFX whose authenticated-safe OCTET STRING element is `authSafeOctets` (raw, tag included).
    static func pfx(authSafeOctetString: [UInt8]) -> Data {
        Data(sequence([0x02, 0x01, 0x03], sequence(oid(pkcs + [0x07, 0x01]), tlv(0xA0, authSafeOctetString))))
    }

    static func pfx(bags: [UInt8]) -> Data {
        pfx(authSafeOctetString: tlv(0x04, sequence(plain(octets: tlv(0x30, bags)))))
    }
}

private func bound(_ data: Data) -> String {
    do {
        try data.withUnsafeBytes { try PKCS12IterationBound.check($0) }
        return "accepted"
    } catch {
        return "\(error)"
    }
}

@Suite("ProfileStore: PKCS#12 walker shape rules")
struct PKCS12WalkerShapeTests {
    @Test
    func aValidBaselinePasses() {
        #expect(bound(Shape.pfx(bags: Shape.certBag(value: [0x05, 0x00]))) == "accepted")
    }

    @Test(arguments: [
        // High-tag-number form.
        [0x3F, 0x01, 0x05] as [UInt8],
        // An indefinite length on a primitive.
        [0x04, 0x80, 0x05, 0x00, 0x00, 0x00],
        // Five length bytes.
        [0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0xAA],
        // A length running past its parent's end.
        [0x04, 0x05, 0xAA],
    ])
    func aMalformedElementInsideABagIsRefused(value: [UInt8]) {
        #expect(bound(Shape.pfx(bags: Shape.certBag(value: value))) == "notPKCS12")
    }

    @Test
    func trailingBytesInsideAnOctetStringAreRefused() {
        let safe = Shape.tlv(0x30, Shape.certBag(value: [0x05, 0x00]))
        let authenticatedSafe = Shape.sequence(Shape.plain(octets: safe))
        #expect(bound(Shape.pfx(authSafeOctetString: Shape.tlv(0x04, authenticatedSafe + [0x05, 0x00]))) == "notPKCS12")
        let trailingPlain = Shape.sequence(Shape.plain(octets: safe + [0x05, 0x00]))
        #expect(bound(Shape.pfx(authSafeOctetString: Shape.tlv(0x04, trailingPlain))) == "notPKCS12")
    }

    @Test
    func safeContentsNestingIsBoundedAtFour() {
        func nested(_ depth: Int) -> [UInt8] {
            (0..<depth).reduce(Shape.certBag(value: [0x05, 0x00])) { inner, _ in Shape.safeContentsBag(inner) }
        }
        #expect(bound(Shape.pfx(bags: nested(4))) == "accepted")
        #expect(bound(Shape.pfx(bags: nested(5))) == "notPKCS12")
    }

    @Test
    func constructedOctetStringNestingIsBounded() {
        let authenticatedSafe = Shape.sequence(Shape.plain(octets: Shape.tlv(0x30, Shape.certBag(value: [0x05, 0x00]))))
        func wrapped(_ depth: Int) -> [UInt8] {
            (0..<depth).reduce(Shape.tlv(0x04, authenticatedSafe)) { inner, _ in Shape.tlv(0x24, inner) }
        }
        #expect(bound(Shape.pfx(authSafeOctetString: wrapped(8))) == "accepted")
        #expect(bound(Shape.pfx(authSafeOctetString: wrapped(40))) == "notPKCS12")
    }
}

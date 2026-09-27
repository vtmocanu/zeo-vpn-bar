import Foundation
import Testing
import VPNCore
@testable import ProfileStore

/// Builds synthetic PKCS#12 structures: the right shapes and object
/// identifiers with placeholder salts, digests and ciphertext. The bound walks
/// structure only, so nothing here is real key material.
private enum DER {
    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        let count = content.count
        let length: [UInt8]
        switch count {
        case ..<0x80: length = [UInt8(count)]
        case ..<0x100: length = [0x81, UInt8(count)]
        default: length = [0x82, UInt8(count >> 8), UInt8(count & 0xFF)]
        }
        return [tag] + length + content
    }

    static func sequence(_ elements: [UInt8]...) -> [UInt8] { tlv(0x30, elements.flatMap { $0 }) }
    static func octets(_ content: [UInt8]) -> [UInt8] { tlv(0x04, content) }
    static func explicitZero(_ content: [UInt8]) -> [UInt8] { tlv(0xA0, content) }
    static func oid(_ content: [UInt8]) -> [UInt8] { tlv(0x06, content) }

    /// A minimal positive INTEGER.
    static func integer(_ value: UInt64) -> [UInt8] {
        var bytes: [UInt8] = []
        var rest = value
        repeat {
            bytes.insert(UInt8(rest & 0xFF), at: 0)
            rest >>= 8
        } while rest > 0
        if bytes[0] & 0x80 != 0 { bytes.insert(0, at: 0) }
        return tlv(0x02, bytes)
    }

    static let pkcs: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01]
    static let dataType = oid(pkcs + [0x07, 0x01])
    static let encryptedDataType = oid(pkcs + [0x07, 0x06])
    static let signedDataType = oid(pkcs + [0x07, 0x02])
    static let shroudedKeyBagType = oid(pkcs + [0x0C, 0x0A, 0x01, 0x02])
    static let certBagType = oid(pkcs + [0x0C, 0x0A, 0x01, 0x03])
    static let safeContentsBagType = oid(pkcs + [0x0C, 0x0A, 0x01, 0x06])
    static let salt = octets(Array(repeating: 0x5A, count: 8))

    /// pbeWithSHAAnd3-KeyTripleDES-CBC with `(salt, iterations)`.
    static func pkcs12PBE(_ iterations: UInt64) -> [UInt8] {
        sequence(oid(pkcs + [0x0C, 0x01, 0x03]), sequence(salt, integer(iterations)))
    }

    /// PBES2 with PBKDF2 (HMAC-SHA256) and AES-256-CBC.
    static func pbes2(_ iterations: UInt64, kdf: [UInt8] = pkcs + [0x05, 0x0C]) -> [UInt8] {
        let prf = sequence(oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09]), [0x05, 0x00])
        let derivation = sequence(oid(kdf), sequence(salt, integer(iterations), prf))
        let aes = sequence(oid([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A]), octets(Array(repeating: 1, count: 16)))
        return sequence(oid(pkcs + [0x05, 0x0D]), sequence(derivation, aes))
    }

    static func shroudedKeyBag(_ algorithm: [UInt8]) -> [UInt8] {
        sequence(shroudedKeyBagType, explicitZero(sequence(algorithm, octets(Array(repeating: 7, count: 32)))))
    }

    static func certBag() -> [UInt8] {
        sequence(certBagType, explicitZero(sequence(oid(pkcs + [0x09, 0x16, 0x01]), explicitZero(octets([1, 2, 3])))))
    }

    static func safeContentsBag(_ bags: [UInt8]...) -> [UInt8] {
        sequence(safeContentsBagType, explicitZero(tlv(0x30, bags.flatMap { $0 })))
    }

    /// A plain ContentInfo holding a SafeContents.
    static func plainContent(_ bags: [UInt8]...) -> [UInt8] {
        sequence(dataType, explicitZero(octets(tlv(0x30, bags.flatMap { $0 }))))
    }

    /// An EncryptedData ContentInfo whose content is encrypted with `algorithm`.
    static func encryptedContent(_ algorithm: [UInt8]) -> [UInt8] {
        let info = sequence(dataType, algorithm, tlv(0x80, Array(repeating: 9, count: 24)))
        return sequence(encryptedDataType, explicitZero(sequence(integer(0), info)))
    }

    static func macData(iterations: UInt64?) -> [UInt8] {
        let digest = sequence(sequence(oid([0x2B, 0x0E, 0x03, 0x02, 0x1A]), [0x05, 0x00]), octets(Array(repeating: 3, count: 20)))
        return sequence(digest, salt, iterations.map(integer) ?? [])
    }

    static func pfx(_ contents: [UInt8]..., mac: [UInt8]? = macData(iterations: 2_048)) -> Data {
        let authenticatedSafe = tlv(0x30, contents.flatMap { $0 })
        let authSafe = sequence(dataType, explicitZero(octets(authenticatedSafe)))
        return Data(sequence(integer(3), authSafe, mac ?? []))
    }
}

private func check(_ data: Data) throws {
    try data.withUnsafeBytes { try PKCS12IterationBound.check($0) }
}

private let cap = PKCS12IterationBound.maximumIterations

@Suite("ProfileStore: the PKCS#12 iteration bound")
struct PKCS12IterationBoundTests {
    @Test
    func theFixturesAndAPlainFileAtTheCapPass() throws {
        try check(ClientIdentityFixtures.withIdentity)
        try check(ClientIdentityFixtures.certificateOnly)
        try check(DER.pfx(
            DER.encryptedContent(DER.pkcs12PBE(cap)),
            DER.plainContent(DER.shroudedKeyBag(DER.pbes2(cap)), DER.certBag()),
            mac: DER.macData(iterations: cap)
        ))
    }

    @Test
    func anAbsentMacCountMeansOneAndAnAbsentMacIsAllowed() throws {
        try check(DER.pfx(DER.plainContent(DER.certBag()), mac: DER.macData(iterations: nil)))
        try check(DER.pfx(DER.plainContent(DER.certBag()), mac: nil))
    }

    @Test
    func theMacCountIsCapped() {
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.plainContent(DER.certBag()), mac: DER.macData(iterations: cap + 1)))
        }
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.plainContent(DER.certBag()), mac: DER.macData(iterations: 50_000_000)))
        }
    }

    @Test(arguments: [DER.pkcs12PBE(cap + 1), DER.pbes2(cap + 1)])
    func theEncryptedDataCountIsCapped(algorithm: [UInt8]) {
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.encryptedContent(algorithm)))
        }
    }

    @Test(arguments: [DER.pkcs12PBE(cap + 1), DER.pbes2(cap + 1)])
    func aShroudedKeyBagCountIsCapped(algorithm: [UInt8]) {
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.plainContent(DER.certBag(), DER.shroudedKeyBag(algorithm))))
        }
        // Also inside a nested safe-contents bag.
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.plainContent(DER.safeContentsBag(DER.shroudedKeyBag(algorithm)))))
        }
    }

    /// PBMAC1 (RFC 9579) keeps its real count inside the digest parameters
    /// and ignores the outer one, so it is refused, as is any digest outside
    /// SHA-1 and the SHA-2 family.
    @Test
    func aMacDigestOutsideTheAllowListIsUnsupported() throws {
        let pbmac1Parameters = DER.sequence(
            DER.sequence(DER.oid(DER.pkcs + [0x05, 0x0C]), DER.sequence(DER.salt, DER.integer(5_000_000))),
            DER.sequence(DER.oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09]), [0x05, 0x00])
        )
        func mac(_ algorithm: [UInt8]) -> [UInt8] {
            DER.sequence(DER.sequence(algorithm, DER.octets(Array(repeating: 3, count: 32))), DER.salt, DER.integer(1))
        }
        let pbmac1 = DER.sequence(DER.oid(DER.pkcs + [0x05, 0x0E]), pbmac1Parameters)
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(DER.plainContent(DER.certBag()), mac: mac(pbmac1)))
        }
        let md5 = DER.sequence(DER.oid([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05]), [0x05, 0x00])
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(DER.plainContent(DER.certBag()), mac: mac(md5)))
        }
        let sha256 = DER.sequence(DER.oid([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]), [0x05, 0x00])
        try check(DER.pfx(DER.plainContent(DER.certBag()), mac: mac(sha256)))
        let sha512NoParameters = DER.sequence(DER.oid([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]))
        try check(DER.pfx(DER.plainContent(DER.certBag()), mac: mac(sha512NoParameters)))
    }

    /// At most four password-protected items, counted across EncryptedData
    /// contents, plain SafeContents and nested safe-contents bags.
    @Test
    func theNumberOfProtectedItemsIsCapped() throws {
        let key = DER.shroudedKeyBag(DER.pbes2(2_048))
        let encrypted = DER.encryptedContent(DER.pkcs12PBE(2_048))
        try check(DER.pfx(encrypted, DER.plainContent(key, DER.safeContentsBag(key)), encrypted))
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(encrypted, DER.plainContent(key, DER.safeContentsBag(key)), encrypted, DER.plainContent(key)))
        }
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(DER.plainContent(key, key, DER.safeContentsBag(key, DER.safeContentsBag(key, key)))))
        }
    }

    @Test
    func aCountWiderThanEightBytesIsTooHigh() {
        let wide = DER.sequence(DER.oid(DER.pkcs + [0x0C, 0x01, 0x03]), DER.sequence(DER.salt, DER.tlv(0x02, [0x01] + Array(repeating: 0, count: 8))))
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try check(DER.pfx(DER.encryptedContent(wide)))
        }
    }

    @Test(arguments: [
        // Negative, zero and non-minimal counts.
        DER.tlv(0x02, [0xFF]),
        DER.tlv(0x02, [0x00]),
        DER.tlv(0x02, [0x00, 0x01]),
        // Not an INTEGER.
        DER.octets([0x01]),
    ])
    func anUnreadableCountIsRefused(count: [UInt8]) {
        #expect(throws: ClientIdentityError.notPKCS12) {
            try check(DER.pfx(DER.plainContent(DER.certBag()), mac: DER.sequence(
                DER.sequence(DER.sequence(DER.oid([0x2B, 0x0E, 0x03, 0x02, 0x1A]), [0x05, 0x00]), DER.octets([3])),
                DER.salt,
                count
            )))
        }
    }

    @Test
    func protectionWhoseWorkCannotBeReadIsUnsupported() {
        let scrypt = [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x04, 0x0B] as [UInt8]
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(DER.plainContent(DER.shroudedKeyBag(DER.pbes2(2_048, kdf: scrypt)))))
        }
        let unknownScheme = DER.sequence(DER.oid(DER.pkcs + [0x05, 0x63]), DER.sequence(DER.salt, DER.integer(1)))
        #expect(throws: ClientIdentityError.unsupportedProtection) {
            try check(DER.pfx(DER.encryptedContent(unknownScheme)))
        }
        let signed = DER.sequence(DER.integer(3), DER.sequence(DER.signedDataType, DER.explicitZero(DER.sequence())))
        #expect(throws: ClientIdentityError.unsupportedProtection) { try check(Data(signed)) }
        let enveloped = DER.sequence(DER.oid(DER.pkcs + [0x07, 0x03]), DER.explicitZero(DER.sequence()))
        #expect(throws: ClientIdentityError.unsupportedProtection) { try check(DER.pfx(enveloped)) }
    }

    @Test
    func malformedLengthsAndTrailingBytesAreRefused() throws {
        let valid = DER.pfx(DER.plainContent(DER.certBag()))
        #expect(throws: ClientIdentityError.notPKCS12) { try check(valid.dropLast()) }
        #expect(throws: ClientIdentityError.notPKCS12) { try check(valid + [0]) }
        #expect(throws: ClientIdentityError.notPKCS12) { try check(Data([0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF])) }
        #expect(throws: ClientIdentityError.notPKCS12) { try check(Data([0x30, 0x80])) }
        #expect(throws: ClientIdentityError.notPKCS12) { try check(Data()) }
        #expect(throws: ClientIdentityError.notPKCS12) {
            try check(Data(Array(repeating: [0x30, 0x80], count: 64).flatMap { $0 } + Array(repeating: 0, count: 128)))
        }
    }

    /// Indefinite lengths and a constructed OCTET STRING (BER) are walked, so
    /// a count behind them is still seen.
    @Test
    func berEncodingsAreWalked() throws {
        func berPFX(_ keyAlgorithm: [UInt8]) -> Data {
            let safeContents = DER.tlv(0x30, DER.shroudedKeyBag(keyAlgorithm))
            let half = safeContents.count / 2
            let split = [0x24, 0x80] + DER.octets(Array(safeContents[..<half])) + DER.octets(Array(safeContents[half...])) + [0, 0]
            let content = [0x30, 0x80] + DER.dataType + [0xA0, 0x80] + split + [0, 0, 0, 0]
            let authSafe = [0x30, 0x80] + DER.dataType + [0xA0, 0x80] + DER.octets([0x30, 0x80] + content + [0, 0]) + [0, 0, 0, 0]
            return Data([0x30, 0x80] + DER.integer(3) + authSafe + DER.macData(iterations: 1) + [0, 0])
        }
        try check(berPFX(DER.pbes2(cap)))
        #expect(throws: ClientIdentityError.iterationCountTooHigh) { try check(berPFX(DER.pbes2(cap + 1))) }
    }

    /// The bound runs before any Security call: a file declaring 50,000,000
    /// MAC iterations is refused at once rather than decoded.
    @Test(.enabled(if: PKCS12Validation.isAvailable), .timeLimit(.minutes(1)))
    func validationRefusesAnOverCapFileBeforeDecoding() throws {
        let file = DER.pfx(DER.plainContent(DER.certBag()), mac: DER.macData(iterations: 50_000_000))
        let started = Date()
        #expect(throws: ClientIdentityError.iterationCountTooHigh) {
            try PKCS12Validation.validate(SecretBytes(copying: Array(file)), passphrase: SecretBytes(copying: Array("x".utf8)))
        }
        #expect(Date().timeIntervalSince(started) < 1)
    }
}

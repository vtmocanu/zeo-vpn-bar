import Darwin

/// Bounds the key-derivation work a PKCS#12 file can demand before it reaches
/// the Security framework (A5 U-m6).
///
/// The byte cap bounds the file, not the work: a file declares its own MAC and
/// password-based-encryption iteration counts, and decoding pays each of them
/// in full whatever the passphrase. This walks the file's BER structure and
/// refuses any iteration count it can see that exceeds
/// ``maximumIterations``, and any protection whose count it cannot read:
///
/// - the MAC's `iterations` (absent means 1), with the MAC digest limited to
///   SHA-1 and the SHA-2 family, so a MAC whose real count sits elsewhere
///   (PBMAC1) is refused;
/// - the algorithm of each `EncryptedData` content in the authenticated safe;
/// - the algorithm of each shrouded key bag in a plain `SafeContents`,
///   including safe-contents bags nested in one.
///
/// Because each count is capped separately, the number of password-protected
/// items (`EncryptedData` contents plus shrouded key bags, across nesting) is
/// capped too, at ``maximumProtectedItems``; a normal export has one of each.
///
/// Recognised algorithms are the PKCS#12 and PKCS#5 v1 password-based
/// schemes, which carry `(salt, iterations)`, and PBES2 with PBKDF2. Any other
/// algorithm or MAC digest, a public-key integrity or enveloped content, more
/// protected items than the cap, a malformed length or an unparseable integer
/// is refused.
///
/// Residual: shrouded key bags inside an `EncryptedData` content are
/// encrypted, so both their iteration counts and how many there are become
/// visible only after the passphrase is applied, inside the Security
/// framework; neither is bounded here.
enum PKCS12IterationBound {
    static let maximumIterations: UInt64 = 1_000_000
    /// Password-protected items accepted in one file.
    static let maximumProtectedItems = 4
    /// Nesting of safe-contents bags followed before the file is refused.
    static let maximumSafeContentsDepth = 4
    /// Nesting of indefinite-length elements, and of constructed OCTET STRING
    /// segments, followed before the file is refused. Other structure is
    /// walked only along the fixed PKCS#12 shape.
    static let maximumElementDepth = 32

    static func check(_ bytes: UnsafeRawBufferPointer) throws {
        let pfx = try Element.read(bytes, from: 0, depth: 0)
        guard pfx.next == bytes.count, pfx.tag == Tag.sequence else { throw malformed }
        let fields = try pfx.children(bytes)
        guard fields.count == 2 || fields.count == 3,
              fields[0].tag == Tag.integer,
              fields[1].tag == Tag.sequence
        else {
            throw malformed
        }
        var protectedItems = 0
        try walkAuthenticatedSafe(bytes, contentInfo: fields[1], protectedItems: &protectedItems)
        if fields.count == 3 {
            try checkMac(bytes, macData: fields[2])
        }
    }

    // MARK: Structure

    /// Counts one password-protected item, refusing past the cap.
    private static func countProtectedItem(_ count: inout Int) throws {
        count += 1
        guard count <= maximumProtectedItems else { throw unsupported }
    }

    private static func walkAuthenticatedSafe(
        _ bytes: UnsafeRawBufferPointer,
        contentInfo: Element,
        protectedItems: inout Int
    ) throws {
        let (type, content) = try readContentInfo(bytes, contentInfo)
        guard type == OID.data, let content else { throw unsupported }
        try withOctetString(bytes, content) { inner in
            let safe = try Element.read(inner, from: 0, depth: 0)
            guard safe.next == inner.count, safe.tag == Tag.sequence else { throw malformed }
            for info in try safe.children(inner) {
                let (type, content) = try readContentInfo(inner, info)
                guard let content else { throw malformed }
                switch type {
                case OID.data:
                    try withOctetString(inner, content) { plain in
                        let contents = try Element.read(plain, from: 0, depth: 0)
                        guard contents.next == plain.count else { throw malformed }
                        try walkSafeContents(plain, contents, depth: 0, protectedItems: &protectedItems)
                    }
                case OID.encryptedData:
                    try countProtectedItem(&protectedItems)
                    try checkEncryptedData(inner, content)
                default:
                    throw unsupported
                }
            }
        }
    }

    /// `ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT ANY OPTIONAL }`
    private static func readContentInfo(
        _ bytes: UnsafeRawBufferPointer,
        _ info: Element
    ) throws -> (type: [UInt8], content: Element?) {
        guard info.tag == Tag.sequence else { throw malformed }
        let fields = try info.children(bytes)
        guard (1...2).contains(fields.count), fields[0].tag == Tag.objectIdentifier else { throw malformed }
        let type = fields[0].contentBytes(bytes)
        guard fields.count == 2 else { return (type, nil) }
        return (type, try explicitZero(bytes, fields[1]))
    }

    /// `EncryptedData ::= SEQUENCE { version, EncryptedContentInfo }`, where
    /// `EncryptedContentInfo ::= SEQUENCE { contentType, AlgorithmIdentifier, [0] IMPLICIT OPTIONAL }`.
    private static func checkEncryptedData(_ bytes: UnsafeRawBufferPointer, _ data: Element) throws {
        guard data.tag == Tag.sequence else { throw malformed }
        let fields = try data.children(bytes)
        guard fields.count >= 2, fields[0].tag == Tag.integer, fields[1].tag == Tag.sequence else { throw malformed }
        let info = try fields[1].children(bytes)
        guard info.count >= 2, info[0].tag == Tag.objectIdentifier else { throw malformed }
        try checkAlgorithm(bytes, info[1])
    }

    /// `SafeContents ::= SEQUENCE OF SafeBag`, with
    /// `SafeBag ::= SEQUENCE { bagId OID, bagValue [0] EXPLICIT ANY, bagAttributes SET OPTIONAL }`.
    private static func walkSafeContents(
        _ bytes: UnsafeRawBufferPointer,
        _ contents: Element,
        depth: Int,
        protectedItems: inout Int
    ) throws {
        guard depth <= maximumSafeContentsDepth, contents.tag == Tag.sequence else { throw malformed }
        for bag in try contents.children(bytes) {
            guard bag.tag == Tag.sequence else { throw malformed }
            let fields = try bag.children(bytes)
            guard (2...3).contains(fields.count), fields[0].tag == Tag.objectIdentifier else { throw malformed }
            let value = try explicitZero(bytes, fields[1])
            switch fields[0].contentBytes(bytes) {
            case OID.shroudedKeyBag:
                // EncryptedPrivateKeyInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
                guard value.tag == Tag.sequence else { throw malformed }
                let info = try value.children(bytes)
                guard info.count == 2 else { throw malformed }
                try countProtectedItem(&protectedItems)
                try checkAlgorithm(bytes, info[0])
            case OID.safeContentsBag:
                try walkSafeContents(bytes, value, depth: depth + 1, protectedItems: &protectedItems)
            default:
                continue
            }
        }
    }

    /// `MacData ::= SEQUENCE { DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }`,
    /// with `DigestInfo ::= SEQUENCE { AlgorithmIdentifier, digest OCTET STRING }`.
    private static func checkMac(_ bytes: UnsafeRawBufferPointer, macData: Element) throws {
        guard macData.tag == Tag.sequence else { throw malformed }
        let fields = try macData.children(bytes)
        guard (2...3).contains(fields.count),
              fields[0].tag == Tag.sequence,
              fields[1].tag == Tag.octetString || fields[1].tag == Tag.constructedOctetString
        else {
            throw malformed
        }
        let digestInfo = try fields[0].children(bytes)
        guard digestInfo.count == 2, digestInfo[0].tag == Tag.sequence else { throw malformed }
        let digestAlgorithm = try digestInfo[0].children(bytes)
        guard (1...2).contains(digestAlgorithm.count), digestAlgorithm[0].tag == Tag.objectIdentifier else {
            throw malformed
        }
        guard OID.macDigests.contains(digestAlgorithm[0].contentBytes(bytes)) else { throw unsupported }
        if fields.count == 3 {
            try checkCount(bytes, fields[2])
        }
    }

    /// `AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`
    private static func checkAlgorithm(_ bytes: UnsafeRawBufferPointer, _ algorithm: Element) throws {
        guard algorithm.tag == Tag.sequence else { throw malformed }
        let fields = try algorithm.children(bytes)
        guard fields.count == 2, fields[0].tag == Tag.objectIdentifier else { throw malformed }
        let identifier = fields[0].contentBytes(bytes)
        if OID.saltAndIterationSchemes.contains(identifier) {
            // PBEParameter / pkcs-12PbeParams ::= SEQUENCE { salt OCTET STRING, iterations INTEGER }
            guard fields[1].tag == Tag.sequence else { throw malformed }
            let parameters = try fields[1].children(bytes)
            guard parameters.count == 2 else { throw malformed }
            try checkCount(bytes, parameters[1])
        } else if identifier == OID.pbes2 {
            // PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }
            guard fields[1].tag == Tag.sequence else { throw malformed }
            let parameters = try fields[1].children(bytes)
            guard parameters.count == 2, parameters[0].tag == Tag.sequence else { throw malformed }
            let derivation = try parameters[0].children(bytes)
            guard derivation.count == 2, derivation[0].tag == Tag.objectIdentifier else { throw malformed }
            guard derivation[0].contentBytes(bytes) == OID.pbkdf2 else { throw unsupported }
            // PBKDF2-params ::= SEQUENCE { salt, iterationCount INTEGER, keyLength OPTIONAL, prf DEFAULT }
            guard derivation[1].tag == Tag.sequence else { throw malformed }
            let kdf = try derivation[1].children(bytes)
            guard kdf.count >= 2 else { throw malformed }
            try checkCount(bytes, kdf[1])
        } else {
            throw unsupported
        }
    }

    /// Refuses a count above the cap. A count must be a positive INTEGER in
    /// minimal form; anything else is refused as malformed.
    private static func checkCount(_ bytes: UnsafeRawBufferPointer, _ element: Element) throws {
        guard element.tag == Tag.integer else { throw malformed }
        let content = element.contentBytes(bytes)
        guard let first = content.first, first & 0x80 == 0 else { throw malformed }
        if content.count > 1, first == 0, content[1] & 0x80 == 0 { throw malformed }
        let magnitude = content.drop { $0 == 0 }
        guard magnitude.count <= 8 else { throw ClientIdentityError.iterationCountTooHigh }
        let value = magnitude.reduce(UInt64(0)) { $0 << 8 | UInt64($1) }
        guard value >= 1 else { throw malformed }
        guard value <= maximumIterations else { throw ClientIdentityError.iterationCountTooHigh }
    }

    /// The single element inside a `[0]` EXPLICIT wrapper.
    private static func explicitZero(_ bytes: UnsafeRawBufferPointer, _ wrapper: Element) throws -> Element {
        guard wrapper.tag == Tag.contextZero else { throw malformed }
        let inner = try wrapper.children(bytes)
        guard inner.count == 1 else { throw malformed }
        return inner[0]
    }

    /// Runs `body` over an OCTET STRING's value. A constructed (BER) string's
    /// segments are joined into a buffer that is wiped before it is freed.
    private static func withOctetString(
        _ bytes: UnsafeRawBufferPointer,
        _ element: Element,
        _ body: (UnsafeRawBufferPointer) throws -> Void
    ) throws {
        switch element.tag {
        case Tag.octetString:
            try body(UnsafeRawBufferPointer(rebasing: bytes[element.content]))
        case Tag.constructedOctetString:
            var segments: [Range<Int>] = []
            try collectSegments(bytes, element, depth: 0, into: &segments)
            let total = segments.reduce(0) { $0 + $1.count }
            let joined = UnsafeMutableRawBufferPointer.allocate(byteCount: max(total, 1), alignment: 1)
            defer {
                _ = memset_s(joined.baseAddress, joined.count, 0, joined.count)
                joined.deallocate()
            }
            var offset = 0
            for segment in segments {
                UnsafeMutableRawBufferPointer(rebasing: joined[offset..<(offset + segment.count)])
                    .copyMemory(from: UnsafeRawBufferPointer(rebasing: bytes[segment]))
                offset += segment.count
            }
            try body(UnsafeRawBufferPointer(rebasing: joined[0..<total]))
        default:
            throw malformed
        }
    }

    private static func collectSegments(
        _ bytes: UnsafeRawBufferPointer,
        _ element: Element,
        depth: Int,
        into segments: inout [Range<Int>]
    ) throws {
        guard depth <= maximumElementDepth else { throw malformed }
        for child in try element.children(bytes) {
            switch child.tag {
            case Tag.octetString: segments.append(child.content)
            case Tag.constructedOctetString: try collectSegments(bytes, child, depth: depth + 1, into: &segments)
            default: throw malformed
            }
        }
    }

    private static var malformed: ClientIdentityError { .notPKCS12 }
    private static var unsupported: ClientIdentityError { .unsupportedProtection }

    // MARK: BER elements

    private enum Tag {
        static let integer: UInt8 = 0x02
        static let octetString: UInt8 = 0x04
        static let constructedOctetString: UInt8 = 0x24
        static let objectIdentifier: UInt8 = 0x06
        static let sequence: UInt8 = 0x30
        static let contextZero: UInt8 = 0xA0
    }

    /// One BER element: a single-byte tag, then a definite length (at most
    /// four length bytes) or, for a constructed element, an indefinite length
    /// closed by an end-of-contents marker.
    private struct Element {
        let tag: UInt8
        /// The value's byte range, excluding any end-of-contents marker.
        let content: Range<Int>
        /// The index just past the element.
        let next: Int

        static func read(_ bytes: UnsafeRawBufferPointer, from start: Int, depth: Int) throws -> Element {
            try read(bytes, from: start, limit: bytes.count, depth: depth)
        }

        static func read(_ bytes: UnsafeRawBufferPointer, from start: Int, limit: Int, depth: Int) throws -> Element {
            guard depth <= maximumElementDepth, start + 2 <= limit else { throw malformed }
            let tag = bytes[start]
            // High-tag-number form is not used by PKCS#12.
            guard tag & 0x1F != 0x1F else { throw malformed }
            let lengthByte = bytes[start + 1]
            var index = start + 2
            if lengthByte == 0x80 {
                guard tag & 0x20 != 0 else { throw malformed }
                let contentStart = index
                while true {
                    guard index + 2 <= limit else { throw malformed }
                    if bytes[index] == 0, bytes[index + 1] == 0 {
                        return Element(tag: tag, content: contentStart..<index, next: index + 2)
                    }
                    index = try read(bytes, from: index, limit: limit, depth: depth + 1).next
                }
            }
            var length = 0
            if lengthByte & 0x80 == 0 {
                length = Int(lengthByte)
            } else {
                let count = Int(lengthByte & 0x7F)
                guard (1...4).contains(count), index + count <= limit else { throw malformed }
                for _ in 0..<count {
                    length = length << 8 | Int(bytes[index])
                    index += 1
                }
            }
            guard length <= limit - index else { throw malformed }
            return Element(tag: tag, content: index..<(index + length), next: index + length)
        }

        func children(_ bytes: UnsafeRawBufferPointer) throws -> [Element] {
            guard tag & 0x20 != 0 else { throw malformed }
            var elements: [Element] = []
            var index = content.lowerBound
            while index < content.upperBound {
                let child = try Element.read(bytes, from: index, limit: content.upperBound, depth: 1)
                elements.append(child)
                index = child.next
            }
            return elements
        }

        func contentBytes(_ bytes: UnsafeRawBufferPointer) -> [UInt8] {
            Array(bytes[content])
        }
    }

    // MARK: Object identifiers (DER content octets)

    private enum OID {
        private static let pkcs: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01]
        /// SHA-1 (1.3.14.3.2.26) and SHA-224, SHA-256, SHA-384, SHA-512,
        /// SHA-512/224 and SHA-512/256 (2.16.840.1.101.3.4.2.1-6).
        static let macDigests: Set<[UInt8]> = Set(
            [[0x2B, 0x0E, 0x03, 0x02, 0x1A]]
                + (1...6).map { [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, UInt8($0)] }
        )
        static let data = pkcs + [0x07, 0x01]
        static let encryptedData = pkcs + [0x07, 0x06]
        static let shroudedKeyBag = pkcs + [0x0C, 0x0A, 0x01, 0x02]
        static let safeContentsBag = pkcs + [0x0C, 0x0A, 0x01, 0x06]
        static let pbes2 = pkcs + [0x05, 0x0D]
        static let pbkdf2 = pkcs + [0x05, 0x0C]
        /// PKCS#12 PBE (1.2.840.113549.1.12.1.1-6) and PKCS#5 PBES1
        /// (1.2.840.113549.1.5.1, 3, 4, 6, 10, 11): `(salt, iterations)`.
        static let saltAndIterationSchemes: Set<[UInt8]> = Set(
            (1...6).map { pkcs + [0x0C, 0x01, UInt8($0)] }
                + [1, 3, 4, 6, 10, 11].map { pkcs + [0x05, UInt8($0)] }
        )
    }
}

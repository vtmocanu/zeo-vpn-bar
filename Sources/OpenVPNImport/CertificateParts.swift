import Foundation
import Security
import VPNCore

/// A certificate of the file, read by the system and written out again.
struct ImportedCertificate {
    let certificate: SecCertificate
    let data: Data

    init?(_ data: Data) {
        guard let certificate = SecCertificateCreateWithData(nil, data as CFData) else { return nil }
        self.certificate = certificate
        self.data = SecCertificateCopyData(certificate) as Data
    }

    var text: String {
        let body = data.base64EncodedString()
        var lines = ["-----BEGIN CERTIFICATE-----"]
        var start = body.startIndex
        while start < body.endIndex {
            let end = body.index(start, offsetBy: 64, limitedBy: body.endIndex) ?? body.endIndex
            lines.append(String(body[start..<end]))
            start = end
        }
        return (lines + ["-----END CERTIFICATE-----"]).joined(separator: "\n") + "\n"
    }

    var name: String? { SecCertificateCopySubjectSummary(certificate) as String? }

    var expires: Date? {
        let field = kSecOIDX509V1ValidityNotAfter
        guard let values = SecCertificateCopyValues(certificate, [field] as CFArray, nil) as? [CFString: Any],
              let entry = values[field] as? [CFString: Any], let seconds = entry[kSecPropertyKeyValue] as? NSNumber
        else { return nil }
        return Date(timeIntervalSinceReferenceDate: seconds.doubleValue)
    }

    var publicKey: Data? {
        SecCertificateCopyKey(certificate).flatMap { SecKeyCopyExternalRepresentation($0, nil) as Data? }
    }

    var isSelfIssued: Bool {
        guard let subject = SecCertificateCopyNormalizedSubjectSequence(certificate) as Data?,
              let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data? else { return false }
        return subject == issuer
    }

    /// Its own key made its signature. Equal names alone do not say so: after a
    /// change of its key, an authority can sign its new certificate with the
    /// old one. False for a kind of signature that is not known here.
    var isSelfSigned: Bool {
        guard isSelfIssued, let key = SecCertificateCopyKey(certificate) else { return false }
        return data.withUnsafeBytes { bytes in
            var outer = DERReader(bytes)
            guard let content = outer.next(DERReader.sequence) else { return false }
            let whole = UnsafeRawBufferPointer(rebasing: content)
            var parts = DERReader(whole)
            guard let body = parts.next(DERReader.sequence), var algorithm = parts.enter(DERReader.sequence),
                  let name = algorithm.next(DERReader.identifier), let signature = parts.next(DERReader.bits), signature.first == 0,
                  let method = Self.signatures.first(where: { name.elementsEqual($0.name) })?.method else { return false }
            return SecKeyVerifySignature(
                key, method, Data(whole[..<body.endIndex]) as CFData, Data(signature.dropFirst()) as CFData, nil)
        }
    }

    private static let signatures: [(name: [UInt8], method: SecKeyAlgorithm)] = {
        let rsa: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01], curve: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04]
        return [
            (rsa + [5], .rsaSignatureMessagePKCS1v15SHA1), (rsa + [11], .rsaSignatureMessagePKCS1v15SHA256),
            (rsa + [12], .rsaSignatureMessagePKCS1v15SHA384), (rsa + [13], .rsaSignatureMessagePKCS1v15SHA512),
            (curve + [1], .ecdsaSignatureMessageX962SHA1), (curve + [3, 2], .ecdsaSignatureMessageX962SHA256),
            (curve + [3, 3], .ecdsaSignatureMessageX962SHA384), (curve + [3, 4], .ecdsaSignatureMessageX962SHA512),
        ]
    }()

    /// Why OpenSSL refuses it at its normal level: an RSA key under 2048 bits,
    /// or a signature with MD5 or SHA-1. The signature of a certificate that
    /// signed itself does not count, because nobody checks it.
    var weakness: OpenVPNRefusal.Reason? {
        if let key = SecCertificateCopyKey(certificate),
           let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
           attributes[kSecAttrKeyType] as? String == kSecAttrKeyTypeRSA as String,
           let bits = attributes[kSecAttrKeySizeInBits] as? Int, bits < 2_048 { return .certificateKeyTooShort }
        if isSelfIssued { return nil }
        return data.withUnsafeBytes { bytes in
            var outer = DERReader(bytes)
            guard var parts = outer.enter(DERReader.sequence), parts.next(DERReader.sequence) != nil,
                  var algorithm = parts.enter(DERReader.sequence), let name = algorithm.next(DERReader.identifier) else { return .invalidCertificate }
            return Self.oldSignatures.contains { name.elementsEqual($0) } ? .certificateSignatureTooOld : nil
        }
    }

    /// RSA with MD2, MD4, MD5 or SHA-1, ECDSA with SHA-1, DSA with SHA-1.
    private static let oldSignatures: [[UInt8]] = [2, 3, 4, 5].map { [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, $0] }
        + [[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01], [0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x03]]
}

/// Finds the certificate and key blocks in a part of the file. Everything
/// around them is dropped.
enum BlockScanner {
    struct Block {
        let label: String
        /// From the first line of the block to the end of the last.
        let whole: Range<Int>
        /// The lines between them.
        let body: Range<Int>
    }

    /// Nil when a block with one of the labels does not end.
    static func blocks(in bytes: UnsafeRawBufferPointer, labels: [String]) -> [Block]? {
        var found: [Block] = []
        var open: (label: String, start: Int, body: Int)?
        var position = 0
        while position < bytes.count {
            let start = position
            let end = bytes[start...].firstIndex(of: 0x0A) ?? bytes.count
            position = min(end + 1, bytes.count)
            let line = trimmed(bytes[start..<end])
            if let block = open {
                guard line.elementsEqual("-----END \(block.label)-----".utf8) else { continue }
                found.append(Block(label: block.label, whole: block.start..<end, body: block.body..<start))
                open = nil
            } else if let label = labels.first(where: { line.elementsEqual("-----BEGIN \($0)-----".utf8) }) {
                open = (label, start, position)
            }
        }
        return open == nil ? found : nil
    }

    static func trimmed(_ line: Slice<UnsafeRawBufferPointer>) -> Slice<UnsafeRawBufferPointer> {
        let isSpace = { (byte: UInt8) in byte == 0x20 || byte == 0x09 || byte == 0x0D }
        let start = line.firstIndex { !isSpace($0) } ?? line.endIndex
        let end = line.lastIndex { !isSpace($0) }.map { $0 + 1 } ?? start
        return line[start..<max(start, end)]
    }

    /// The blocks again, line by line, each line without the space around it
    /// and with one newline.
    static func copy(_ blocks: [Block], of bytes: UnsafeRawBufferPointer) throws -> SecretBytes {
        var output = try SecretBytesBuilder(capacity: blocks.reduce(0) { $0 + $1.whole.count + 2 })
        for block in blocks {
            var position = block.whole.lowerBound
            while position < block.whole.upperBound {
                let end = bytes[position..<block.whole.upperBound].firstIndex(of: 0x0A) ?? block.whole.upperBound
                try output.append(contentsOf: UnsafeRawBufferPointer(rebasing: trimmed(bytes[position..<end])))
                try output.append(0x0A)
                position = end + 1
            }
        }
        return output.finish()
    }

    /// Decodes base64 lines. Nil for any other byte, and for a text that is
    /// cut or padded in a wrong way.
    static func decode(_ body: Slice<UnsafeRawBufferPointer>) -> SecretBytes? {
        guard var output = try? SecretBytesBuilder(capacity: min(body.count, SecretBytesBuilder.maximumCapacity)) else { return nil }
        var bits: UInt32 = 0
        var count = 0
        var digits = 0, padding = 0
        for byte in body {
            let value: UInt8
            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D: continue
            case UInt8(ascii: "="): padding += 1; continue
            case UInt8(ascii: "A")...UInt8(ascii: "Z"): value = byte - UInt8(ascii: "A")
            case UInt8(ascii: "a")...UInt8(ascii: "z"): value = byte - UInt8(ascii: "a") + 26
            case UInt8(ascii: "0")...UInt8(ascii: "9"): value = byte - UInt8(ascii: "0") + 52
            case UInt8(ascii: "+"): value = 62
            case UInt8(ascii: "/"): value = 63
            default: return nil
            }
            guard padding == 0 else { return nil }
            digits += 1
            bits = bits << 6 | UInt32(value)
            count += 6
            if count >= 8 {
                count -= 8
                guard (try? output.append(UInt8(truncatingIfNeeded: bits >> UInt32(count)))) != nil else { return nil }
                bits &= (1 << UInt32(count)) - 1
            }
        }
        bits = 0
        guard padding <= 2, (digits + padding).isMultiple(of: 4) else { return nil }
        return output.finish()
    }
}

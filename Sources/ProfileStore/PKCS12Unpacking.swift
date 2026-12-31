import Foundation
import Security
import VPNCore

/// Takes the certificates and the private key out of a PKCS#12 file, as PEM
/// text: the user's certificate, the file's other certificates, the key.
///
/// The key passes through memory of the Security framework and of Foundation
/// that this code cannot wipe. The app therefore runs this only in
/// ``ClientIdentityCheckProcess``, whose memory ends with it.
enum PKCS12Unpacking {
    static func unpack(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> Data {
        guard #available(macOS 15, *) else { throw ClientIdentityError.importRequiresMacOS15 }
        let found = try PKCS12Validation.identities(contents, passphrase: passphrase)
        guard found.count == 1 else { throw ClientIdentityError.severalIdentities }
        let identity = found[0][kSecImportItemIdentity as String] as! SecIdentity
        let chain = found[0][kSecImportItemCertChain as String] as? [SecCertificate] ?? []

        var certificate: SecCertificate?
        var key: SecKey?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
              SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key
        else { throw ClientIdentityError.noIdentity }
        guard let block = block(of: key) else {
            throw ClientIdentityError.validationFailed(status: errSecUnsupportedKeyFormat)
        }
        let own = SecCertificateCopyData(certificate) as Data
        let others = chain.map { SecCertificateCopyData($0) as Data }.filter { $0 != own }
        var text = pem("CERTIFICATE", own)
        for certificate in others { text += pem("CERTIFICATE", certificate) }
        text += pem(block.label, block.content)
        return text
    }

    private static func pem(_ label: String, _ content: Data) -> Data {
        Data("-----BEGIN \(label)-----\n".utf8)
            + content.base64EncodedData(options: [.lineLength64Characters, .endLineWithLineFeed])
            + Data("\n-----END \(label)-----\n".utf8)
    }

    /// The system gives an RSA key as PKCS#1. For a curve it gives the public
    /// point and the private number side by side, which are put into the
    /// structure of SEC 1 here. Nil for any other kind of key.
    private static func block(of key: SecKey) -> (label: String, content: Data)? {
        guard let attributes = SecKeyCopyAttributes(key) as? [CFString: Any],
              let kind = attributes[kSecAttrKeyType] as? String,
              let content = SecKeyCopyExternalRepresentation(key, nil) as Data? else { return nil }
        if kind == kSecAttrKeyTypeRSA as String { return ("RSA PRIVATE KEY", content) }
        guard kind == kSecAttrKeyTypeECSECPrimeRandom as String, let key = curveKey(content) else { return nil }
        return ("EC PRIVATE KEY", key)
    }

    /// `content` is 04, X, Y and the private number, each of the curve's size.
    static func curveKey(_ content: Data) -> Data? {
        let curves: [Int: [UInt8]] = [
            32: [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07], // P-256
            48: [0x2B, 0x81, 0x04, 0x00, 0x22], // P-384
            66: [0x2B, 0x81, 0x04, 0x00, 0x23], // P-521
        ]
        let size = (content.count - 1) / 3
        guard content.count == 3 * size + 1, content.first == 0x04, let curve = curves[size] else { return nil }
        let point = content.prefix(1 + 2 * size), number = content.suffix(size)
        return element(0x30, element(0x02, Data([1])) + element(0x04, number)
            + element(0xA0, element(0x06, Data(curve))) + element(0xA1, element(0x03, Data([0]) + point)))
    }

    private static func element(_ tag: UInt8, _ content: Data) -> Data {
        let length: [UInt8] = switch content.count {
        case ..<0x80: [UInt8(content.count)]
        case ..<0x100: [0x81, UInt8(content.count)]
        default: [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]
        }
        return Data([tag] + length) + content
    }
}

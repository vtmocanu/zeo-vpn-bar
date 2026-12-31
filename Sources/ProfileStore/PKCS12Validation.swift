import Foundation
import Security
import VPNCore

/// Checks that bytes are a PKCS#12 file the passphrase opens and that it holds
/// a certificate with its private key, without importing anything into a
/// keychain. Returns the display details of that certificate, if it can.
///
/// `kSecImportToMemoryOnly` exists from macOS 15; the SDK documents that
/// without it `SecPKCS12Import` imports into the default keychain. On macOS 14
/// no Security call is made and validation is refused. Before any Security
/// call, ``PKCS12IterationBound`` refuses a file whose visible iteration counts
/// exceed its cap.
///
/// Residuals:
/// - the encrypted file bytes (`CFData`) and the passphrase (`CFString`) are
///   copied into Core Foundation memory this code cannot wipe, and the
///   Security framework may hold the decrypted key in memory this code cannot
///   wipe;
/// - a file whose EC private key carries explicit curve parameters, opened
///   with the right passphrase, makes `SecPKCS12Import` raise an Objective-C
///   exception that aborts the process (measured on macOS 26.7). The app
///   therefore runs this only in ``ClientIdentityCheckProcess``;
/// - the iteration counts and the number of shrouded key bags inside an
///   encrypted `SafeContents` are not visible before decryption, so neither
///   is bounded. The separate process has a time limit.
enum PKCS12Validation {
    static var isAvailable: Bool {
        if #available(macOS 15, *) { return true }
        return false
    }

    static func validate(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> ClientIdentityDetails? {
        guard #available(macOS 15, *) else { throw ClientIdentityError.importRequiresMacOS15 }
        let found = try identities(contents, passphrase: passphrase)
        // With several identities the app cannot say which one is used.
        guard found.count == 1, let identity = found[0][kSecImportItemIdentity as String] else { return nil }
        return details(of: identity as! SecIdentity)
    }

    /// What the file holds of certificates with their private key, at least
    /// one, each with the certificates above it.
    @available(macOS 15, *)
    static func identities(_ contents: borrowing SecretBytes, passphrase: borrowing SecretBytes) throws -> [[String: Any]] {
        try contents.withUnsafeBytes { try PKCS12IterationBound.check($0) }
        let password = try passphrase.withUnsafeBytes { bytes -> CFString in
            let text = bytes.withMemoryRebound(to: UInt8.self) { units in
                CFStringCreateWithBytes(
                    kCFAllocatorDefault,
                    units.baseAddress,
                    units.count,
                    CFStringBuiltInEncodings.UTF8.rawValue,
                    false
                )
            }
            guard let text else { throw ClientIdentityError.passphraseNotUTF8 }
            return text
        }
        let data = contents.withUnsafeBytes { bytes in
            bytes.withMemoryRebound(to: UInt8.self) { units in
                CFDataCreate(kCFAllocatorDefault, units.baseAddress, units.count)
            }
        }
        guard let data else { throw ClientIdentityError.validationFailed(status: errSecAllocate) }

        let options = [
            kSecImportExportPassphrase: password,
            kSecImportToMemoryOnly: kCFBooleanTrue as Any,
        ] as CFDictionary
        var items: CFArray?
        let status = SecPKCS12Import(data, options, &items)
        switch status {
        case errSecSuccess:
            break
        case errSecAuthFailed, errSecPkcs12VerifyFailure:
            throw ClientIdentityError.wrongPassphrase
        case errSecDecode, errSecUnknownFormat:
            throw ClientIdentityError.notPKCS12
        default:
            throw ClientIdentityError.validationFailed(status: status)
        }
        let found = ((items as? [[String: Any]]) ?? []).filter { $0[kSecImportItemIdentity as String] != nil }
        guard !found.isEmpty else { throw ClientIdentityError.noIdentity }
        return found
    }

    /// Only for display, so a value that cannot be read is missing and never
    /// an error: the file already passed validation.
    @available(macOS 15, *)
    private static func details(of identity: SecIdentity) -> ClientIdentityDetails? {
        var certificate: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate else { return nil }
        return ClientIdentityDetails(
            name: SecCertificateCopySubjectSummary(certificate) as String?,
            expires: SecCertificateCopyNotValidAfterDate(certificate) as Date?
        )
    }
}

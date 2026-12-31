/// Errors of client identity handling: the imported PKCS#12 copies and their
/// references from profiles.
///
/// Kept apart from ``ProfileStoreError`` so the exhaustive switches over that
/// type elsewhere keep compiling. Every case is secret-free: enum tags, an
/// `errno` or an `OSStatus`, never file bytes or passphrase material.
public enum ClientIdentityError: Error, Equatable, Sendable {
    /// The identity is referenced by a profile: a second profile may not
    /// reference it, and it may not be removed while referenced.
    case identityInUse
    /// Certificate import needs macOS 15 or later, where a PKCS#12 file can be
    /// validated without importing it into a keychain. Nothing was read.
    case importRequiresMacOS15
    /// No file exists at the path.
    case fileNotFound
    /// The path names a symbolic link, directory, FIFO, device or other
    /// non-regular file.
    case notRegularFile
    /// The file holds more than ``ClientIdentityContract/maximumFileBytes``.
    case fileTooLarge
    /// The file is empty.
    case fileEmpty
    /// Opening or reading the file failed; `code` is the captured `errno`.
    case readFailed(code: Int32)
    /// The passphrase exceeds ``ClientIdentityContract/maximumPassphraseBytes``.
    case passphraseTooLong
    /// The passphrase is not valid UTF-8.
    case passphraseNotUTF8
    /// The passphrase does not open the file, or the file is damaged: the
    /// Security framework reports both with one status.
    case wrongPassphrase
    /// The file is not a PKCS#12 file the system can decode.
    case notPKCS12
    /// The file opened, but holds no certificate with its private key.
    case noIdentity
    /// The file contains several certificates with their private keys, and a
    /// key was to be taken out of it.
    case severalIdentities
    /// The file declares a MAC or encryption iteration count above
    /// ``PKCS12IterationBound/maximumIterations``, which would hold
    /// validation for an unbounded time.
    case iterationCountTooHigh
    /// The file is protected in a way whose work cannot be bounded before
    /// decoding: an unrecognised encryption or key-derivation algorithm; a
    /// MAC digest other than SHA-1 or the SHA-2 family (PBMAC1 included);
    /// more than ``PKCS12IterationBound/maximumProtectedItems``
    /// password-protected items, as in a file exporting several identities;
    /// or public-key integrity or envelope protection.
    case unsupportedProtection
    /// The separate check process crashed, took too long or gave no usable
    /// answer.
    case checkDidNotFinish
    /// Validation failed with another Security framework status.
    case validationFailed(status: Int32)
}

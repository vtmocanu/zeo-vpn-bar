/// Errors of client identity handling: the imported PKCS#12 copies and their
/// references from profiles.
///
/// Kept apart from ``ProfileStoreError`` so the exhaustive switches over that
/// type elsewhere keep compiling. Every case is secret-free: enum tags and
/// status codes only, never file bytes or passphrase material.
public enum ClientIdentityError: Error, Equatable, Sendable {
    /// The identity is referenced by a profile: a second profile may not
    /// reference it, and it may not be removed while referenced.
    case identityInUse
}

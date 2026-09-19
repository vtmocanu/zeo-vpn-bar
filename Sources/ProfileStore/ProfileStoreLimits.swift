import VPNCore

/// Hard, pre-decode resource bounds for on-disk ProfileStore artifacts.
///
/// The byte caps are charged before any structural parse so a tampered or
/// truncated file cannot force a large allocation. They are derived from the
/// frozen domain caps (`VPNProfileContract.maximumProfiles`) with generous
/// slack rather than tuned to the exact worst case.
enum ProfileStoreLimits {
    /// Upper bound on the serialized profiles file, enforced before parsing.
    ///
    /// A single maximal profile (80-grapheme name, 16 endpoints of 253-byte
    /// hosts, all keys) stays under ~8 KiB, so 128 profiles fit well under this
    /// 2 MiB ceiling while still refusing an oversized tampered input.
    static let maximumProfilesFileBytes = 2 * 1024 * 1024

    /// Upper bound on the serialized cleanup-manifest file.
    static let maximumManifestFileBytes = 1 * 1024 * 1024

    /// Maximum JSON container nesting accepted before decode. The deepest
    /// legitimate structure (root object → profiles array → profile object →
    /// endpoints array → endpoint object) is five levels; this leaves head-room
    /// for future versioned shapes while bounding recursion and stack use.
    static let maximumNestingDepth = 16
}

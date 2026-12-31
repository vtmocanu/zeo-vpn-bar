import VPNCore

/// Hard, pre-decode resource bounds for on-disk ProfileStore artifacts.
///
/// The byte caps are charged before any structural parse so a tampered or
/// truncated file cannot force a large allocation. They are derived from the
/// frozen domain caps (`VPNProfileContract.maximumProfiles`) rather than tuned
/// to the exact worst case.
enum ProfileStoreLimits {
    /// Upper bound on the serialized profiles file, enforced before parsing,
    /// and before writing: a larger file could not be read again.
    ///
    /// Not every catalog fits. By the domain caps a full profile (16 endpoints
    /// and 32 names of 253 bytes, 128 routes) can take about 19 KiB, so 128 of
    /// them pass this ceiling, and what a newer version adds has no bound here.
    static let maximumProfilesFileBytes = 2 * 1024 * 1024

    /// Upper bound on the serialized cleanup-manifest file.
    static let maximumManifestFileBytes = 1 * 1024 * 1024

    /// Maximum JSON container nesting accepted before decode. The deepest
    /// legitimate structure (root object → profiles array → profile object →
    /// endpoints array → endpoint object) is five levels; this leaves head-room
    /// for future versioned shapes while bounding recursion and stack use.
    static let maximumNestingDepth = 16
}

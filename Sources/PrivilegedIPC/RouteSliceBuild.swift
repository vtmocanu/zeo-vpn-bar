#if ZEOVPN_ROUTE_SLICE
import Foundation

/// Frozen bytes identifying a route-slice executable (PRD #4 route-only
/// slice). `retain()` stores them, so they stay linked in the app and the
/// helper, which both call it at startup. The signed live verifier requires
/// them in a route-slice run and rejects them in every other build.
public enum RouteSliceBuild {
    public static let marker: StaticString = "ZEOVPN-ROUTE-SLICE-BUILD-v1"

    private final class Storage: @unchecked Sendable {
        let lock = NSLock()
        /// Written and never read.
        var marker: StaticString?
    }

    private static let storage = Storage()

    public static func retain() {
        storage.lock.withLock { storage.marker = marker }
    }
}
#endif

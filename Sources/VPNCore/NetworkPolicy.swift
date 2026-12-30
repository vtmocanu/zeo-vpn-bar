/// What the user changed about the networks a profile's gateway reports.
///
/// It only ever holds a change: a profile without one has no policy at all,
/// and its stored form is the one of a profile that never had any.
public struct NetworkPolicy: Equatable, Sendable {
    public static let schemaVersion: UInt16 = 1
    public static let maximumExcludedRoutes = 64
    public static let payloadKeys = ["routes"]
    public static let routesKeys = ["exclude"]

    public enum ValidationError: Error, Equatable, Sendable {
        case nothingChanged
        case tooManyExcludedRoutes
        case duplicateExcludedRoute
        /// See ``NetworkPolicy/canLeaveOut(_:)``.
        case unsupportedExcludedRoute
    }

    /// Ranges this profile must not carry, in address order. Leaving a range
    /// out takes it from every route of the profile, wider ones included.
    public let excludedRoutes: [IPPrefix]

    public init(excludedRoutes: [IPPrefix]) throws {
        guard !excludedRoutes.isEmpty else { throw ValidationError.nothingChanged }
        self.excludedRoutes = try Self.validated(excludedRoutes)
    }

    /// The policy that leaves out `routes`, or nil when there are none.
    public static func leavingOut(_ routes: [IPPrefix]) throws -> Self? {
        routes.isEmpty ? nil : try Self(excludedRoutes: routes)
    }

    /// Link-local, multicast and broadcast ranges. The system keeps routes to
    /// them on every interface, so no range that touches them can be proven
    /// off a tunnel. No split route ever carries them either.
    private static let systemRanges = ["169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "fe80::/10", "ff00::/8"]
        .compactMap(IPPrefix.init(rawValue:))

    /// Whether a profile may leave `route` out. A default route may not: it
    /// touches the system's ranges.
    public static func canLeaveOut(_ route: IPPrefix) -> Bool { !systemRanges.contains { $0.overlaps(route) } }

    /// IPv4 first, then by address, then the wider range first.
    public static func inAddressOrder(_ routes: [IPPrefix]) -> [IPPrefix] {
        routes
            .map { (route: $0, key: [$0.address.bitWidth] + $0.address.bytes + [$0.length]) }
            .sorted { $0.key.lexicographicallyPrecedes($1.key) }
            .map(\.route)
    }

    /// Checks a list that may be empty and puts it in address order. The
    /// helper applies the same check to the list it is sent.
    public static func validated(_ routes: [IPPrefix]) throws -> [IPPrefix] {
        guard routes.count <= maximumExcludedRoutes else { throw ValidationError.tooManyExcludedRoutes }
        guard Set(routes).count == routes.count else { throw ValidationError.duplicateExcludedRoute }
        guard routes.allSatisfy(canLeaveOut) else { throw ValidationError.unsupportedExcludedRoute }
        return inAddressOrder(routes)
    }
}

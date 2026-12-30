#if DEBUG
import PrivilegedLaneProtocol

// Present in both lane builds: the route-slice cases' signature names it;
// only the route-slice build accepts a selection.
/// Measurement 18's opt-in batches: `production-readiness:<api>[,<api>...]`
/// and measurement 18c's `invalidation-drift:<api>[,<api>...]`.
enum RouteSliceReadinessEntry {
    static let enabled = true
    static let methods: [NetworkSpikeMethod] = [.getaddrinfo, .dscacheutil, .multiResolver]

    enum Kind: String, Equatable { case readiness = "production-readiness", drift = "invalidation-drift" }
    struct Selection: Equatable {
        let kind: Kind
        let methods: [NetworkSpikeMethod]
    }

    /// `<kind>:<api>[,<api>...]`, each API at most once.
    static func parse(_ argument: String) -> Selection? {
        for kind in [Kind.readiness, .drift] {
            let prefix = kind.rawValue + ":"
            guard argument.hasPrefix(prefix) else { continue }
            var selected: [NetworkSpikeMethod] = []
            for name in argument.dropFirst(prefix.count).split(separator: ",", omittingEmptySubsequences: false) {
                guard let method = methods.first(where: { $0.rawValue == name }), !selected.contains(method) else { return nil }
                selected.append(method)
            }
            return selected.isEmpty ? nil : Selection(kind: kind, methods: selected)
        }
        return nil
    }

    static func selfTest() throws {
        guard enabled,
              parse("production-readiness:getaddrinfo") == Selection(kind: .readiness, methods: [.getaddrinfo]),
              parse("production-readiness:multiResolver,dscacheutil") == Selection(kind: .readiness, methods: [.multiResolver, .dscacheutil]),
              parse("invalidation-drift:dscacheutil,getaddrinfo") == Selection(kind: .drift, methods: [.dscacheutil, .getaddrinfo]),
              parse("production-readiness:") == nil, parse("production-readiness:getaddrinfo,") == nil,
              parse("invalidation-drift:") == nil, parse("invalidation-drift:getaddrinfo,getaddrinfo") == nil,
              parse("production-readiness:getaddrinfo,getaddrinfo") == nil, parse("production-readiness:bindBypass") == nil,
              parse("invalidation-drift:bindBypass") == nil, parse("invalidation-drift") == nil,
              parse("dns-readback-drift") == nil else { throw GuardFailure.executableUnsafe }
    }
}
#endif

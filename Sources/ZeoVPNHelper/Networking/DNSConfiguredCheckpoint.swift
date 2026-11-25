import Foundation
import VPNCore

/// Route slice, offline and unwired: the read-only checkpoint behind a
/// "DNS configured" state. It sends no lookup. It decides only whether one
/// publication's configuration is in place: the exact key and value
/// read back, the expected rendering, a tunnel route to every advertised
/// server, and every required guard. It is not a confinement claim. The
/// criterion that ends the initial-publication exception, "DNS protected"
/// and established-stream confinement stay open.
enum DNSConfiguredCheckpoint {
    /// One rendered resolver block, as parsed from the system's resolver
    /// configuration: its match domain and ordered server list.
    struct RenderedResolver: Equatable, Sendable {
        let domain: DNSDomain
        let servers: [IPAddressLiteral]
    }

    /// The route the kernel selects for one advertised server.
    enum ServerRoute: Equatable, Sendable {
        case tunnel(interfaceIndex: UInt32)
        case other
    }

    /// One publication: an attempt can replace its entry (for example on
    /// reconnect), so the fresh per-publication key is part of the identity.
    struct Publication: Hashable, Sendable {
        let attempt: AttemptID
        let key: ResolverKey
    }

    /// Every observation, each stamped with the publication it was made for.
    /// A nil observation could not be read.
    struct Evidence: Sendable {
        let publication: Publication
        let expected: ResolverEntry
        let tunnelInterfaceIndex: UInt32
        /// Each guard's exact kernel request; its observation comes from the
        /// guard matcher, which compares the reject semantics.
        let requiredGuards: [RouteRequest]

        /// The read of the publication's own key; a read of another key is not this evidence.
        let readback: (publication: Publication, value: ResolverStoreValue)?
        let rendering: (publication: Publication, resolvers: [RenderedResolver])?
        let serverRoutes: (publication: Publication, routes: [IPAddressLiteral: ServerRoute])?
        let guards: (publication: Publication, observations: [RouteRequest: ProtectionRouteObservation])?
    }

    enum Reason: Hashable, Sendable {
        case keyMissing
        /// Present with a different exact entry, or not a helper entry.
        case keyChanged
        case notRendered
        case serverRouteElsewhere
        case guardMissing
        case guardChanged
        /// Missing, mixed-publication, incomplete or ambiguous evidence.
        case unreadable
    }

    enum Result: Equatable, Sendable {
        case configured
        case notConfigured(Set<Reason>)
    }

    /// Key equality satisfies the readback check only; it confers no
    /// deletion authority.
    static func evaluate(_ e: Evidence) -> Result {
        var reasons: Set<Reason> = []

        if let readback = e.readback, readback.publication == e.publication {
            switch readback.value {
            case .entry(let present) where present == e.expected: break
            case .absent: reasons.insert(.keyMissing)
            case .entry, .unreadable: reasons.insert(.keyChanged)
            }
        } else {
            reasons.insert(.unreadable)
        }

        if let rendering = e.rendering, rendering.publication == e.publication {
            for domain in e.expected.matchDomains {
                let blocks = rendering.resolvers.filter { $0.domain == domain }
                let exact = blocks.filter { $0.servers == e.expected.servers }
                // One exact block is rendered. Several exact blocks, or an exact one beside another
                // for the same domain, cannot be attributed to this entry.
                if exact.isEmpty { reasons.insert(.notRendered) } else if blocks.count > 1 { reasons.insert(.unreadable) }
            }
        } else {
            reasons.insert(.unreadable)
        }

        // Interface index zero names no interface: the route evidence is unavailable.
        if let routes = e.serverRoutes, routes.publication == e.publication, e.tunnelInterfaceIndex != 0,
           Set(routes.routes.keys) == Set(e.expected.servers) {
            if routes.routes.values.contains(where: { $0 != .tunnel(interfaceIndex: e.tunnelInterfaceIndex) }) {
                reasons.insert(.serverRouteElsewhere)
            }
        } else {
            reasons.insert(.unreadable)
        }

        if let guards = e.guards, guards.publication == e.publication, Set(guards.observations.keys) == Set(e.requiredGuards) {
            for observation in guards.observations.values {
                switch observation {
                case .matching: break
                case .absent: reasons.insert(.guardMissing)
                case .foreign: reasons.insert(.guardChanged)
                }
            }
        } else {
            reasons.insert(.unreadable)
        }

        return reasons.isEmpty ? .configured : .notConfigured(reasons)
    }
}

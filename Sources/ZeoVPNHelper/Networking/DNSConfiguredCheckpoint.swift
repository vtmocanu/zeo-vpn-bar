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
    /// One rendered resolver block from the ordinary (not scoped-query)
    /// section of the system's resolver configuration, as parsed: its match
    /// domain, ordered servers, printed port and interface index.
    struct RenderedResolver: Equatable, Sendable {
        enum Server: Equatable, Sendable {
            case address(IPAddressLiteral)
            /// An IPv6 server with an interface zone. It never equals an
            /// expected server, which carries no zone.
            case zoned
        }

        let domain: DNSDomain
        let servers: [Server]
        /// Nil when no port is printed.
        let port: UInt16?
        /// Nil when no `if_index` is printed.
        let interfaceIndex: UInt32?

        init(domain: DNSDomain, servers: [Server], port: UInt16? = nil, interfaceIndex: UInt32? = nil) {
            self.domain = domain; self.servers = servers; self.port = port; self.interfaceIndex = interfaceIndex
        }

        /// The block an entry without a confirmed service renders: its exact
        /// ordered servers on the default port, and no interface index
        /// (configd drops the entry's interface name, so none is printed).
        func renders(_ entry: ResolverEntry) -> Bool {
            servers == entry.servers.map(Server.address) && (port == nil || port == 53) && interfaceIndex == nil
        }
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
        /// Each required guard; its observation comes from `GuardRouteMatcher`.
        let requiredGuards: [GuardRoute]

        /// The read of the publication's own key; a read of another key is not this evidence.
        let readback: (publication: Publication, value: ResolverStoreValue)?
        let rendering: (publication: Publication, resolvers: [RenderedResolver])?
        let serverRoutes: (publication: Publication, routes: [IPAddressLiteral: ServerRoute])?
        let guards: (publication: Publication, observations: [GuardRoute: ProtectionRouteObservation])?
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
                // Several blocks for one domain, exact or not, cannot be attributed to this
                // entry. A sole block is rendered only when it is exact.
                if blocks.count > 1 { reasons.insert(.unreadable) } else if blocks.first?.renders(e.expected) != true {
                    reasons.insert(.notRendered)
                }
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

extension DNSConfiguredCheckpoint.RenderedResolver {
    /// A server address as the resolver configuration printed it, already
    /// normalized by the reader: canonical text, or an IPv6 address with a zone.
    enum PrintedServer: Equatable, Sendable {
        case address(String)
        case zoned
    }

    struct UnreadableRendering: Error, Equatable {}

    /// The evidence for one parsed resolver block of the ordinary section.
    /// Nil when the block has no match domain, or one outside the
    /// checkpoint's form after folding case and dropping one root dot: such
    /// a block cannot be an expected domain. Throws when an unzoned address
    /// has no canonical literal, which makes the rendering unreadable.
    static func printed(domain: String?, servers: [PrintedServer], port: UInt16?, interfaceIndex: UInt32?) throws(UnreadableRendering) -> Self? {
        guard var text = domain?.lowercased() else { return nil }
        if text.hasSuffix(".") { text.removeLast() }
        guard let domain = DNSDomain(rawValue: text) else { return nil }
        var rendered: [Server] = []
        for server in servers {
            switch server {
            case .address(let text):
                guard let address = IPAddressLiteral(rawValue: text) else { throw UnreadableRendering() }
                rendered.append(.address(address))
            case .zoned: rendered.append(.zoned)
            }
        }
        return .init(domain: domain, servers: rendered, port: port, interfaceIndex: interfaceIndex)
    }
}

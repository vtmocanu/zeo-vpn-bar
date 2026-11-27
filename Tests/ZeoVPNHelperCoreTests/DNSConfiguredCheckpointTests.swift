import Foundation
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

/// The offline "DNS configured" checkpoint: all four observations, from the
/// same publication attempt, must hold; incomplete or ambiguous evidence is
/// unreadable. Values are synthetic documentation addresses.
struct DNSConfiguredCheckpointTests {
    private typealias Checkpoint = DNSConfiguredCheckpoint
    private let attempt = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000015")!
    private let other = AttemptID(rawValue: "0000feed-0000-4000-8000-000000000016")!
    private let key = ResolverKey(token: String(repeating: "a1", count: 16))!
    private let servers = ["198.51.100.53", "198.51.100.54"].map { IPAddressLiteral(rawValue: $0)! }
    private let domains = ["a.test", "b.test"].map { DNSDomain(rawValue: $0)! }
    private let guardA = GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.52/31")!, loopbackIndex: 1)!
    private let tunnel: UInt32 = 21

    private func expected() throws -> ResolverEntry { try ResolverEntry(servers: servers, matchDomains: domains, interfaceName: nil) }

    private func rendering(_ servers: [IPAddressLiteral]? = nil) -> [Checkpoint.RenderedResolver] {
        domains.map { .init(domain: $0, servers: (servers ?? self.servers).map(Checkpoint.RenderedResolver.Server.address)) }
    }

    private var publication: Checkpoint.Publication { .init(attempt: attempt, key: key) }

    private func evidence(readback: ResolverStoreValue? = nil, readbackFrom: Checkpoint.Publication? = nil,
                          rendered: [Checkpoint.RenderedResolver]? = nil, renderingFrom: Checkpoint.Publication? = nil,
                          routes: [IPAddressLiteral: Checkpoint.ServerRoute]? = nil, routesFrom: Checkpoint.Publication? = nil,
                          guards: [GuardRoute: ProtectionRouteObservation]? = nil, guardsFrom: Checkpoint.Publication? = nil,
                          tunnelIndex: UInt32? = nil, omit: Set<String> = []) throws -> Checkpoint.Evidence {
        let entry = try expected()
        let index = tunnelIndex ?? tunnel
        let defaultRoutes = Dictionary(uniqueKeysWithValues: servers.map { ($0, Checkpoint.ServerRoute.tunnel(interfaceIndex: index)) })
        return .init(publication: publication, expected: entry, tunnelInterfaceIndex: index, requiredGuards: [guardA],
                     readback: omit.contains("readback") ? nil : (readbackFrom ?? publication, readback ?? .entry(entry)),
                     rendering: omit.contains("rendering") ? nil : (renderingFrom ?? publication, rendered ?? rendering()),
                     serverRoutes: omit.contains("routes") ? nil : (routesFrom ?? publication, routes ?? defaultRoutes),
                     guards: omit.contains("guards") ? nil : (guardsFrom ?? publication, guards ?? [guardA: .matching]))
    }

    @Test("configured only when the key, rendering, every server route and every guard hold for this attempt")
    func configured() throws {
        #expect(Checkpoint.evaluate(try evidence()) == .configured)
        // Unrelated rendered blocks for other domains do not matter.
        let extra = rendering() + [.init(domain: DNSDomain(rawValue: "c.test")!, servers: [.address(IPAddressLiteral(rawValue: "203.0.113.1")!)])]
        #expect(Checkpoint.evaluate(try evidence(rendered: extra)) == .configured)
    }

    @Test("each failed check is reported, and several are reported together")
    func reasons() throws {
        let changed = try ResolverEntry(servers: [servers[0]], matchDomains: domains, interfaceName: nil)
        #expect(Checkpoint.evaluate(try evidence(readback: .absent)) == .notConfigured([.keyMissing]))
        #expect(Checkpoint.evaluate(try evidence(readback: .entry(changed))) == .notConfigured([.keyChanged]))
        #expect(Checkpoint.evaluate(try evidence(readback: .unreadable)) == .notConfigured([.keyChanged]))
        // A wrong server list or order, or a missing domain, is not the expected rendering.
        #expect(Checkpoint.evaluate(try evidence(rendered: rendering(servers.reversed()))) == .notConfigured([.notRendered]))
        #expect(Checkpoint.evaluate(try evidence(rendered: Array(rendering().prefix(1)))) == .notConfigured([.notRendered]))
        let elsewhere = [servers[0]: Checkpoint.ServerRoute.tunnel(interfaceIndex: tunnel), servers[1]: .other]
        #expect(Checkpoint.evaluate(try evidence(routes: elsewhere)) == .notConfigured([.serverRouteElsewhere]))
        let wrongTunnel = [servers[0]: Checkpoint.ServerRoute.tunnel(interfaceIndex: tunnel + 1), servers[1]: .tunnel(interfaceIndex: tunnel)]
        #expect(Checkpoint.evaluate(try evidence(routes: wrongTunnel)) == .notConfigured([.serverRouteElsewhere]))
        #expect(Checkpoint.evaluate(try evidence(guards: [guardA: .absent])) == .notConfigured([.guardMissing]))
        #expect(Checkpoint.evaluate(try evidence(guards: [guardA: .foreign])) == .notConfigured([.guardChanged]))
        #expect(Checkpoint.evaluate(try evidence(readback: .absent, guards: [guardA: .absent])) == .notConfigured([.keyMissing, .guardMissing]))
    }

    @Test("missing, mixed-attempt, incomplete or ambiguous evidence is unreadable")
    func unreadable() throws {
        for part in ["readback", "rendering", "routes", "guards"] {
            #expect(Checkpoint.evaluate(try evidence(omit: [part])) == .notConfigured([.unreadable]))
        }
        // Another attempt, or another publication of the same attempt (a replaced entry), is not this evidence.
        let otherAttempt = Checkpoint.Publication(attempt: other, key: key)
        let republished = Checkpoint.Publication(attempt: attempt, key: ResolverKey(token: String(repeating: "b2", count: 16))!)
        for foreign in [otherAttempt, republished] {
            #expect(Checkpoint.evaluate(try evidence(readbackFrom: foreign)) == .notConfigured([.unreadable]))
            #expect(Checkpoint.evaluate(try evidence(renderingFrom: foreign)) == .notConfigured([.unreadable]))
            #expect(Checkpoint.evaluate(try evidence(routesFrom: foreign)) == .notConfigured([.unreadable]))
            #expect(Checkpoint.evaluate(try evidence(guardsFrom: foreign)) == .notConfigured([.unreadable]))
        }
        // Interface index zero names no interface, even when every route agrees with it.
        #expect(Checkpoint.evaluate(try evidence(tunnelIndex: 0)) == .notConfigured([.unreadable]))
        // A route per server is required, and no other server may appear.
        let partial = [servers[0]: Checkpoint.ServerRoute.tunnel(interfaceIndex: tunnel)]
        #expect(Checkpoint.evaluate(try evidence(routes: partial)) == .notConfigured([.unreadable]))
        var surplus = Dictionary(uniqueKeysWithValues: servers.map { ($0, Checkpoint.ServerRoute.tunnel(interfaceIndex: tunnel)) })
        surplus[IPAddressLiteral(rawValue: "203.0.113.9")!] = .tunnel(interfaceIndex: tunnel)
        #expect(Checkpoint.evaluate(try evidence(routes: surplus)) == .notConfigured([.unreadable]))
        // Every required guard must be observed, and only those.
        #expect(Checkpoint.evaluate(try evidence(guards: [:])) == .notConfigured([.unreadable]))
        // Two blocks for one domain cannot be attributed to this entry, even when one is exact.
        let duplicate = rendering() + [.init(domain: domains[0], servers: [.address(IPAddressLiteral(rawValue: "203.0.113.1")!)])]
        #expect(Checkpoint.evaluate(try evidence(rendered: duplicate)) == .notConfigured([.unreadable]))
        #expect(Checkpoint.evaluate(try evidence(rendered: rendering() + rendering())) == .notConfigured([.unreadable]))
        // Ambiguity is decided before exactness: two inexact blocks are not "not rendered".
        let inexact = rendering(servers.reversed()) + rendering([servers[0]])
        #expect(Checkpoint.evaluate(try evidence(rendered: inexact)) == .notConfigured([.unreadable]))
    }

    @Test("a block is exact only on the default port, with no interface index and no zoned server")
    func exactness() throws {
        let addresses = servers.map(Checkpoint.RenderedResolver.Server.address)
        func only(_ first: Checkpoint.RenderedResolver) -> [Checkpoint.RenderedResolver] { [first] + Array(rendering().dropFirst()) }
        #expect(Checkpoint.evaluate(try evidence(rendered: only(.init(domain: domains[0], servers: addresses, port: 53)))) == .configured)
        let variants: [Checkpoint.RenderedResolver] = [
            .init(domain: domains[0], servers: addresses, port: 5353),
            .init(domain: domains[0], servers: addresses, interfaceIndex: tunnel),
            .init(domain: domains[0], servers: [addresses[0], .zoned]),
        ]
        for variant in variants {
            // Alone it is not the expected rendering; beside an exact block it makes the domain ambiguous.
            #expect(Checkpoint.evaluate(try evidence(rendered: only(variant))) == .notConfigured([.notRendered]))
            #expect(Checkpoint.evaluate(try evidence(rendered: rendering() + [variant])) == .notConfigured([.unreadable]))
        }
    }

    @Test("a printed block folds case and one root dot, skips a foreign or missing domain, and refuses a noncanonical address")
    func printed() throws {
        typealias Rendered = Checkpoint.RenderedResolver
        let block = try Rendered.printed(domain: "A.Test.", servers: [.address("198.51.100.53"), .zoned], port: 53, interfaceIndex: 4)
        #expect(block == .init(domain: domains[0], servers: [.address(servers[0]), .zoned], port: 53, interfaceIndex: 4))
        #expect(try Rendered.printed(domain: nil, servers: [], port: nil, interfaceIndex: nil) == nil)
        #expect(try Rendered.printed(domain: "local..", servers: [], port: nil, interfaceIndex: nil) == nil)
        #expect(try Rendered.printed(domain: "under_score.test", servers: [], port: nil, interfaceIndex: nil) == nil)
        #expect(throws: Rendered.UnreadableRendering.self) {
            try Rendered.printed(domain: "a.test", servers: [.address("2001:0db8::53")], port: nil, interfaceIndex: nil)
        }
    }
}

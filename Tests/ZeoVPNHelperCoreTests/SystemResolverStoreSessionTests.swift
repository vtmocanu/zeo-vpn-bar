#if ZEOVPN_ROUTE_SLICE
import Foundation
import Testing
import PrivilegedIPC
import VPNCore
@testable import ZeoVPNHelperCore

/// M3 D1: the production store session as the desktop user. Writes need
/// root, so these pin the unprivileged behaviour only: reads and listing
/// work, a refused write is `.unavailable` (never `.exists` or a lost
/// session), and closing is terminal. The root add, readback and removal
/// are lane cases (D3).
@Suite("Resolver store: the system session, unprivileged")
struct SystemResolverStoreSessionTests {
    private static let entry = try! ResolverEntry(
        servers: [IPAddressLiteral(rawValue: "192.0.2.53")!],
        matchDomains: [DNSDomain(rawValue: "a.test")!],
        interfaceName: nil
    )

    @Test("a fresh random key reads as absent")
    func freshKeyIsAbsent() throws {
        let session = try #require(SystemResolverStoreSession())
        defer { session.close() }
        #expect(try session.read(ResolverKey.random()) == .absent)
    }

    @Test("listing works and returns only well-formed helper keys")
    func listingReturnsHelperKeys() throws {
        let session = try #require(SystemResolverStoreSession())
        defer { session.close() }
        let keys = try session.helperKeys()
        #expect(keys.allSatisfy { ResolverKey(rawValue: $0.rawValue) == $0 })
    }

    @Test("a write refused to a non-root caller is unavailable and leaves the session usable")
    func refusedWriteIsUnavailable() throws {
        try #require(getuid() != 0, "runs as the desktop user")
        let session = try #require(SystemResolverStoreSession())
        defer { session.close() }
        let key = ResolverKey.random()
        #expect(throws: ResolverStoreError.unavailable) { try session.addTemporary(key, Self.entry) }
        #expect(try session.read(key) == .absent)
    }

    @Test("close is terminal and idempotent")
    func closeIsTerminal() throws {
        let session = try #require(SystemResolverStoreSession())
        session.close()
        session.close()
        let key = ResolverKey.random()
        #expect(throws: ResolverStoreError.closed) { try session.read(key) }
        #expect(throws: ResolverStoreError.closed) { try session.addTemporary(key, Self.entry) }
        #expect(throws: ResolverStoreError.closed) { try session.remove(key) }
        #expect(throws: ResolverStoreError.closed) { try session.helperKeys() }
    }
}
#endif

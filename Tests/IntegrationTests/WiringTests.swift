import HelperClient
import PrivilegedIPC
import Testing

/// The integration target links the client, the production router, and a real
/// lease coordinator in one process.
@Suite("Integration: wiring")
struct WiringTests {
    @Test("the client negotiates and reads health through the production router")
    func negotiatesThroughRouter() async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        let negotiated = try await client.negotiate()
        #expect(negotiated.selectedProtocolVersion == PrivilegedIPCWireContract.supportedProtocolVersions.last!)
        let health = try await client.health()
        #expect(health.mode == .active)
        #expect(health.activeLeaseCount == 0)
    }
}

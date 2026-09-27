import PrivilegedIPC
import ProfileStore
import Testing

/// Limits defined twice, once where a client identity is imported and once
/// on the `engine.start` wire, must agree: a stored identity the wire cannot
/// carry could never connect.
@Suite("Integration: shared limits")
struct SharedLimitTests {
    @Test
    func theStoredIdentityLimitsEqualTheEngineStartWireLimits() {
        #expect(ClientIdentityContract.maximumFileBytes == EngineWireLimits.pkcs12MaximumBytes)
        #expect(ClientIdentityContract.maximumPassphraseBytes == EngineWireLimits.certificatePassphraseMaximumBytes)
    }
}

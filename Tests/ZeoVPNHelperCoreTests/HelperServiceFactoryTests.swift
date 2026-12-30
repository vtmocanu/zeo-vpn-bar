import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

private func requestFrame(_ operation: PrivilegedIPCOperation, version: UInt16, _ payload: JSONValue) -> Data {
    WireEnvelopeCodec.encodeRequestFrame(
        requestID: RequestID(),
        protocolVersion: version,
        operation: operation,
        payload: payload
    )
}

private func negotiated(_ router: HelperRequestRouter) throws -> HelperRequestRouter {
    let payload = PayloadEncoders.negotiateRequestPayload(
        NegotiateRequest(supportedProtocolVersions: try SupportedProtocolVersions([1]))
    )
    _ = router.handle(requestFrame(.negotiate, version: 0, payload))
    return router
}

private func body(_ pair: (Data?, NSError?)) throws -> ResponseBody {
    try WireEnvelopeCodec.decodeResponseFrame(try #require(pair.0)).body
}

@Test
func routersShareOneCoordinatorForLeasesAndHealth() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let first = try negotiated(HelperServiceFactory.makeRouter(sharing: coordinator))
    let second = try negotiated(HelperServiceFactory.makeRouter(sharing: coordinator))

    let created = try body(first.handle(requestFrame(.leaseCreate, version: 1, createPayload(profileA, operationID(1)))))
    _ = try successResult(created)

    // A second connection sees the same lease through health.
    let health = try ResultPayloadDecoders.decodeHealth(
        try successResult(try body(second.handle(requestFrame(.health, version: 1, PayloadEncoders.healthRequestPayload()))))
    )
    #expect(health.activeLeaseCount == 1)
    #expect(health.mode == .active)

    // It cannot recover the lease while the first connection is open.
    let refused = try body(second.handle(requestFrame(.leaseRecover, version: 1, recoverPayload(profileA, operationID(1)))))
    #expect(errorCode(refused) == .internalFailure)
    #expect(sandbox.leaseDirectoryNames().count == 1)

    // Once that ended, it recovers it.
    first.connectionInvalidated()
    let recovered = try body(second.handle(requestFrame(.leaseRecover, version: 1, recoverPayload(profileA, operationID(1)))))
    #expect(try recoverOutcome(recovered) == .removed)
}

@Test
func versionSkewIsRejectedBeforeTheCoordinator() throws {
    let sandbox = try LeaseStoreSandbox()
    let coordinator = sandbox.coordinator()
    let router = try negotiated(HelperServiceFactory.makeRouter(sharing: coordinator))

    let skewed = try body(router.handle(requestFrame(.leaseCreate, version: 2, createPayload(profileA, operationID(1)))))
    #expect(errorCode(skewed) == .protocolVersionMismatch)
    #expect(sandbox.leaseDirectoryNames().isEmpty)

    let unnegotiated = HelperServiceFactory.makeRouter(sharing: coordinator)
    let early = try body(unnegotiated.handle(requestFrame(.leaseCreate, version: 1, createPayload(profileA, operationID(1)))))
    #expect(errorCode(early) == .notNegotiated)
    #expect(sandbox.leaseDirectoryNames().isEmpty)

    // Positive control at the negotiated version.
    _ = try successResult(try body(router.handle(requestFrame(.leaseCreate, version: 1, createPayload(profileA, operationID(1))))))
    #expect(sandbox.leaseDirectoryNames().count == 1)
}

@Test
func productionFactoryCoordinatorIsDegradedWithoutRoot() throws {
    try #require(geteuid() != 0)
    let coordinator = HelperServiceFactory.makeLeaseCoordinator()
    #expect(coordinator.currentHealth().mode == .quiescing)
}

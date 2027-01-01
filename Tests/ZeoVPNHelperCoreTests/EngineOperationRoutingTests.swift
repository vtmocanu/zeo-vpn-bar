import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import ZeoVPNHelperCore

// Operation-protocol skew and check order for the engine operations. Sentinel
// values only.

private let requestIDString = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
private let idString = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
private let capabilityString = String(repeating: "A", count: 43)
private let tuple = "\"attemptID\":\"\(idString)\",\"capability\":\"\(capabilityString)\",\"leaseID\":\"\(idString)\",\"profileID\":\"\(idString)\""
private let statusPayload = "{\(tuple)}"
private let internetPayload = "{\(tuple),\"action\":\"on\",\"number\":1,\"preparation\":0,\"testAddress\":null}"
private let startPayload = "{\(tuple),\"certificatePassphrase\":null,\"connectURL\":\"https://vpn.example.com\",\"cookie\":\"sentinel-cookie\",\"gatewayAddress\":\"203.0.113.1\",\"pkcs12Chunks\":null,\"protocol\":\"globalProtect\",\"serverPin\":\"pin-sha256:\(String(repeating: "A", count: 43))=\"}"

private func raw(_ operation: String, _ payload: String, version: UInt16) -> Data {
    Data("{\"operation\":\"\(operation)\",\"payload\":\(payload),\"protocolVersion\":\(version),\"requestID\":\"\(requestIDString)\",\"wireEnvelopeVersion\":1}".utf8)
}

private func negotiated(_ versions: [UInt16]) throws -> HelperRequestRouter {
    let router = HelperRequestRouter()
    let list = versions.map(String.init).joined(separator: ",")
    let reply = try decode(router.handle(raw("negotiate", "{\"supportedProtocolVersions\":[\(list)]}", version: 0)))
    guard case .success = reply.body else {
        Issue.record("negotiation failed")
        return router
    }
    return router
}

private func responseData(_ pair: (Data?, NSError?)) throws -> Data {
    #expect(pair.1 == nil)
    return try #require(pair.0)
}

private func decode(_ pair: (Data?, NSError?)) throws -> DecodedResponseFrame {
    try WireEnvelopeCodec.decodeResponseFrame(try responseData(pair))
}

private func expect(
    _ frame: DecodedResponseFrame,
    operation: PrivilegedIPCOperation,
    version: UInt16,
    code: PrivilegedIPCErrorCode,
    sourceLocation: SourceLocation = #_sourceLocation
) {
    #expect(frame.operation == operation, sourceLocation: sourceLocation)
    #expect(frame.protocolVersion == version, sourceLocation: sourceLocation)
    guard case .failure(let payload) = frame.body else {
        Issue.record("expected \(code)", sourceLocation: sourceLocation)
        return
    }
    #expect(payload.code == code, sourceLocation: sourceLocation)
}

@Suite("Helper: engine operation skew and check order")
struct EngineOperationRoutingTests {
    @Test
    func aVersionOneSessionAnswersEveryEngineOperationAsUnknown() throws {
        let router = try negotiated([1])
        let unknown = try responseData(router.handle(raw("bogus", "{}", version: 1)))
        for (operation, payload) in [
            ("engine.start", startPayload),
            ("engine.start", "{}"),
            ("engine.status", statusPayload),
            ("engine.stop", statusPayload),
            ("engine.reconnect", statusPayload),
            ("engine.internet", internetPayload),
        ] {
            let reply = try responseData(router.handle(raw(operation, payload, version: 1)))
            expect(try WireEnvelopeCodec.decodeResponseFrame(reply), operation: .error, version: 1, code: .unknownOperation)
            #expect(reply == unknown, "\(operation) differs from a v1 helper's unknown-token answer")
        }
    }

    /// A router built without an engine supervisor answers every decoded
    /// engine operation with `internalFailure`.
    @Test
    func aVersionTwoSessionWithoutASupervisorRefusesEngineOperations() throws {
        let router = try negotiated([1, 2])
        expect(try decode(router.handle(raw("engine.status", statusPayload, version: 2))), operation: .engineStatus, version: 2, code: .internalFailure)
        expect(try decode(router.handle(raw("engine.stop", statusPayload, version: 2))), operation: .engineStop, version: 2, code: .internalFailure)
        expect(try decode(router.handle(raw("engine.start", startPayload, version: 2))), operation: .engineStart, version: 2, code: .internalFailure)
        // engine.reconnect came with the route slice: v2 does not have it.
        expect(try decode(router.handle(raw("engine.reconnect", statusPayload, version: 2))), operation: .error, version: 2, code: .unknownOperation)
        expect(try decode(router.handle(raw("engine.internet", internetPayload, version: 2))), operation: .error, version: 2, code: .unknownOperation)
        // The frame version is checked before the operation's version gate.
        expect(try decode(router.handle(raw("engine.status", statusPayload, version: 1))), operation: .engineStatus, version: 2, code: .protocolVersionMismatch)
    }

    /// With a coordinator behind the router, engine operations still never
    /// reach the lease coordinator.
    @Test
    func engineOperationsNeverReachTheLeaseCoordinator() throws {
        let coordinator = CountingCoordinator()
        let router = HelperRequestRouter(coordinator: coordinator)
        let list = "{\"supportedProtocolVersions\":[1,2]}"
        _ = try decode(router.handle(raw("negotiate", list, version: 0)))
        expect(try decode(router.handle(raw("engine.status", statusPayload, version: 2))), operation: .engineStatus, version: 2, code: .internalFailure)
        expect(try decode(router.handle(raw("engine.stop", statusPayload, version: 2))), operation: .engineStop, version: 2, code: .internalFailure)
        expect(try decode(router.handle(raw("engine.start", startPayload, version: 2))), operation: .engineStart, version: 2, code: .internalFailure)
        #expect(coordinator.calls == 0)
    }

    @Test
    func anUnnegotiatedEngineOperationIsNotNegotiated() throws {
        let router = HelperRequestRouter()
        expect(try decode(router.handle(raw("engine.status", statusPayload, version: 2))), operation: .engineStatus, version: 0, code: .notNegotiated)
        expect(try decode(router.handle(raw("engine.start", startPayload, version: 2))), operation: .engineStart, version: 0, code: .notNegotiated)
    }

    @Test
    func aSecretKeyNeverChangesWhichCheckFiresFirst() throws {
        // Unknown operation: answered before any negotiation check, with or without the key.
        let fresh = HelperRequestRouter()
        #expect(try responseData(fresh.handle(raw("bogus", "{\"cookie\":\"x\"}", version: 0)))
            == responseData(fresh.handle(raw("bogus", "{}", version: 0))))

        // Negotiate: the version-0 check fires first; after it the refused
        // code sits where any other bad payload's code would.
        let router = HelperRequestRouter()
        let negotiateCookie = "{\"cookie\":\"x\",\"supportedProtocolVersions\":[1]}"
        let negotiateOther = "{\"other\":\"x\",\"supportedProtocolVersions\":[1]}"
        #expect(try responseData(router.handle(raw("negotiate", negotiateCookie, version: 1)))
            == responseData(router.handle(raw("negotiate", negotiateOther, version: 1))))
        let refused = try responseData(router.handle(raw("negotiate", negotiateCookie, version: 0)))
        expect(try WireEnvelopeCodec.decodeResponseFrame(refused), operation: .negotiate, version: 0, code: .invalidRequest)
        #expect(refused == (try responseData(router.handle(raw("negotiate", negotiateOther, version: 0)))))

        // Health: not negotiated, then the refused code.
        #expect(try responseData(router.handle(raw("health", "{\"cookie\":\"x\"}", version: 1)))
            == responseData(router.handle(raw("health", "{}", version: 1))))
        let session = try negotiated([1, 2])
        let healthCookie = try responseData(session.handle(raw("health", "{\"cookie\":\"x\"}", version: 2)))
        expect(try WireEnvelopeCodec.decodeResponseFrame(healthCookie), operation: .health, version: 2, code: .invalidRequest)
        #expect(healthCookie == (try responseData(session.handle(raw("health", "{\"other\":\"x\"}", version: 2)))))

        // A lease operation with a secret key: gated like any other, then refused.
        expect(try decode(session.handle(raw("lease.query", "{\"cookie\":\"x\"}", version: 2))), operation: .leaseQuery, version: 2, code: .invalidRequest)
        expect(try decode(session.handle(raw("lease.query", "{\"cookie\":\"x\"}", version: 1))), operation: .leaseQuery, version: 2, code: .protocolVersionMismatch)
    }
}

/// A coordinator seam that only counts calls.
private final class CountingCoordinator: PrivilegedOperationCoordinating, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var calls: Int { lock.withLock { count } }

    func handle(
        operation: PrivilegedIPCOperation,
        payload: JSONValue,
        requestID: RequestID,
        negotiatedVersion: UInt16,
        connection: EngineConnectionToken
    ) -> ResponseBody {
        lock.withLock { count += 1 }
        return .success(.object([:]))
    }

    func connectionEnded(_ connection: EngineConnectionToken) {}
}

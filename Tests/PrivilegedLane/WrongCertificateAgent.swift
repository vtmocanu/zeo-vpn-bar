#if DEBUG
import Darwin
import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedLaneProtocol
import VPNCore
import VPNRuntime

/// Targeted engine-descriptor attempt. Authentication is deliberately
/// bypassed; the normal certificate journey verifies the full runtime graph.
func runWrongCertificateAgent(
    setup: AuthAgentSetup, client: PrivilegedHelperClient,
    transport: LaneAgentTransport, cancellation: LaneCancellation
) async throws {
    guard let file = setup.identityFile, setup.certificateMode == .wrongPassphrase,
          let pin = ServerPin(rawValue: setup.pin), let address = IPAddressLiteral(rawValue: setup.host),
          let url = EngineConnectURL(rawValue: "https://\(setup.host):\(setup.port)/") else { throw LaneMessageError.malformedHeader }
    let profile = ProfileID(rawValue: "00000000-0000-4000-8000-000000000009")!
    let operation = OperationID()
    func copy(_ capability: borrowing LeaseCapability) throws -> LeaseCapability {
        var bytes = capability.withUnsafeBytes { Array($0) }
        defer { bytes.withUnsafeMutableBytes { _ = memset_s($0.baseAddress!, $0.count, 0, $0.count) } }
        return try LeaseCapability(copying: bytes)
    }
    func attempt(lease: LeaseID, capability: borrowing LeaseCapability) async throws {
        let handle = EngineLeaseHandle(profileID: profile, leaseID: lease, attemptID: AttemptID(),
            capability: try copy(capability), service: client)
        let encrypted = try Data(contentsOf: URL(fileURLWithPath: file))
        let identity = try EngineClientIdentity(passphrase: SecretBytes(copying: Array("wrong-fixture-passphrase".utf8)),
            pkcs12: SecretBytes(copying: Array(encrypted)))
        let parameters = try EngineStartParameters(engineProtocol: .anyConnect, connectURL: url, gatewayAddress: address,
            serverPin: pin, cookie: SecretBytes(copying: Array("fixture-cookie".utf8)), clientIdentity: identity)
        guard case .success = await handle.start(parameters) else { throw LaneMessageError.ioFailure }
        let deadline = ContinuousClock.now.advanced(by: .seconds(120))
        while !cancellation.isRequested && ContinuousClock.now < deadline {
            guard case .success(let status) = await handle.status() else { throw LaneMessageError.ioFailure }
            if status.engineState == .exited {
                guard let reason = status.exitReason else { throw LaneMessageError.ioFailure }
                let removal = try await client.removeLease(profileID: profile, leaseID: lease, capability: capability)
                guard removal.outcome == .removed else { throw LaneMessageError.ioFailure }
                try transport.certificateOutcome(reason)
                try transport.progress(.certificateRejected)
                return
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        throw LaneMessageError.ioFailure
    }
    do {
        let created = try await client.createLease(profileID: profile, operationID: operation)
        switch consume created {
        case .created(let lease, let capability): try await attempt(lease: lease, capability: capability)
        case .alreadyCreated: throw LaneMessageError.ioFailure
        }
    } catch {
        _ = try? await client.recoverLease(profileID: profile, operationID: operation)
        try? transport.progress(.failed)
        throw error
    }
}
#endif

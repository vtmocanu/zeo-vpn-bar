import CredentialStore
import CredentialStoreTestSupport
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
@testable import VPNRuntime

/// Records the lease tuple of every engine call; never sees a capability byte
/// beyond its length.
private final class RecordingEngineService: HelperEngineService, @unchecked Sendable {
    struct Call: Equatable {
        let operation: PrivilegedIPCOperation
        let profileID: ProfileID
        let leaseID: LeaseID
        let attemptID: AttemptID
        let capabilityMatches: Bool
    }

    private let lock = NSLock()
    private var log: [Call] = []
    private var switches: [[Bool]] = []
    private let capability: [UInt8]

    init(capability: [UInt8]) {
        self.capability = capability
    }

    var calls: [Call] { lock.withLock { log } }
    /// Names and routes of the gateway, of each OpenVPN start.
    var gatewaySwitches: [[Bool]] { lock.withLock { switches } }

    private func record(_ call: Call) {
        lock.withLock { log.append(call) }
    }

    func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        let matches = request.withCapabilityBytes { $0.elementsEqual(capability) }
        record(Call(operation: .engineStart, profileID: request.profileID, leaseID: request.leaseID, attemptID: request.attemptID, capabilityMatches: matches))
        return .success(try! EngineStartResult(engineState: .starting))
    }

    func engineStartOpenVPN(
        _ request: consuming EngineStartOpenVPNRequest, channel: FileHandle
    ) async -> EngineCallOutcome<EngineStartOpenVPNResult> {
        let matches = request.withCapabilityBytes { $0.elementsEqual(capability) }
        record(Call(operation: .engineStartOpenVPN, profileID: request.profileID, leaseID: request.leaseID, attemptID: request.attemptID, capabilityMatches: matches))
        let used = [request.usesGatewayNames, request.usesGatewayRoutes]
        lock.withLock { switches.append(used) }
        return .success(try! EngineStartOpenVPNResult(engineState: .starting, number: [UInt8](repeating: 1, count: 32)))
    }

    func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        let matches = request.withCapabilityBytes { $0.elementsEqual(capability) }
        record(Call(operation: .engineStatus, profileID: request.profileID, leaseID: request.leaseID, attemptID: request.attemptID, capabilityMatches: matches))
        return .failed(.protocolError(.internalFailure))
    }

    func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        let matches = request.withCapabilityBytes { $0.elementsEqual(capability) }
        record(Call(operation: .engineStop, profileID: request.profileID, leaseID: request.leaseID, attemptID: request.attemptID, capabilityMatches: matches))
        return .success(try! EngineStopResult(engineState: .stopping))
    }
}

private func parameters() throws -> EngineStartParameters {
    try EngineStartParameters(
        engineProtocol: .globalProtect,
        connectURL: #require(EngineConnectURL(rawValue: "https://vpn.example.com")),
        gatewayAddress: #require(IPAddressLiteral(rawValue: "203.0.113.1")),
        serverPin: #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")),
        cookie: SecretBytes(copying: Array("sentinel-cookie".utf8)),
        clientIdentity: nil
    )
}

private func openVPNParameters(address: String = "203.0.113.1") throws -> OpenVPNStartParameters {
    return try OpenVPNStartParameters(
        server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .udp,
        gatewayAddress: #require(IPAddressLiteral(rawValue: address)), trustDigest: #require(OpenVPNTrustDigest(rawValue: OpenVPNTrustDigest.prefix + String(repeating: "0a", count: 32))))
}

@Suite("Runtime: engine lease handle", .timeLimit(.minutes(1)))
struct EngineLeaseHandleTests {
    private let bytes = [UInt8](repeating: 0xA7, count: LeaseCapability.byteCount)

    @Test
    func callsBeforeRevocationCarryTheLeaseTupleAndItsOwnAttempt() async throws {
        let service = RecordingEngineService(capability: bytes)
        let profileID = ProfileID()
        let leaseID = LeaseID()
        let attemptID = AttemptID()
        let handle = EngineLeaseHandle(
            profileID: profileID, leaseID: leaseID, attemptID: attemptID,
            capability: try LeaseCapability(copying: bytes), service: service
        )
        guard case .success(let started) = await handle.start(try parameters()) else {
            Issue.record("start did not reach the service")
            return
        }
        #expect(started.engineState == .starting)
        guard case .failed(.protocolError(.internalFailure)) = await handle.status() else {
            Issue.record("status did not reach the service")
            return
        }
        guard case .success = await handle.stop() else {
            Issue.record("stop did not reach the service")
            return
        }
        #expect(service.calls == [.engineStart, .engineStatus, .engineStop].map {
            RecordingEngineService.Call(operation: $0, profileID: profileID, leaseID: leaseID, attemptID: attemptID, capabilityMatches: true)
        })
        #expect(!handle.isRevoked)
    }

    @Test
    func anOpenVPNStartCarriesTheLeaseTupleUntilTheLeaseIsReleased() async throws {
        let service = RecordingEngineService(capability: bytes)
        let handle = EngineLeaseHandle(
            profileID: ProfileID(), leaseID: LeaseID(), attemptID: AttemptID(),
            capability: try LeaseCapability(copying: bytes), service: service)
        guard case .success = await handle.startOpenVPN(try openVPNParameters(), channel: .nullDevice) else {
            Issue.record("start did not reach the service")
            return
        }
        // The runner takes IPv4 only, so nothing is sent.
        guard case .failed(.protocolError(.invalidArgument)) = await handle.startOpenVPN(
            try openVPNParameters(address: "2001:db8::1"), channel: .nullDevice) else {
            Issue.record("an IPv6 gateway was sent")
            return
        }
        _ = handle.revoke()
        guard case .leaseReleased = await handle.startOpenVPN(try openVPNParameters(), channel: .nullDevice) else {
            Issue.record("start after revoke")
            return
        }
        #expect(service.calls == [.init(
            operation: .engineStartOpenVPN, profileID: handle.profileID, leaseID: handle.leaseID, attemptID: handle.attemptID,
            capabilityMatches: true)])
    }

    @Test("an OpenVPN start says which of the server's names and routes the user wants, and both without a policy")
    func anOpenVPNStartCarriesTheGatewaySwitches() async throws {
        let service = RecordingEngineService(capability: bytes)
        let handle = EngineLeaseHandle(
            profileID: ProfileID(), leaseID: LeaseID(), attemptID: AttemptID(), capability: try LeaseCapability(copying: bytes), service: service)
        var parameters = try openVPNParameters()
        _ = await handle.startOpenVPN(parameters, channel: .nullDevice)
        parameters.policy = try NetworkPolicy(excludedRoutes: [], usesGatewayRoutes: false)
        _ = await handle.startOpenVPN(parameters, channel: .nullDevice)
        parameters.policy = try NetworkPolicy(excludedRoutes: [], usesGatewayNames: false)
        _ = await handle.startOpenVPN(parameters, channel: .nullDevice)
        #expect(service.gatewaySwitches == [[true, true], [true, false], [false, true]])
    }

    @Test
    func theNextStartHasAnAttemptOfItsOwn() async throws {
        let service = RecordingEngineService(capability: bytes), first = AttemptID()
        let handle = EngineLeaseHandle(
            profileID: ProfileID(), leaseID: LeaseID(), attemptID: first, capability: try LeaseCapability(copying: bytes), service: service)
        _ = await handle.startOpenVPN(try openVPNParameters(), channel: .nullDevice)
        let next = handle.forNextStart(), second = next.attemptID
        _ = await next.startOpenVPN(try openVPNParameters(), channel: .nullDevice)
        // Late calls for the first engine never mean the second.
        _ = await handle.stop()
        _ = await handle.status()
        _ = await next.stop()
        #expect(first != second && next.leaseID == handle.leaseID && next.profileID == handle.profileID)
        #expect(service.calls.map(\.attemptID) == [first, second, first, first, second])
        #expect(service.calls.allSatisfy { $0.capabilityMatches })
        // The runtime holds the first handle, and releases the lease with it.
        _ = handle.revoke()
        guard case .leaseReleased = await next.status() else { Issue.record("the next handle outlived the lease"); return }
    }

    @Test
    func afterRevocationEveryCallIsLeaseReleasedWithoutIO() async throws {
        let service = RecordingEngineService(capability: bytes)
        let handle = EngineLeaseHandle(
            profileID: ProfileID(), leaseID: LeaseID(), attemptID: AttemptID(),
            capability: try LeaseCapability(copying: bytes), service: service
        )
        let revoked = handle.revoke()
        #expect(revoked?.withUnsafeBytes { Array($0) } == bytes)
        #expect(handle.isRevoked)
        guard case .leaseReleased = await handle.start(try parameters()) else {
            Issue.record("start after revoke")
            return
        }
        guard case .leaseReleased = await handle.status() else {
            Issue.record("status after revoke")
            return
        }
        guard case .leaseReleased = await handle.stop() else {
            Issue.record("stop after revoke")
            return
        }
        #expect(service.calls.isEmpty)
        let second = handle.revoke()
        let secondIsEmpty: Bool
        switch consume second {
        case .none: secondIsEmpty = true
        case .some: secondIsEmpty = false
        }
        #expect(secondIsEmpty)
    }

    @Test
    func startParametersApplyTheWireGrammar() throws {
        let url = try #require(EngineConnectURL(rawValue: "https://vpn.example.com"))
        let gateway = try #require(IPAddressLiteral(rawValue: "203.0.113.1"))
        let pin = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        #expect(throws: EngineRequestError.invalidCookie) {
            _ = try EngineStartParameters(engineProtocol: .anyConnect, connectURL: url, gatewayAddress: gateway, serverPin: pin,
                                          cookie: SecretBytes(copying: Array("has space".utf8)), clientIdentity: nil)
        }
        #expect(throws: EngineRequestError.clientIdentityNotAllowed) {
            let identity = try EngineClientIdentity(passphrase: SecretBytes(copying: [1]), pkcs12: SecretBytes(copying: [2]))
            _ = try EngineStartParameters(engineProtocol: .globalProtect, connectURL: url, gatewayAddress: gateway, serverPin: pin,
                                          cookie: SecretBytes(copying: [0x41]), clientIdentity: identity)
        }
    }

    @Test
    func failureReasonsMapToCausesByName() {
        for reason in EngineFailureReason.allCases {
            #expect(String(describing: RuntimeFailureCause(reason)) == reason.rawValue)
        }
    }
}

/// An adapter that reports every profile incomplete and records any session.
private final class IncompleteEngine: EngineAdapter, @unchecked Sendable {
    let backend = VPNBackend.openConnect
    private let lock = NSLock()
    private var made = 0
    var sessionCount: Int { lock.withLock { made } }

    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] {
        [try! CredentialSlotDescriptor(id: FakeEngineAdapter.loginPassword, kind: .password, persistencePolicy: .allowed, label: "Secret")]
    }

    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .incomplete }

    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        lock.withLock { made += 1 }
        return FakeEngineSession(profileID: profile.id, attemptID: attemptID, expected: [:], stopGate: nil)
    }
}

@Suite("Runtime: readiness and challenge API guards", .timeLimit(.minutes(1)))
struct ReadinessAndChallengeStubTests {
    @Test
    func anIncompleteProfileIsRefusedAfterTheBackendCheckAndBeforeAnyCredentialOrHelperCall() async throws {
        let profile = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let base = RuntimeFixtures.makeBase()
        let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: base))
        try await store.load()
        try await store.upsert(profile)
        let backend = InMemoryCredentialBackend()
        let helper = ScriptedHelperLeaseService()
        let engine = IncompleteEngine()
        let coordinator = RuntimeCoordinator(
            profileStore: store,
            credentialStore: CredentialStore(backend: backend),
            helper: helper,
            adapters: EngineAdapterRegistry(adapters: [engine])
        )
        let operationsBefore = backend.operations
        await #expect(throws: RuntimeError.profileIncomplete) {
            try await coordinator.connect(profileID: profile.id)
        }
        #expect(backend.operations == operationsBefore)
        #expect(helper.calls.isEmpty)
        #expect(engine.sessionCount == 0)
        #expect(try await store.leaseIntents().isEmpty)
        #expect(await coordinator.state(of: profile.id) == .disconnected)

        // The backend check still comes first.
        let none = RuntimeCoordinator(profileStore: store, credentialStore: CredentialStore(backend: backend), helper: helper)
        await #expect(throws: RuntimeError.backendNotInstalled(.openConnect)) {
            try await none.connect(profileID: profile.id)
        }
    }

    @Test
    func challengeCallsAreStaleWithoutTheCurrentAttemptAndOtherwiseInvalidPhase() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a])
        let prompt = try #require(ChallengePromptID(rawValue: 1))
        let field = try #require(GatewayAuthFieldName(rawValue: "answer"))

        await #expect(throws: RuntimeError.staleAttempt) {
            var early = ChallengeResponse(promptID: prompt)
            try early.setText(SecretBytes(copying: Array("sentinel-answer".utf8)), for: field)
            try await h.coordinator.submitChallengeResponse(profileID: a.id, attemptID: AttemptID(), promptID: prompt, response: early)
        }
        await #expect(throws: RuntimeError.staleAttempt) {
            try await h.coordinator.cancelChallenge(profileID: a.id, attemptID: AttemptID(), promptID: prompt)
        }

        let attempt = try await h.coordinator.connect(profileID: a.id)
        await #expect(throws: RuntimeError.staleAttempt) {
            try await h.coordinator.submitChallengeResponse(
                profileID: a.id, attemptID: AttemptID(), promptID: prompt, response: ChallengeResponse(promptID: prompt)
            )
        }
        await #expect(throws: RuntimeError.invalidPhase) {
            try await h.coordinator.submitChallengeResponse(
                profileID: a.id, attemptID: attempt, promptID: prompt, response: ChallengeResponse(promptID: prompt)
            )
        }
        await #expect(throws: RuntimeError.invalidPhase) {
            try await h.coordinator.cancelChallenge(profileID: a.id, attemptID: attempt, promptID: prompt)
        }
        await h.coordinator.disconnect(profileID: a.id)
    }

    @Test
    func theRuntimeHandsEachSessionALiveHandleThatReleaseRevokes() async throws {
        let a = try RuntimeFixtures.profile(RuntimeFixtures.idA, name: RuntimeFixtures.nameA)
        let h = try await RuntimeHarness.make(profiles: [a], slots: [])
        let attempt = try await h.coordinator.connect(profileID: a.id)
        let lease = try #require(h.adapter.lease(for: attempt))
        #expect(lease.attemptID == attempt)
        #expect(lease.profileID == a.id)
        #expect(!lease.isRevoked)
        await h.coordinator.disconnect(profileID: a.id)
        #expect(lease.isRevoked)
        guard case .leaseReleased = await lease.status() else {
            Issue.record("a released lease must answer leaseReleased")
            return
        }
    }
}

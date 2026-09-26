import Foundation
import HelperClient
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNHelperCore

// MARK: Instruments

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

/// Every textual form a leaked secret could take in a frame, dump, or error.
private func textualForms(_ bytes: [UInt8]) -> [String] {
    var forms = [
        Base64URLCodec.encode(bytes),
        Data(bytes).base64EncodedString(),
        hex(bytes),
        hex(bytes).uppercased(),
    ]
    if let text = String(bytes: bytes, encoding: .utf8), !text.isEmpty { forms.append(text) }
    return forms
}

/// Whether `dump` output lists `bytes` as consecutive element lines.
private func dumpContainsBytes(_ text: String, _ bytes: [UInt8]) -> Bool {
    let values = text.split(separator: "\n").compactMap { line -> Int? in
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("- ") else { return nil }
        return Int(trimmed.dropFirst(2))
    }
    let target = bytes.map(Int.init)
    guard !target.isEmpty, values.count >= target.count else { return false }
    return (0...(values.count - target.count)).contains { Array(values[$0..<($0 + target.count)]) == target }
}

/// Whether `text` (a dump, a description, or frame text) carries `secret` in
/// any textual form, as dumped bytes, or as the dumped UTF-8 bytes of a
/// textual form (a copy kept as `Array(form.utf8)` or `Data(form.utf8)`).
private func carries(_ text: String, _ secret: [UInt8]) -> Bool {
    let forms = textualForms(secret)
    return forms.contains(where: text.contains)
        || dumpContainsBytes(text, secret)
        || forms.contains { dumpContainsBytes(text, Array($0.utf8)) }
}

/// Whether raw frame bytes carry `secret` as text or as raw bytes.
private func carries(_ data: Data, _ secret: [UInt8]) -> Bool {
    carries(String(decoding: data, as: UTF8.self), secret) || data.range(of: Data(secret)) != nil
}

private func deepDump<T>(_ value: T) -> String {
    var text = ""
    dump(value, to: &text)
    return text
}

/// Positive controls for every instrument: each finds a planted copy.
@Test("control: the frame, dump, and description instruments each find a planted secret")
func instrumentsFindPlantedSecrets() {
    let secret = IntegrationFixtures.secretA
    let capability = [UInt8](repeating: 0xA7, count: LeaseCapability.byteCount)
    final class Leaky { let kept: [UInt8]; init(_ kept: [UInt8]) { self.kept = kept } }
    #expect(carries(deepDump(Leaky(capability)), capability))
    #expect(carries(deepDump(Leaky(secret)), secret))
    #expect(carries("{\"capability\":\"\(Base64URLCodec.encode(capability))\"}", capability))
    #expect(carries(Data("prefix".utf8) + Data(capability), capability))
    #expect(carries("error: \(hex(secret))", secret))
    #expect(!carries(deepDump(Leaky(secret)), capability))
    // A17-2: the wire text of the capability kept as its UTF-8 bytes.
    final class LeakyData { let kept: Data; init(_ kept: Data) { self.kept = kept } }
    #expect(carries(deepDump(LeakyData(Data(Base64URLCodec.encode(capability).utf8))), capability))
    #expect(carries(deepDump(Leaky(Array(Base64URLCodec.encode(capability).utf8))), capability))
    #expect(carries(deepDump(Leaky(Array(hex(capability).utf8))), capability))
}

// MARK: Envelopes

/// Brief D7 "envelopes": every frame the runtime and client exchanged with
/// the helper during two full sessions. A credential never crosses the wire
/// (structurally: no request payload has a credential field). The lease
/// capability crosses it in exactly three legitimate places: the lease.create
/// reply that delivers it, and the lease.query and lease.remove requests that
/// present it back.
@Suite("Security: envelope sentinels", .timeLimit(.minutes(1)))
struct EnvelopeSentinelTests {
    @Test("frames carry no credential, and the capability only in the create reply and query/remove requests")
    func framesCarryCapabilityOnlyWhereLegitimate() async throws {
        let stack = try await RuntimeStack.make()
        for profileID in [IntegrationFixtures.idA, IntegrationFixtures.idB] {
            _ = try await stack.connectToConnected(profileID)
        }
        // A query through the same client, so the query request is exercised.
        let probe = try await stack.client.createLease(profileID: IntegrationFixtures.idA, operationID: OperationID())
        guard case .created(let leaseID, let capability) = consume probe else {
            Issue.record("expected a created lease")
            return
        }
        #expect(try await stack.client.queryLease(profileID: IntegrationFixtures.idA, leaseID: leaseID, capability: capability).state == .active)
        _ = try await stack.client.removeLease(profileID: IntegrationFixtures.idA, leaseID: leaseID, capability: capability)
        for profileID in [IntegrationFixtures.idA, IntegrationFixtures.idB] {
            await stack.coordinator.disconnect(profileID: profileID)
        }

        let capabilities = (0..<stack.sandbox.random.fillCount).map(stack.sandbox.random.capability)
        #expect(capabilities.count == 3)
        let exchanges = stack.sandbox.wire.exchanges
        var seen: [String: Int] = [:]
        for exchange in exchanges {
            let operation = try #require(exchange.operation)
            let response = try #require(exchange.response)
            for secret in [IntegrationFixtures.secretA, IntegrationFixtures.secretB] {
                #expect(!carries(exchange.request, secret), "credential in \(operation.rawValue) request")
                #expect(!carries(response, secret), "credential in \(operation.rawValue) reply")
            }
            for capability in capabilities {
                if carries(exchange.request, capability) { seen["\(operation.rawValue) request", default: 0] += 1 }
                if carries(response, capability) { seen["\(operation.rawValue) reply", default: 0] += 1 }
            }
        }
        // Non-vacuous: each legitimate place was observed, and nothing else.
        #expect(seen == ["lease.create reply": 3, "lease.query request": 1, "lease.remove request": 3])
        #expect(Set(exchanges.compactMap(\.operation)).isSuperset(of: [.negotiate, .leaseCreate, .leaseQuery, .leaseRemove]))
    }
}

// MARK: Client state and errors

/// Brief D7: after create and query over the in-process transport, neither
/// the client actor's state nor any error it throws carries a capability.
@Suite("Security: client capability sentinels", .timeLimit(.minutes(1)))
struct ClientCapabilitySentinelTests {
    @Test("PrivilegedHelperClient state after create and query, and its errors, carry no capability")
    func clientStateAndErrorsAreClean() async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        try await client.negotiate()
        let result = try await client.createLease(profileID: IntegrationFixtures.idA, operationID: OperationID())
        guard case .created(let leaseID, let capability) = consume result else {
            Issue.record("expected a created lease")
            return
        }
        #expect(try await client.queryLease(profileID: IntegrationFixtures.idA, leaseID: leaseID, capability: capability).state == .active)
        let delivered = capability.withUnsafeBytes { Array($0) }
        #expect(delivered == sandbox.random.capability(0))

        // A wrong capability, and the right one under the wrong profile.
        let wrong = try LeaseCapability(copying: [UInt8](repeating: 0xC3, count: LeaseCapability.byteCount))
        var errors: [String] = []
        do {
            _ = try await client.queryLease(profileID: IntegrationFixtures.idA, leaseID: leaseID, capability: wrong)
        } catch {
            errors.append(deepDump(error) + String(describing: error) + error.localizedDescription)
        }
        do {
            _ = try await client.removeLease(profileID: IntegrationFixtures.idB, leaseID: leaseID, capability: capability)
        } catch {
            errors.append(deepDump(error) + String(describing: error) + error.localizedDescription)
        }
        #expect(errors.count == 2)

        let state = deepDump(client)
        #expect(state.contains("negotiatedVersion"))
        for secret in [delivered, [UInt8](repeating: 0xC3, count: LeaseCapability.byteCount)] {
            #expect(!carries(state, secret), "capability in client state")
            for error in errors {
                #expect(!carries(error, secret), "capability in client error")
            }
        }
        #expect(capability.redactedSummary == "<redacted>")
    }
}

// MARK: Malformed capability

/// A codec-level fake helper that negotiates, then answers lease.create with a
/// capability of the wrong length whose bytes are a sentinel.
private func malformedCreateResponder(_ capability: [UInt8]) -> InProcessTransport.Responder {
    { request in
        guard case .decoded(let frame) = WireEnvelopeCodec.decodeRequestFrame(request),
              case .known(let operation) = frame.operation
        else {
            return (nil, PrivilegedIPCTransportErrorCode.invalidFrame.error)
        }
        let result: JSONValue
        switch operation {
        case .negotiate:
            let versions = try! SupportedProtocolVersions([1])
            result = PayloadEncoders.negotiateResultPayload(try! NegotiateResult(selectedProtocolVersion: 1, supportedProtocolVersions: versions))
        default:
            result = .object([
                "capability": .string(Base64URLCodec.encode(capability)),
                "leaseID": .string(LeaseID().rawValue),
                "outcome": .string("created"),
            ])
        }
        let version: UInt16 = operation == .negotiate ? 0 : 1
        return (WireEnvelopeCodec.encodeResponseFrame(requestID: frame.requestID, protocolVersion: version, operation: operation, body: .success(result)), nil)
    }
}

@Suite("Security: malformed capability sentinels", .timeLimit(.minutes(1)))
struct MalformedCapabilitySentinelTests {
    /// 31 and 33 bytes: one short and one long of a valid capability.
    static let malformed: [[UInt8]] = [
        [UInt8](repeating: 0xD5, count: LeaseCapability.byteCount - 1),
        [UInt8](repeating: 0xE9, count: LeaseCapability.byteCount + 1),
    ]

    @Test("a create reply with a malformed capability is malformedResponse, and the client error and codec error carry none of it", arguments: malformed)
    func clientAndCodecErrorsAreClean(capability: [UInt8]) async throws {
        let client = try PrivilegedHelperClient(transport: InProcessTransport(responder: malformedCreateResponder(capability)))
        try await client.negotiate()
        var texts: [String] = []
        do {
            _ = try await client.createLease(profileID: IntegrationFixtures.idA, operationID: OperationID())
            Issue.record("a malformed capability was accepted")
        } catch {
            #expect(error as? PrivilegedHelperClientError == .malformedResponse)
            texts.append(deepDump(error) + String(describing: error) + error.localizedDescription)
        }

        let payload: JSONValue = .object([
            "capability": .string(Base64URLCodec.encode(capability)),
            "leaseID": .string(LeaseID().rawValue),
            "outcome": .string("created"),
        ])
        do {
            _ = try ResultPayloadDecoders.decodeLeaseCreate(payload)
            Issue.record("the codec accepted a malformed capability")
        } catch {
            texts.append(deepDump(error) + String(describing: error) + error.localizedDescription)
        }
        do {
            _ = try Base64URLCodec.decode(Base64URLCodec.encode(capability), expectedByteCount: LeaseCapability.byteCount)
            Issue.record("the base64url decoder accepted a wrong length")
        } catch {
            texts.append(deepDump(error) + String(describing: error) + error.localizedDescription)
        }
        texts.append(deepDump(client))

        #expect(texts.count == 4)
        for text in texts {
            #expect(!carries(text, capability))
        }
    }

    @Test("a query or remove request with a malformed capability gets a bounded reply that echoes none of it", arguments: malformed)
    func helperReplyToMalformedRequestIsClean(capability: [UInt8]) async throws {
        let sandbox = try HelperSandbox()
        let client = try sandbox.client()
        try await client.negotiate()
        for operation in [PrivilegedIPCOperation.leaseQuery, .leaseRemove] {
            let payload: JSONValue = .object([
                "capability": .string(Base64URLCodec.encode(capability)),
                "leaseID": .string(LeaseID().rawValue),
                "profileID": .string(IntegrationFixtures.idA.rawValue),
            ])
            let requestDecode: String
            do {
                if operation == .leaseQuery {
                    _ = try RequestPayloadDecoders.decodeLeaseQuery(payload)
                } else {
                    _ = try RequestPayloadDecoders.decodeLeaseRemove(payload)
                }
                Issue.record("the request decoder accepted a malformed capability")
                continue
            } catch {
                requestDecode = deepDump(error) + String(describing: error)
            }
            let frame = WireEnvelopeCodec.encodeRequestFrame(requestID: RequestID(), protocolVersion: PrivilegedIPCWireContract.supportedProtocolVersions.last!, operation: operation, payload: payload)
            let (reply, transportError) = sandbox.router.handle(frame)
            #expect(transportError == nil)
            let data = try #require(reply)
            let decoded = try WireEnvelopeCodec.decodeResponseFrame(data)
            guard case .failure(let error) = decoded.body else {
                Issue.record("a malformed capability was served")
                continue
            }
            #expect(error.code == .invalidArgument)
            #expect(!carries(data, capability), "capability echoed in \(operation.rawValue) reply")
            #expect(!carries(requestDecode, capability), "capability in request decode error")
        }
        #expect(!carries(deepDump(sandbox.coordinator), capability))
    }
}

// MARK: Copyable adapters

/// Brief D7 "copyable adapters": Copyable types that hold or pass along a
/// secret-bearing value. `dump` sees stored arrays, strings, and data; it does
/// not see bytes behind `SecretBytes`' raw pointer, nor static, global, or
/// closure-captured storage. So these tests prove no adapter keeps a copy in
/// its reachable stored state, and nothing more (PRD "Secret handling
/// limits").
@Suite("Security: copyable adapter sentinels", .timeLimit(.minutes(1)))
struct CopyableAdapterSentinelTests {
    @Test("HeldLease keeps its capability only inside the lease handle, and gives it up once")
    func heldLeaseKeepsNoReflectableCopy() async throws {
        let bytes = [UInt8](repeating: 0xB4, count: LeaseCapability.byteCount)
        let held = HeldLease(
            profileID: ProfileID(),
            leaseID: LeaseID(),
            operationID: OperationID(),
            attemptID: AttemptID(),
            capability: try LeaseCapability(copying: bytes),
            service: UnavailableHelperEngineService()
        )
        #expect(!carries(deepDump(held), bytes))
        #expect(!carries(deepDump(held.handle), bytes))
        #expect(!held.handle.isRevoked)
        let taken = held.takeCapability()
        #expect(taken?.withUnsafeBytes { Array($0) } == bytes)
        #expect(held.handle.isRevoked)
        let status = await held.handle.status()
        guard case .leaseReleased = status else {
            Issue.record("a revoked handle must answer leaseReleased")
            return
        }
        let second = held.takeCapability()
        let secondIsEmpty: Bool
        switch consume second {
        case .none: secondIsEmpty = true
        case .some: secondIsEmpty = false
        }
        #expect(secondIsEmpty)
        #expect(!carries(deepDump(held), bytes))
        #expect(!carries(deepDump(held.handle), bytes))
    }

    @Test("AttemptSecrets keeps each secret only inside the move-only wrapper")
    func attemptSecretsKeepNoReflectableCopy() {
        let box = AttemptSecrets()
        box.store(SecretBytes(copying: IntegrationFixtures.secretA), for: IntegrationEngine.login)
        #expect(box.slots == [IntegrationEngine.login])
        #expect(!carries(deepDump(box), IntegrationFixtures.secretA))
        let staged = AttemptSecrets.stagingDuplicate(of: SecretBytes(copying: IntegrationFixtures.secretB))
        #expect(staged.withUnsafeBytes { Array($0) } == IntegrationFixtures.secretB)
        box.wipe()
        #expect(box.slots.isEmpty)
    }

    @Test("PrivilegedHelperClient as the runtime's HelperLeaseService, and the helper router and coordinator, keep no capability during a session or after it")
    func leaseServiceAndHelperKeepNoCopy() async throws {
        let stack = try await RuntimeStack.make()
        _ = try await stack.connectToConnected(IntegrationFixtures.idA)
        let capability = stack.sandbox.random.capability(0)
        func expectClean(_ moment: String) {
            for (label, text) in [
                ("client", deepDump(stack.client)),
                ("router", deepDump(stack.sandbox.router)),
                ("coordinator", deepDump(stack.sandbox.coordinator)),
            ] {
                #expect(!carries(text, capability), "capability in \(label) \(moment)")
                #expect(!carries(text, IntegrationFixtures.secretA), "credential in \(label) \(moment)")
            }
        }
        expectClean("during the session")
        await stack.coordinator.disconnect(profileID: IntegrationFixtures.idA)
        #expect(await stack.coordinator.state(of: IntegrationFixtures.idA) == .disconnected)
        expectClean("after the session")
    }
}

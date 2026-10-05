import Foundation
import VPNCore
import VPNRuntime

final class M8EngineAdapter: EngineAdapter, @unchecked Sendable {
    let backend = VPNBackend.openConnect
    let slots: [CredentialSlotDescriptor]
    private var expectedCredentials: [CredentialSlotID: [UInt8]]
    private let lock = NSLock()
    private var sessions: [AttemptID: M8EngineSession] = [:]

    init(slots: [CredentialSlotDescriptor] = [], expectedCredentials: [CredentialSlotID: [UInt8]] = [:]) {
        self.slots = slots
        self.expectedCredentials = expectedCredentials
    }
    func credentialSlots(for profile: VPNProfile) -> [CredentialSlotDescriptor] { slots }
    func readiness(for profile: VPNProfile) -> EngineProfileReadiness { .ready }
    func expectCredential(_ text: String, for slot: CredentialSlotID) {
        lock.withLock { expectedCredentials[slot] = Array(text.utf8) }
    }
    func makeSession(profile: VPNProfile, attemptID: AttemptID, lease: EngineLeaseHandle) -> any EngineSession {
        let expectations = lock.withLock { expectedCredentials }
        let session = M8EngineSession(attemptID: attemptID, expectedCredentials: expectations)
        lock.withLock { sessions[attemptID] = session }
        return session
    }
    func session(_ id: AttemptID) -> M8EngineSession? { lock.withLock { sessions[id] } }
}

struct M8ChallengeReceipt: Equatable, Sendable {
    let promptID: ChallengePromptID
    let fields: [GatewayAuthFieldName]
    let textMatches: [GatewayAuthFieldName: Bool]
    let selections: [GatewayAuthFieldName: UInt8]
}

final class M8EngineSession: EngineSession, @unchecked Sendable {
    let attemptID: AttemptID
    let events: AsyncStream<EngineEvent>
    private let continuation: AsyncStream<EngineEvent>.Continuation
    private let lock = NSLock()
    private var expected: [GatewayAuthFieldName: [UInt8]] = [:]
    private var receiptLog: [M8ChallengeReceipt] = []
    private var cancelled: [ChallengePromptID] = []
    private var nextForm: GatewayAuthForm?
    private var delivery = ChallengeDelivery.accepted
    private var credentialSlots: Set<CredentialSlotID> = []
    private let expectedCredentials: [CredentialSlotID: [UInt8]]
    private var credentialMatches: [CredentialSlotID: Bool] = [:]

    init(attemptID: AttemptID, expectedCredentials: [CredentialSlotID: [UInt8]] = [:]) {
        self.attemptID = attemptID
        self.expectedCredentials = expectedCredentials
        (events, continuation) = AsyncStream.makeStream()
    }

    var receipts: [M8ChallengeReceipt] { lock.withLock { receiptLog } }
    var cancellations: [ChallengePromptID] { lock.withLock { cancelled } }
    var startedSlots: Set<CredentialSlotID> { lock.withLock { credentialSlots } }
    var startedCredentialMatches: [CredentialSlotID: Bool] { lock.withLock { credentialMatches } }

    func expect(_ text: String, for field: GatewayAuthFieldName) {
        lock.withLock { expected[field] = Array(text.utf8) }
    }

    func afterSubmit(_ form: GatewayAuthForm?, delivery: ChallengeDelivery = .accepted) {
        lock.withLock { nextForm = form; self.delivery = delivery }
    }

    func emit(_ kind: EngineEventKind) { continuation.yield(EngineEvent(attemptID: attemptID, kind: kind)) }

    func start(credentials: borrowing AttemptCredentials) async {
        let slots = credentials.slots
        var matches: [CredentialSlotID: Bool] = [:]
        for (slot, expected) in expectedCredentials {
            matches[slot] = credentials.withSecret(slot) { secret in
                secret.withUnsafeBytes { $0.elementsEqual(expected) }
            } ?? false
        }
        lock.withLock { credentialSlots = slots; credentialMatches = matches }
    }

    func submitChallengeResponse(_ response: consuming ChallengeResponse) async -> ChallengeDelivery {
        let expectations = lock.withLock { expected }
        var matches: [GatewayAuthFieldName: Bool] = [:]
        var selections: [GatewayAuthFieldName: UInt8] = [:]
        for field in response.answeredFields {
            if let bytes = expectations[field] {
                matches[field] = response.withText(for: field) { $0.elementsEqual(bytes) } ?? false
            }
            if let selection = response.selection(for: field) { selections[field] = selection }
        }
        let receipt = M8ChallengeReceipt(promptID: response.promptID, fields: response.answeredFields,
                                         textMatches: matches, selections: selections)
        let (next, result) = lock.withLock {
            receiptLog.append(receipt)
            return (nextForm, delivery)
        }
        if let next { emit(.authenticationChallenge(next)) }
        return result
    }

    func cancelChallenge(promptID: ChallengePromptID) async { lock.withLock { cancelled.append(promptID) } }
    func stop() async { continuation.finish() }
}

import CredentialStore
import CredentialStoreTestSupport
import Foundation
import PrivilegedIPC
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// A helper lease double that hands out a recognizable capability and checks,
/// inside the borrow, that the remove presents the same one. It keeps no copy
/// of the bytes: only the comparison result.
private final class SentinelCapabilityLeaseService: HelperLeaseService, @unchecked Sendable {
    static let capability = [UInt8](repeating: 0xB7, count: LeaseCapability.byteCount)

    private let lock = NSLock()
    private var presented: [Bool] = []

    var removesPresentingTheSentinel: [Bool] { lock.withLock { presented } }

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        .created(leaseID: LeaseID(), capability: try! LeaseCapability(copying: Self.capability))
    }

    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        let matches = capability.withUnsafeBytes { $0.elementsEqual(Self.capability) }
        lock.withLock { presented.append(matches) }
        return .removed
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome {
        .alreadyAbsent
    }
}

/// Brief D7: the lease capability sentinel in the UI scans. After a full
/// connect and disconnect through the app model, no view-model state holds
/// the capability in any textual or byte form.
@Suite("Security: capability sentinel in the UI", .timeLimit(.minutes(1)))
@MainActor
struct CapabilitySentinelTests {
    private static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static let forms: [String] = {
        let bytes = SentinelCapabilityLeaseService.capability
        let base64 = Data(bytes).base64EncodedString()
        let base64URL = base64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        return [base64, base64URL, hex(bytes), hex(bytes).uppercased()]
    }()

    /// The capability as consecutive `- <decimal>` dump lines.
    private static let dumpedBytes = SentinelCapabilityLeaseService.capability.map { "- \($0)" }.joined(separator: "\n")

    private static func leaks(_ dumped: String) -> [String] {
        let lines = dumped.split(separator: "\n").map { $0.drop { $0 == " " } }.joined(separator: "\n")
        return forms.filter(dumped.contains) + (lines.contains(dumpedBytes) ? ["bytes"] : [])
    }

    @Test("after connect and disconnect, the whole app model holds no copy of the lease capability")
    func modelHoldsNoCapability() async throws {
        let base = UIFixtures.makeBase()
        let paths = ProfileStorePaths(baseDirectory: base)
        let seed = ProfileStore(paths: paths)
        try await seed.load()
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        try await seed.upsert(profile)

        let credentialStore = CredentialStore(backend: InMemoryCredentialBackend())
        let engine = FakeEngineAdapter()
        for (slot, text) in zip(FakeEngineAdapter.allSlots, [UIFixtures.loginSentinel, UIFixtures.certificateSentinel, UIFixtures.passphraseSentinel]) {
            let descriptor = try CredentialSlotDescriptor(id: slot, kind: .password, persistencePolicy: .allowed, label: "Secret")
            try await credentialStore.save(profileID: profile.id, descriptor: descriptor, binding: CredentialBinding(profile: profile),
                                           secret: SecretBytes(copying: Array(text.utf8)))
            engine.expect(text, profileID: profile.id, slot: slot)
        }
        let helper = SentinelCapabilityLeaseService()
        let model = AppModel(dependencies: AppDependencies(
            profileStore: ProfileStore(paths: paths),
            credentialStore: credentialStore,
            helperLeaseService: helper,
            helperStatusSource: FixedHelperStatusSource(FixedHelperStatusSource.ready),
            adapters: EngineAdapterRegistry(adapters: [engine]),
            clock: ContinuousClock(),
            timeouts: .default
        ))
        await model.start()

        await model.connect(profile.id)
        #expect(await eventually { model.runtimeStates[profile.id]?.attemptID.flatMap(engine.session) != nil })
        let attemptID = try #require(model.runtimeStates[profile.id]?.attemptID)
        engine.send(.authenticated, to: attemptID)
        engine.send(.connected, to: attemptID)
        #expect(await eventually { model.runtimeStates[profile.id] == .connected(attemptID) })
        let whileConnected = accDeepDump(model)

        await model.disconnect(profile.id)
        #expect(await eventually { model.runtimeStates[profile.id] == .disconnected })
        // Non-vacuous: the capability made the round trip through the app.
        #expect(helper.removesPresentingTheSentinel == [true])

        #expect(Self.leaks(whileConnected) == [])
        #expect(Self.leaks(accDeepDump(model)) == [])
        for message in model.profileMessages.values {
            #expect(Self.leaks(message.text) == [])
        }
    }

    @Test("control: the scan finds the capability kept as bytes or as encoded text")
    func scanFindsPlantedCapability() {
        final class Leaky {
            let bytes = SentinelCapabilityLeaseService.capability
            let text = Data(SentinelCapabilityLeaseService.capability).base64EncodedString()
        }
        #expect(Self.leaks(accDeepDump(Leaky())) == [Self.forms[0], Self.forms[1], "bytes"])
    }
}

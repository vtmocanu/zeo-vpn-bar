import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// Installed adapters, incomplete profiles and helper availability remain
/// separate claims. Every test starts from `AppComposition.make` and replaces only
/// the collaborator it needs to observe.
@Suite("Acceptance: production honesty", .timeLimit(.minutes(1)))
@MainActor
struct ProductionHonestyAcceptanceTests {
    /// The production graph with the helper and Keychain swapped for recorders,
    /// so "zero calls" is an observation rather than an assumption.
    private func observedProduction(_ paths: ProfileStorePaths, helper: AccHelper, backend: InMemoryCredentialBackend) -> AppModel {
        let production = AppComposition.make(profileStorePaths: paths, credentials: CredentialStore(backend: backend))
        let observed = AppDependencies(
            profileStore: production.profileStore,
            credentialStore: production.credentialStore,
            helperLeaseService: helper,
            helperStatusSource: production.helperStatusSource,
            adapters: production.adapters,
            clock: production.clock,
            timeouts: production.timeouts
        )
        return AppModel(dependencies: observed)
    }

    @Test("incomplete OpenConnect and absent OpenVPN refuse a direct connect before helper or Keychain access")
    func incompleteAndAbsentBackendsFailClosed() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profiles = try VPNBackend.allCases.map { try AccFixtures.profile("Profile \($0.rawValue)", backend: $0) }
        try await AccFixtures.seed(paths, profiles: profiles)
        let helper = AccHelper()
        let backend = InMemoryCredentialBackend()
        let model = observedProduction(paths, helper: helper, backend: backend)
        await model.start()
        #expect(model.storeStatus == .ready)
        #expect(model.helperStatus == .notIncludedInThisBuild)
        #expect(Set(model.profiles.map(\.id)) == Set(profiles.map(\.id)))

        #expect(!VPNBackend.allCases.isEmpty)
        for profile in profiles {
            #if ZEOVPN_OPENVPN
            // Installed, and incomplete without an import.
            let installed = true
            #else
            let installed = profile.backend == .openConnect
            #endif
            #expect(model.connectControl(for: profile) == (installed ? .unavailable(profile.backend == .openVPN ? .importIncomplete : .profileIncomplete) : .notInstalled(profile.backend)))
            #expect(model.credentialSlots[profile.id] == [])
            #expect(model.promptedSlots(profile.id).isEmpty)
            #expect(try await model.coordinator.availability(profileID: profile.id) == (installed ? .available : .backendNotInstalled(profile.backend)))
            #expect(try await model.coordinator.readiness(profileID: profile.id) == (installed ? .incomplete : nil))

            await model.connect(profile.id)
            #expect(model.profileMessages[profile.id] == nil)
            await #expect(throws: installed ? RuntimeError.profileIncomplete : .backendNotInstalled(profile.backend)) {
                try await model.coordinator.connect(profileID: profile.id)
            }
            #expect(await model.coordinator.state(of: profile.id) == .disconnected)
            #expect(model.runtimeStates[profile.id] == .disconnected)
        }
        #expect(helper.calls.isEmpty)
        #if ZEOVPN_OPENVPN
        // Whether an entry is left that can be forgotten. No secret is read.
        let looks = profiles.filter { $0.backend == .openVPN }.flatMap { profile in
            ["key-passphrase", "login-password"].map { InMemoryCredentialBackend.Operation.exists(account: "\(profile.id.rawValue):\($0)") }
        }
        #expect(!looks.isEmpty && backend.operations.allSatisfy(looks.contains))
        #else
        #expect(backend.operations.isEmpty)
        #endif
    }

    @Test("the unmodified production graph refuses an incomplete OpenConnect profile before any Keychain read")
    func unmodifiedProductionGraphRefusesConnect() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let model = AppModel(dependencies: AppComposition.make(profileStorePaths: paths))
        await model.start()

        #expect(model.connectControl(for: profile) == .unavailable(.profileIncomplete))
        do {
            try await model.coordinator.connect(profileID: profile.id)
            Issue.record("connect succeeded")
        } catch let error as RuntimeError {
            #expect(error == .profileIncomplete)
        }
        #expect(await model.coordinator.state(of: profile.id) == .disconnected)
    }

    @Test("a complete OpenConnect profile declares its real slot but the missing helper keeps Connect unavailable")
    func installedAdapterDoesNotImplyAnAvailableHelper() async throws {
        let paths = AccFixtures.temporaryPaths()
        let settings = try OpenConnectSettings(engineProtocol: .anyConnect, gpEntry: nil, authGroup: nil, username: nil,
            serverPins: [ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!], clientIdentityID: nil)
        let profile = try VPNProfile(displayName: "Profile A", backend: .openConnect,
            endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443)], backendExtension: .openConnect(settings))
        try await AccFixtures.seed(paths, profiles: [profile])
        let helper = AccHelper()
        let backend = InMemoryCredentialBackend()
        let model = observedProduction(paths, helper: helper, backend: backend)
        await model.start()
        let beforeConnect = backend.operations
        #expect(try await model.coordinator.availability(profileID: profile.id) == .available)
        #expect(try await model.coordinator.readiness(profileID: profile.id) == .ready)
        #expect(model.credentialSlots[profile.id]?.map(\.id) == [CredentialSlotID(rawValue: "login-password")!])
        #expect(model.connectControl(for: profile) == .unavailable(.helperNotReady))
        await model.connect(profile.id)
        #expect(model.promptedSlots(profile.id).isEmpty)
        #expect(await model.coordinator.state(of: profile.id) == .disconnected)
        #expect(helper.calls.isEmpty)
        #expect(backend.operations == beforeConnect)
    }

    /// Positive control: the same instruments, with a fake engine and an
    /// available helper, observe slots, a prompt, and Keychain reads. Without
    /// this, "empty" could mean the instruments see nothing at all.
    @Test("control: with an engine installed the same instruments observe slots, a prompt, and Keychain reads")
    func controlInstalledEngineIsObservable() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let rig = AccRig.make(paths: paths, helper: AccHelper())
        await rig.model.start()

        #expect(rig.model.connectControl(for: profile) == .connect)
        #expect(rig.model.credentialSlots[profile.id]?.count == 3)
        #expect(try await rig.model.coordinator.availability(profileID: profile.id) == .available)
        #expect(try await rig.model.coordinator.credentialSlots(profileID: profile.id).count == 3)
        await rig.model.connect(profile.id)
        #expect(await rig.wait(profile.id) { $0.accPromptSlots == AccEngine.slots })
        #expect(!rig.backend.operations.isEmpty)
        #expect(rig.model.profileMessages[profile.id] == nil)
    }

    @Test("the production helper status source reports the helper as not part of this build, with no action and no privileged access")
    func productionHelperStatus() async {
        let production = AppComposition.make(profileStorePaths: AccFixtures.temporaryPaths())
        let observation = await production.helperStatusSource.observe()
        let status = HelperStatus.resolve(registration: observation.registration, probe: observation.probe)
        #expect(status == .notIncludedInThisBuild)
        #expect(status.actions.isEmpty)
        #expect(!status.allowsPrivilegedActions)
        #expect(await production.helperStatusSource.register() == .failed)
    }
}

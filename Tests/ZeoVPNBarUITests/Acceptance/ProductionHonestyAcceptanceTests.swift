import CredentialStore
import CredentialStoreTestSupport
import Foundation
import ProfileStore
import Testing
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD M7 row: "production UI does not imply a real backend exists"; brief
/// D1, D11.5. Every test starts from `AppComposition.make` and replaces only
/// the collaborator it needs to observe.
@Suite("Acceptance: production honesty", .timeLimit(.minutes(1)))
@MainActor
struct ProductionHonestyAcceptanceTests {
    /// The production graph with the helper and Keychain swapped for recorders,
    /// so "zero calls" is an observation rather than an assumption.
    private func observedProduction(_ paths: ProfileStorePaths, helper: AccHelper, backend: InMemoryCredentialBackend) -> AppModel {
        let production = AppComposition.make(profileStorePaths: paths)
        let observed = AppDependencies(
            profileStore: production.profileStore,
            credentialStore: CredentialStore(backend: backend),
            helperLeaseService: helper,
            helperStatusSource: production.helperStatusSource,
            adapters: production.adapters,
            clock: production.clock,
            timeouts: production.timeouts
        )
        return AppModel(dependencies: observed)
    }

    @Test("every backend shows a noninteractive not-installed control, declares no slots, and neither the menu action nor a direct connect touches helper or Keychain")
    func everyBackendIsNotInstalled() async throws {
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
            #expect(model.connectControl(for: profile) == .notInstalled(profile.backend))
            #expect(model.credentialSlots[profile.id] == [])
            #expect(model.promptedSlots(profile.id).isEmpty)
            #expect(try await model.coordinator.availability(profileID: profile.id) == .backendNotInstalled(profile.backend))

            await model.connect(profile.id)
            #expect(model.profileMessages[profile.id] == nil)
            await #expect(throws: RuntimeError.backendNotInstalled(profile.backend)) {
                try await model.coordinator.connect(profileID: profile.id)
            }
            #expect(await model.coordinator.state(of: profile.id) == .disconnected)
            #expect(model.runtimeStates[profile.id] == .disconnected)
        }
        #expect(helper.calls.isEmpty)
        #expect(backend.operations.isEmpty)
    }

    @Test("the unmodified production graph shows not installed and refuses a direct connect with that text")
    func unmodifiedProductionGraphRefusesConnect() async throws {
        let paths = AccFixtures.temporaryPaths()
        let profile = try AccFixtures.profile()
        try await AccFixtures.seed(paths, profiles: [profile])
        let model = AppModel(dependencies: AppComposition.make(profileStorePaths: paths))
        await model.start()

        #expect(model.connectControl(for: profile) == .notInstalled(profile.backend))
        do {
            try await model.coordinator.connect(profileID: profile.id)
            Issue.record("connect succeeded")
        } catch let error as RuntimeError {
            #expect(error == .backendNotInstalled(profile.backend))
            #expect(UIMessage.runtime(error).text.contains("not installed"))
        }
        #expect(await model.coordinator.state(of: profile.id) == .disconnected)
    }

    /// Positive control for the two tests above: the same instruments, with an
    /// engine installed, observe slots, a prompt, and Keychain reads. Without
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

import Foundation
@testable import LocalChecks
import ProfileStore
import VPNCore
import VPNRuntime
@testable import ZeoVPNBarUI

@MainActor
struct M8UIHarness {
    let rig: AccRig
    let engine: M8EngineAdapter
    let model: AppModel
    let clock: M8ManualClock

    static func make(profiles: [VPNProfile], slots: [CredentialSlotDescriptor] = [],
                     expectedCredentials: [CredentialSlotID: [UInt8]] = [:],
                     beforeStart: @MainActor (AppModel) -> Void = { _ in },
                     adjust: (inout AppDependencies) -> Void = { _ in }) async throws -> Self {
        let paths = AccFixtures.temporaryPaths()
        try await AccFixtures.seed(paths, profiles: profiles)
        let rig = AccRig.make(paths: paths)
        let engine = M8EngineAdapter(slots: slots, expectedCredentials: expectedCredentials)
        let clock = M8ManualClock()
        let dependencies = rig.dependencies
        var injected = AppDependencies(
            profileStore: dependencies.profileStore, credentialStore: dependencies.credentialStore,
            helperLeaseService: dependencies.helperLeaseService, helperStatusSource: dependencies.helperStatusSource,
            adapters: EngineAdapterRegistry(adapters: [engine]), clock: clock, timeouts: .default,
            checks: { ChecksModel(store: CheckStore(paths: paths), runner: CheckRunner(transport: SampleTransport(), clock: ContinuousClock())) }
        )
        adjust(&injected)
        let model = AppModel(dependencies: injected)
        beforeStart(model)
        await model.start()
        return Self(rig: rig, engine: engine, model: model, clock: clock)
    }

    func wait(_ profileID: ProfileID, for state: ProfileRuntimeState) async -> Bool {
        await eventually { model.runtimeStates[profileID] == state }
    }
}

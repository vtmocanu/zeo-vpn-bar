import Foundation
import Testing
import VPNCore
@testable import VPNRuntime
@testable import ZeoVPNBarUI

/// PRD #49 M2: the menu's Quit asks first while a VPN is connected.
@Suite("Quit confirmation", .timeLimit(.minutes(1)))
@MainActor
struct QuitConfirmationTests {
    @Test("asks only for connected profiles, names them in list order, and only while the setting is on")
    func question() async throws {
        let h = try await UIHarness.make(profiles: ["Work VPN", "Lab", "Staging"].map { try UIFixtures.profile($0) })
        defer { try? FileManager.default.removeItem(at: h.base) }
        let model = h.model
        let ids = model.profiles.map(\.id)
        #expect(model.quitQuestion == nil)
        for state in [ProfileRuntimeState.connecting(AttemptID()), .waitingForCredentialAccess(AttemptID()), .failed(.engineExited)] {
            model.runtimeStates[ids[0]] = state
            #expect(model.quitQuestion == nil)
        }
        model.runtimeStates[ids[2]] = .connected(AttemptID())
        #expect(model.quitQuestion == "Quit Zeo VPN Bar? This disconnects \(model.profiles[2].displayName).")
        model.runtimeStates[ids[0]] = .connectedWithPersistenceWarning(AttemptID(), slots: [])
        #expect(model.quitQuestion
            == "Quit Zeo VPN Bar? This disconnects \(model.profiles[0].displayName), \(model.profiles[2].displayName).")

        #expect(await model.setAppPreference(.confirmQuitWhileConnected, to: false) == nil)
        #expect(model.quitQuestion == nil)
    }

    @Test("zeovpn quit never waits for the question")
    func toolDoesNotAsk() async throws {
        let h = try await UIHarness.make(profiles: [try UIFixtures.profile("Work VPN")])
        defer { try? FileManager.default.removeItem(at: h.base) }
        h.model.runtimeStates[h.model.profiles[0].id] = .connected(AttemptID())
        #expect(h.model.quitQuestion != nil)
        #expect(h.model.controlQuit().frames == [.quitAccepted])
    }
}

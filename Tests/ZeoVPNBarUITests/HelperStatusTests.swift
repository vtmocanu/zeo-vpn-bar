import PrivilegedIPC
import Testing
@testable import ZeoVPNBarUI

/// Brief D3: every row of the helper status table.
@Suite("Helper status")
@MainActor
struct HelperStatusTests {
    private static func resolve(_ registration: HelperRegistrationObservation?, _ probe: HelperProbeOutcome? = nil) -> HelperStatus {
        HelperStatus.resolve(registration: registration, probe: probe)
    }

    @Test("each observation maps to one status with its one action set")
    func table() {
        let rows: [(HelperStatus, [HelperAction])] = [
            (Self.resolve(nil), []),
            (Self.resolve(.notRegistered), [.installHelper]),
            (Self.resolve(.requiresApproval), [.openSystemSettings]),
            (Self.resolve(.notFound), []),
            (Self.resolve(.enabled, .unreachableOrUntrusted), [.openSystemSettings, .checkAgain]),
            (Self.resolve(.enabled, .protocolError(.noCommonProtocolVersion)), [.openSystemSettings]),
            (Self.resolve(.enabled, .protocolError(.protocolVersionMismatch)), [.openSystemSettings]),
            (Self.resolve(.enabled, .protocolError(.internalFailure)), [.checkAgain]),
            (Self.resolve(.enabled, .malformedResponse), [.checkAgain]),
            (Self.resolve(.enabled, .requestIDMismatch), [.checkAgain]),
            (Self.resolve(.unknown), [.checkAgain]),
            (Self.resolve(.enabled, .healthy(mode: .quiescing, activeLeaseCount: 2)), [.resumeHelper, .removeHelper]),
            (Self.resolve(.enabled, .healthy(mode: .active, activeLeaseCount: 3)), [.removeHelper]),
        ]
        let expected: [HelperStatus] = [
            .notIncludedInThisBuild, .notInstalled, .approvalRequired, .missingFromApp, .unreachableOrUntrusted,
            .incompatible, .incompatible, .unavailable, .unavailable, .unavailable, .unavailable, .paused,
            .ready(activeLeaseCount: 3),
        ]
        #expect(rows.map(\.0) == expected)
        for (status, actions) in rows {
            #expect(status.actions == actions)
        }
    }

    @Test("every other protocol error is unavailable")
    func otherProtocolErrors() {
        let incompatible: Set<PrivilegedIPCErrorCode> = [.noCommonProtocolVersion, .protocolVersionMismatch]
        for code in PrivilegedIPCErrorCode.allCases where !incompatible.contains(code) {
            #expect(Self.resolve(.enabled, .protocolError(code)) == .unavailable)
        }
    }

    @Test("an enabled registration alone never allows privileged actions")
    func enabledNeedsAHealthyProbe() {
        #expect(Self.resolve(.enabled) == .unavailable)
        #expect(!Self.resolve(.enabled).allowsPrivilegedActions)
    }

    @Test("only ready allows privileged actions")
    func onlyReadyAllows() {
        let all: [HelperStatus] = [
            .notIncludedInThisBuild, .notInstalled, .approvalRequired, .missingFromApp, .unreachableOrUntrusted,
            .incompatible, .unavailable, .paused, .ready(activeLeaseCount: 0), .removing,
            .removalIncomplete(profiles: []), .removalNeedsAttention(.retryLimitReached),
            .removalNeedsAttention(.permanentCleanupFailure), .removalNeedsAttention(.manualRecovery),
        ]
        #expect(all.filter(\.allowsPrivilegedActions) == [.ready(activeLeaseCount: 0)])
    }

    @Test("every helper status other than ready leaves profile editing available and Connect unavailable")
    func editingSurvivesEveryHelperState() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(profiles: [profile])
        let notReady: [(HelperObservation, HelperStatus)] = [
            (HelperObservation(registration: nil, probe: nil), .notIncludedInThisBuild),
            (HelperObservation(registration: .notRegistered, probe: nil), .notInstalled),
            (HelperObservation(registration: .requiresApproval, probe: nil), .approvalRequired),
            (HelperObservation(registration: .notFound, probe: nil), .missingFromApp),
            (HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted), .unreachableOrUntrusted),
            (HelperObservation(registration: .enabled, probe: .protocolError(.protocolVersionMismatch)), .incompatible),
            (HelperObservation(registration: .unknown, probe: nil), .unavailable),
            (HelperObservation(registration: .enabled, probe: .healthy(mode: .quiescing, activeLeaseCount: 1)), .paused),
        ]
        for (index, (observation, status)) in notReady.enumerated() {
            h.status.set(observation)
            await h.model.refreshHelperStatus()
            #expect(h.model.helperStatus == status)
            #expect(h.model.profileEditingBlock == nil)
            #expect(h.model.connectControl(for: profile) == .unavailable(.helperNotReady))
            await h.model.connect(profile.id)

            let editor = ProfileEditor(model: h.model, mode: .edit(profile.id))
            editor.draft.displayName = "Renamed \(index)"
            #expect(await editor.save())
            #expect(h.model.profiles.map(\.displayName) == ["Renamed \(index)"])
        }
        #expect(h.helper.calls.isEmpty)
    }

    @Test("actions: install registers then refreshes, settings opens, check again re-reads; unoffered actions do nothing")
    func actions() async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notRegistered, probe: nil))
        #expect(h.model.helperStatus == .notInstalled)
        let reads = h.status.observeCount

        await h.model.performHelperAction(.openSystemSettings)
        #expect(h.status.openSettingsCount == 0)

        h.status.set(HelperObservation(registration: .requiresApproval, probe: nil))
        await h.model.performHelperAction(.installHelper)
        #expect(h.status.registerCount == 1)
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .approvalRequired)

        await h.model.performHelperAction(.openSystemSettings)
        #expect(h.status.openSettingsCount == 1)

        h.status.set(HelperObservation(registration: .enabled, probe: .unreachableOrUntrusted))
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus == .unreachableOrUntrusted)
        h.status.set(FixedHelperStatusSource.ready)
        let beforeCheck = h.status.observeCount
        await h.model.performHelperAction(.checkAgain)
        #expect(h.status.observeCount == beforeCheck + 1)
        #expect(h.model.helperStatus == .ready(activeLeaseCount: 0))
        // Ready offers no actions, so a second check is not performed.
        await h.model.performHelperAction(.checkAgain)
        #expect(h.status.observeCount == beforeCheck + 1)
    }
}

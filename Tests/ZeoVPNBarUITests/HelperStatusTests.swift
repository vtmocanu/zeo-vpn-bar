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
            (Self.resolve(.requiresApproval), [.openSystemSettings, .checkAgain]),
            (Self.resolve(.notFound), [.installHelper]),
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
            .notIncludedInThisBuild, .notInstalled, .approvalRequired, .notInstalled, .unreachableOrUntrusted,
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
            .notIncludedInThisBuild, .notInstalled, .approvalRequired, .unreachableOrUntrusted, .notResponding,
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
            (HelperObservation(registration: .notFound, probe: nil), .notInstalled),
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
        // Ready does not offer Check Again, so a second check is not performed.
        await h.model.performHelperAction(.checkAgain)
        #expect(h.status.observeCount == beforeCheck + 1)
    }

    @Test("a daemon without a registration record offers Install Helper and stays gated until approved and healthy")
    func notFoundCanInstall() async throws {
        let profile = try UIFixtures.profile(UIFixtures.nameA)
        let h = try await UIHarness.make(
            profiles: [profile], helperObservation: HelperObservation(registration: .notFound, probe: nil)
        )
        #expect(h.model.helperStatus == .notInstalled)
        #expect(h.model.helperStatus.actions == [.installHelper])
        #expect(h.model.profileEditingBlock == nil)
        #expect(h.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        let reads = h.status.observeCount
        h.status.set(HelperObservation(registration: .requiresApproval, probe: nil))
        await h.model.performHelperAction(.installHelper)
        #expect(h.status.registerCount == 1)
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .approvalRequired)
        #expect(!h.model.helperStatus.allowsPrivilegedActions)
        #expect(h.model.connectControl(for: profile) == .unavailable(.helperNotReady))
        h.status.set(HelperObservation(registration: .enabled, probe: nil))
        await h.model.refreshHelperStatus()
        #expect(!h.model.helperStatus.allowsPrivilegedActions)
        h.status.set(FixedHelperStatusSource.ready)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperStatus.allowsPrivilegedActions)
        #expect(h.helper.calls.isEmpty)
    }

    @Test("failed registration from notFound stays visible and offers retry without enabling privileged actions")
    func notFoundRegistrationFailure() async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notFound, probe: nil))
        h.status.replyToRegistration(.failed)
        await h.model.performHelperAction(.installHelper)
        #expect(h.status.registerCount == 1)
        #expect(h.model.helperMessage == .helperRegistrationFailed)
        #expect(h.model.helperStatus == .notInstalled)
        #expect(h.model.helperStatus.actions == [.installHelper])
        #expect(!h.model.helperStatus.allowsPrivilegedActions)
        #expect(h.helper.calls.isEmpty)
    }

    @Test("approval-required offers a manual status refresh without registering again")
    func approvalCheckAgain() async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .requiresApproval, probe: nil))
        #expect(h.model.helperStatus.actions == [.openSystemSettings, .checkAgain])
        #expect(!h.model.helperStatus.allowsPrivilegedActions)
        let reads = h.status.observeCount
        h.status.set(FixedHelperStatusSource.ready)
        await h.model.performHelperAction(.checkAgain)
        #expect(h.status.observeCount == reads + 1)
        #expect(h.model.helperStatus == .ready(activeLeaseCount: 0))
        #expect(h.status.registerCount == 0)
        #expect(h.helper.calls.isEmpty)
    }

    @Test("a thrown register call is resolved by the observed approval or healthy status",
          arguments: [HelperObservation(registration: .requiresApproval, probe: nil), FixedHelperStatusSource.ready])
    func registrationRecordedDespiteError(observed: HelperObservation) async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notFound, probe: nil))
        h.status.replyToRegistration(.failed)
        h.status.set(observed)
        await h.model.performHelperAction(.installHelper)
        #expect(h.status.registerCount == 1)
        #expect(h.model.helperMessage == nil)
        #expect(h.model.helperStatus == HelperStatus.resolve(registration: observed.registration, probe: observed.probe))
        #expect(h.model.helperStatus.allowsPrivilegedActions == (observed.registration == .enabled))
    }

    @Test("failed registration remains an error when the observed service is absent or unavailable",
          arguments: [HelperRegistrationObservation.notFound, .notRegistered, .unknown, .enabled])
    func genuineRegistrationFailure(registration: HelperRegistrationObservation) async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notFound, probe: nil))
        h.status.replyToRegistration(.failed)
        h.status.set(HelperObservation(registration: registration, probe: nil))
        await h.model.performHelperAction(.installHelper)
        #expect(h.model.helperMessage == .helperRegistrationFailed)
        #expect(!h.model.helperStatus.allowsPrivilegedActions)
        if registration == .notFound || registration == .notRegistered {
            #expect(h.model.helperStatus.actions == [.installHelper])
        }
    }

    @Test("a later status refresh clears a stale registration failure only when approval is recorded or health is ready",
          arguments: [HelperObservation(registration: .requiresApproval, probe: nil), FixedHelperStatusSource.ready])
    func laterRefreshClearsRegistrationFailure(observed: HelperObservation) async throws {
        let h = try await UIHarness.make(helperObservation: HelperObservation(registration: .notFound, probe: nil))
        h.status.replyToRegistration(.failed)
        await h.model.performHelperAction(.installHelper)
        #expect(h.model.helperMessage == .helperRegistrationFailed)
        h.status.set(observed)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperMessage == nil)
        #expect(h.status.registerCount == 1)
    }

    @Test("status refresh preserves non-registration messages even when approval or health is observed",
          arguments: [HelperObservation(registration: .requiresApproval, probe: nil), FixedHelperStatusSource.ready])
    func refreshPreservesOtherMessages(observed: HelperObservation) async throws {
        let h = try await UIHarness.make()
        h.model.helperMessage = .helperRemovalBusy
        h.status.set(observed)
        await h.model.refreshHelperStatus()
        #expect(h.model.helperMessage == .helperRemovalBusy)
    }
}

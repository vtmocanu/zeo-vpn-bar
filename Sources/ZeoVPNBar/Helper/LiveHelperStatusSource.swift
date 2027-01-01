// Only this file and Composition/SystemLoginItem.swift may name the platform
// service-management API in this target. Both compile only with the live helper
// flag, supplied explicitly by the signed local build task and omitted by the
// default configurations.
#if ZEOVPN_LIVE_XPC
import HelperClient
import PrivilegedIPC
import ServiceManagement

struct LiveHelperStatusSource: HelperStatusSource {
    /// Nil when the client could not be constructed; probing then reports the
    /// helper unreachable.
    let client: PrivilegedHelperClient?

    func observe() async -> HelperObservation {
        let registration = Self.observation(HelperRegistration.status)
        guard registration == .enabled else {
            return HelperObservation(registration: registration, probe: nil)
        }
        return HelperObservation(registration: registration, probe: await probe())
    }

    func register() async -> HelperRegistrationResult {
        do {
            try HelperRegistration.register()
            return .submitted
        } catch {
            return .failed
        }
    }

    @MainActor func openSystemSettings() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// Registration being enabled is not enough: privileged actions need a
    /// successful negotiate and health reply.
    private func probe() async -> HelperProbeOutcome {
        guard let client else { return .unreachableOrUntrusted }
        do {
            try await client.negotiate()
            let health = try await client.health()
            return await client.canStartEngines
                ? .healthy(mode: health.mode, activeLeaseCount: health.activeLeaseCount)
                : .outdated(mode: health.mode, activeLeaseCount: health.activeLeaseCount)
        } catch let error as PrivilegedHelperClientError {
            switch error {
            case .helperUnavailableOrUntrusted: return .unreachableOrUntrusted
            case .protocolError(let payload): return .protocolError(payload.code)
            case .malformedResponse: return .malformedResponse
            case .requestIDMismatch: return .requestIDMismatch
            }
        } catch {
            return .unreachableOrUntrusted
        }
    }

    private static func observation(_ status: SMAppService.Status) -> HelperRegistrationObservation {
        switch status {
        case .notRegistered: return .notRegistered
        case .enabled: return .enabled
        case .requiresApproval: return .requiresApproval
        case .notFound: return .notFound
        @unknown default: return .unknown
        }
    }
}
#endif

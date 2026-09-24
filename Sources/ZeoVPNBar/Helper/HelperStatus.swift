import PrivilegedIPC

/// The service-registration status the app observed for its bundled helper.
/// UI-owned so status resolution never names a platform type.
enum HelperRegistrationObservation: Equatable, Sendable {
    case notRegistered
    case enabled
    case requiresApproval
    case notFound
    /// A status this build does not know.
    case unknown
}

/// The outcome of negotiating with the helper and asking for its health.
enum HelperProbeOutcome: Equatable, Sendable {
    /// Any transport failure: missing, unreachable, or untrusted look the same.
    case unreachableOrUntrusted
    case protocolError(PrivilegedIPCErrorCode)
    case malformedResponse
    case requestIDMismatch
    case healthy(mode: HelperMode, activeLeaseCount: UInt16)
}

/// One observation of the helper. A nil `registration` means the live helper
/// lane is not compiled into this build.
struct HelperObservation: Equatable, Sendable {
    let registration: HelperRegistrationObservation?
    let probe: HelperProbeOutcome?
}

/// What a registration request returned. The platform error is not kept: the
/// status read afterwards is what the UI shows.
enum HelperRegistrationResult: Equatable, Sendable {
    case submitted
    case failed
}

/// The one action a helper status offers.
enum HelperAction: Equatable, Sendable {
    case installHelper
    case openSystemSettings
    case checkAgain

    var title: String {
        switch self {
        case .installHelper: return "Install Helper…"
        case .openSystemSettings: return "Open System Settings"
        case .checkAgain: return "Check Again"
        }
    }
}

/// The one actionable helper status the UI shows (PRD "Approve or deny the
/// helper"). Profile editing never depends on it; only `.ready` allows
/// privileged actions.
enum HelperStatus: Equatable, Sendable {
    case notIncludedInThisBuild
    case notInstalled
    case approvalRequired
    case missingFromApp
    case unreachableOrUntrusted
    case incompatible
    case unavailable
    case paused
    case ready(activeLeaseCount: UInt16)

    static func resolve(registration: HelperRegistrationObservation?, probe: HelperProbeOutcome?) -> HelperStatus {
        guard let registration else { return .notIncludedInThisBuild }
        switch registration {
        case .notRegistered:
            return .notInstalled
        case .requiresApproval:
            return .approvalRequired
        case .notFound:
            return .missingFromApp
        case .unknown:
            return .unavailable
        case .enabled:
            break
        }
        guard let probe else { return .unavailable }
        switch probe {
        case .unreachableOrUntrusted:
            return .unreachableOrUntrusted
        case .protocolError(.noCommonProtocolVersion), .protocolError(.protocolVersionMismatch):
            return .incompatible
        case .protocolError, .malformedResponse, .requestIDMismatch:
            return .unavailable
        case .healthy(let mode, let count):
            switch mode {
            case .quiescing: return .paused
            case .active: return .ready(activeLeaseCount: count)
            }
        }
    }

    var allowsPrivilegedActions: Bool {
        if case .ready = self { return true }
        return false
    }

    var actions: [HelperAction] {
        switch self {
        case .notIncludedInThisBuild, .missingFromApp, .paused, .ready:
            return []
        case .notInstalled:
            return [.installHelper]
        case .approvalRequired, .incompatible:
            return [.openSystemSettings]
        case .unreachableOrUntrusted:
            return [.openSystemSettings, .checkAgain]
        case .unavailable:
            return [.checkAgain]
        }
    }

    /// A short form for the menu.
    var title: String {
        switch self {
        case .notIncludedInThisBuild: return "Helper: not included in this build"
        case .notInstalled: return "Helper: not installed"
        case .approvalRequired: return "Helper: approval required"
        case .missingFromApp: return "Helper: missing from the app"
        case .unreachableOrUntrusted: return "Helper: unreachable or untrusted"
        case .incompatible: return "Helper: incompatible version"
        case .unavailable: return "Helper: unavailable"
        case .paused: return "Helper: paused"
        case .ready: return "Helper: ready"
        }
    }

    var summary: String {
        switch self {
        case .notIncludedInThisBuild:
            return "The privileged helper is not part of this build. Profile editing is available; connecting is not."
        case .notInstalled:
            return "The privileged helper is not installed. Connecting needs it to manage network resources."
        case .approvalRequired:
            return "The privileged helper is waiting for approval in System Settings."
        case .missingFromApp:
            return "The privileged helper is missing from the app. Reinstall the app."
        case .unreachableOrUntrusted:
            return "The privileged helper is unreachable or not trusted."
        case .incompatible:
            return "The installed privileged helper is incompatible with this version of the app."
        case .unavailable:
            return "The privileged helper is unavailable."
        case .paused:
            return "The privileged helper is paused. Privileged actions are unavailable."
        case .ready(let count):
            return count == 1 ? "The privileged helper is ready (1 active lease)." : "The privileged helper is ready (\(count) active leases)."
        }
    }
}

/// Where helper status comes from. The live source exists only when the live
/// helper lane is compiled; every other build uses ``HelperNotIncludedSource``.
protocol HelperStatusSource: Sendable {
    func observe() async -> HelperObservation
    func register() async -> HelperRegistrationResult
    @MainActor func openSystemSettings()
}

/// The source for builds without the live helper lane: it reports that the
/// helper is not part of the build and offers no action.
struct HelperNotIncludedSource: HelperStatusSource {
    func observe() async -> HelperObservation {
        HelperObservation(registration: nil, probe: nil)
    }

    func register() async -> HelperRegistrationResult {
        .failed
    }

    @MainActor func openSystemSettings() {}
}

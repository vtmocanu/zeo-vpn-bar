import Foundation

/// Which verification a build performs. Fixed at compile time: only a
/// development build of this module selects the ad hoc path.
public enum RunnerVerificationPath: Sendable {
    case signed
    case adHoc
}

/// Why a runner failed verification. Every case maps to `runnerUntrusted`.
public enum RunnerVerificationFailure: Error, Equatable, Sendable {
    case identityNotInstalled
    case teamIDMissing
    case requirementInvalid
    case codeInvalid(status: Int32)
    case hardenedRuntimeMissing
    case entitlementsPresent
    case processUnavailable
}

/// Verifies the OpenConnect runner, for both the app and the helper.
///
/// M1 stub, failing closed: every verification throws.
public struct RunnerVerifier: Sendable {
    #if ZEOVPN_ADHOC_RUNNER
    public static let path = RunnerVerificationPath.adHoc
    /// Frozen marker whose bytes identify an executable built with the ad hoc
    /// path. `RunnerIdentityRegistry.install` stores it, so it stays in every
    /// executable that calls `install`.
    static let adHocBuildMarker: StaticString? = "ZEOVPN-ADHOC-RUNNER-VERIFIER-v1"
    #else
    public static let path = RunnerVerificationPath.signed
    static let adHocBuildMarker: StaticString? = nil
    #endif

    private let identity: RunnerCodeIdentity

    public init(identity: RunnerCodeIdentity) {
        self.identity = identity
    }

    /// A verifier for the installed identity. Throws `identityNotInstalled`
    /// when nothing is installed.
    public static func installed() throws -> RunnerVerifier {
        guard let identity = RunnerIdentityRegistry.installed else {
            throw RunnerVerificationFailure.identityNotInstalled
        }
        return RunnerVerifier(identity: identity)
    }

    /// Verifies a running process by its kernel-recorded code identity.
    public func verifyRunningProcess(_ processID: pid_t) throws {
        try failClosed()
    }

    /// Verifies a staged executable on disk.
    public func verifyStagedExecutable(at url: URL) throws {
        try failClosed()
    }

    private func failClosed() throws {
        if Self.path == .signed, identity.teamID == nil {
            throw RunnerVerificationFailure.teamIDMissing
        }
        throw RunnerVerificationFailure.requirementInvalid
    }
}

import Foundation
import Security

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

/// Verifies a runner, for both the app and the helper.
///
/// One code requirement is built from the compiled-in identity. The signed
/// path requires an Apple anchor, the identity's Team ID, the runner
/// identifier and one of the per-architecture code-directory hashes; the ad
/// hoc path requires only the hashes. Either way the validated code must also
/// carry the hardened-runtime flag and no entitlements. Only the choice of
/// path depends on the build; building the requirement and checking the
/// flags are compiled in every configuration.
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
    private let verificationPath: RunnerVerificationPath

    public init(identity: RunnerCodeIdentity) {
        self.init(identity: identity, path: Self.path)
    }

    /// A verifier for an explicit path, so tests of a debug build can drive
    /// the signed path too. Production code uses the build's path.
    init(identity: RunnerCodeIdentity, path: RunnerVerificationPath) {
        self.identity = identity
        verificationPath = path
    }

    /// A verifier for the installed identity of this kind. Throws
    /// `identityNotInstalled` when there is none.
    public static func installed(_ kind: RunnerKind = .openConnect) throws -> RunnerVerifier {
        guard let identity = RunnerIdentityRegistry.identity(of: kind) else {
            throw RunnerVerificationFailure.identityNotInstalled
        }
        return RunnerVerifier(identity: identity)
    }

    /// Verifies a running, unreaped process by its kernel-recorded code
    /// identity: the guest lookup by process ID, then strict validation of
    /// that dynamic code object against the requirement. A process whose
    /// executable file no longer matches what the kernel loaded fails here.
    public func verifyRunningProcess(_ processID: pid_t) throws {
        let requirement = try makeRequirement()
        let attributes = [kSecGuestAttributePid: NSNumber(value: processID)] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else {
            throw RunnerVerificationFailure.processUnavailable
        }
        var error: Unmanaged<CFError>?
        let status = SecCodeCheckValidityWithErrors(
            code,
            SecCSFlags(rawValue: kSecCSStrictValidate),
            requirement,
            &error
        )
        error?.release()
        guard status == errSecSuccess else {
            throw RunnerVerificationFailure.codeInvalid(status: status)
        }
        // SecCode.h: the signing-information call takes a Code object as well
        // as a StaticCode one; for a Code object part of what it returns is
        // read from disk, which the validity check above has just matched
        // against the running code. The pinned hash binds the flags anyway.
        try checkSigningFlags(unsafeBitCast(code, to: SecStaticCode.self))
    }

    /// Verifies an executable on disk, every architecture slice, with strict
    /// validation.
    public func verifyStagedExecutable(at url: URL) throws {
        let requirement = try makeRequirement()
        var staticCode: SecStaticCode?
        let created = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode)
        guard created == errSecSuccess, let staticCode else {
            throw RunnerVerificationFailure.codeInvalid(status: created)
        }
        var error: Unmanaged<CFError>?
        let status = SecStaticCodeCheckValidityWithErrors(
            staticCode,
            SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures),
            requirement,
            &error
        )
        error?.release()
        guard status == errSecSuccess else {
            throw RunnerVerificationFailure.codeInvalid(status: status)
        }
        try checkSigningFlags(staticCode)
    }

    // MARK: Requirement

    /// The requirement source for this verifier's identity and path. The
    /// hashes are validated 40-character lowercase hex and the Team ID 10
    /// characters of A-Z and 0-9, so nothing here needs quoting.
    static func requirementText(for identity: RunnerCodeIdentity, path: RunnerVerificationPath) throws -> String {
        let hashes = RunnerArchitecture.allCases.compactMap { identity.codeDirectoryHashes[$0] }
        guard hashes.count == RunnerArchitecture.allCases.count else {
            throw RunnerVerificationFailure.requirementInvalid
        }
        let hashClause = hashes.map { "cdhash H\"\($0.hex)\"" }.joined(separator: " or ")
        switch path {
        case .adHoc:
            return hashClause
        case .signed:
            // Never build a requirement with an empty Team ID.
            guard let teamID = identity.teamID else {
                throw RunnerVerificationFailure.teamIDMissing
            }
            return "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
                + " and identifier \"\(identity.kind.identifier)\" and (\(hashClause))"
        }
    }

    private func makeRequirement() throws -> SecRequirement {
        let text = try Self.requirementText(for: identity, path: verificationPath)
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement
        else {
            throw RunnerVerificationFailure.requirementInvalid
        }
        return requirement
    }

    // MARK: Flags and entitlements

    /// Requires the hardened-runtime flag and no entitlements, read from the
    /// validated code object. An absent entitlements blob counts as none.
    private func checkSigningFlags(_ code: SecStaticCode) throws {
        var information: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSRequirementInformation)
        let status = SecCodeCopySigningInformation(code, flags, &information)
        guard status == errSecSuccess, let dictionary = information as? [String: Any] else {
            throw RunnerVerificationFailure.codeInvalid(status: status)
        }
        try Self.checkSigningInformation(dictionary)
    }

    static func checkSigningInformation(_ dictionary: [String: Any]) throws {
        let signatureFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        guard signatureFlags & SecCodeSignatureFlags.runtime.rawValue != 0 else {
            throw RunnerVerificationFailure.hardenedRuntimeMissing
        }
        if let entitlements = dictionary[kSecCodeInfoEntitlementsDict as String] as? NSDictionary,
           entitlements.count > 0 {
            throw RunnerVerificationFailure.entitlementsPresent
        }
        if dictionary[kSecCodeInfoEntitlementsDict as String] == nil,
           let blob = dictionary[kSecCodeInfoEntitlements as String] as? Data,
           !blob.isEmpty {
            // Entitlements in a non-dictionary form still count.
            throw RunnerVerificationFailure.entitlementsPresent
        }
    }
}

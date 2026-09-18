import Foundation
import Security

public struct ValidatedPeerCodeSigningRequirement: Equatable, Sendable {
    public let value: String

    fileprivate init(value: String) {
        self.value = value
    }
}

public enum PeerCodeSigningRequirementError: Error, Equatable, Sendable {
    case missingInfoValue
    case invalidTeamID
    case unexpectedRequirement
    case invalidRequirementSyntax
}

public enum PeerCodeSigningRequirements {
    public static let appIdentifier = "io.github.vtmocanu.zeo-vpn-bar"
    public static let helperIdentifier = "io.github.vtmocanu.zeo-vpn-bar.helper"
    public static let machServiceName = helperIdentifier
    public static let developmentTeamBuildSetting = "$(DEVELOPMENT_TEAM)"
    public static let authorizedHelperInfoKey = "ZeoVPNAuthorizedHelperRequirement"
    public static let authorizedClientInfoKey = "ZeoVPNAuthorizedClientRequirement"

    public static let forbiddenEntitlements = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.allow-jit",
    ]

    public static let authorizedClientTemplate = requirementTemplate(identifier: appIdentifier)
    public static let authorizedHelperTemplate = requirementTemplate(identifier: helperIdentifier)

    public static func authorizedHelper(
        in bundle: Bundle = .main
    ) throws -> ValidatedPeerCodeSigningRequirement {
        try load(
            infoKey: authorizedHelperInfoKey,
            template: authorizedHelperTemplate,
            from: bundle
        )
    }

    public static func authorizedClient(
        in bundle: Bundle = .main
    ) throws -> ValidatedPeerCodeSigningRequirement {
        try load(
            infoKey: authorizedClientInfoKey,
            template: authorizedClientTemplate,
            from: bundle
        )
    }

    static func validateExpandedRequirement(
        _ value: String,
        template: String
    ) throws -> ValidatedPeerCodeSigningRequirement {
        guard let placeholderRange = template.range(of: developmentTeamBuildSetting) else {
            throw PeerCodeSigningRequirementError.unexpectedRequirement
        }

        let prefix = String(template[..<placeholderRange.lowerBound])
        let suffix = String(template[placeholderRange.upperBound...])
        guard value.hasPrefix(prefix), value.hasSuffix(suffix) else {
            throw PeerCodeSigningRequirementError.unexpectedRequirement
        }

        let teamID = String(value.dropFirst(prefix.count).dropLast(suffix.count))
        let teamBytes = Array(teamID.utf8)
        guard teamBytes.count == 10,
              teamBytes.allSatisfy({
                  (48...57).contains($0) || (65...90).contains($0)
              })
        else {
            throw PeerCodeSigningRequirementError.invalidTeamID
        }

        let expected = template.replacingOccurrences(
            of: developmentTeamBuildSetting,
            with: teamID
        )
        guard value == expected else {
            throw PeerCodeSigningRequirementError.unexpectedRequirement
        }

        var requirement: SecRequirement?
        let status = SecRequirementCreateWithString(
            value as CFString,
            SecCSFlags(rawValue: 0),
            &requirement
        )
        guard status == errSecSuccess, requirement != nil else {
            throw PeerCodeSigningRequirementError.invalidRequirementSyntax
        }

        return ValidatedPeerCodeSigningRequirement(value: value)
    }

    private static func load(
        infoKey: String,
        template: String,
        from bundle: Bundle
    ) throws -> ValidatedPeerCodeSigningRequirement {
        guard let value = bundle.object(forInfoDictionaryKey: infoKey) as? String else {
            throw PeerCodeSigningRequirementError.missingInfoValue
        }
        return try validateExpandedRequirement(value, template: template)
    }

    private static func requirementTemplate(identifier: String) -> String {
        "anchor apple generic "
            + "and identifier \"\(identifier)\" "
            + "and certificate leaf[subject.OU] = \"\(developmentTeamBuildSetting)\" "
            + "and ! entitlement[\"com.apple.security.get-task-allow\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-unsigned-executable-memory\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.disable-executable-page-protection\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-jit\"] exists"
    }
}

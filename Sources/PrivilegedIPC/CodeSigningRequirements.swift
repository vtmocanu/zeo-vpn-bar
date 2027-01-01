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
    case invalidAppIdentifier
    case unexpectedRequirement
    case invalidRequirementSyntax
}

public enum PeerCodeSigningRequirements {
    /// The app's identifier in this project's own builds. A build signed with
    /// another Apple account may name its own (`authorizedClient`).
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
        try validateExpandedRequirement(
            infoValue(authorizedHelperInfoKey, in: bundle),
            template: authorizedHelperTemplate
        )
    }

    public static func authorizedClient(
        in bundle: Bundle = .main
    ) throws -> ValidatedPeerCodeSigningRequirement {
        try validateExpandedClientRequirement(infoValue(authorizedClientInfoKey, in: bundle))
    }

    /// The requirement on a helper of the same team as `client`, which the
    /// helper itself has no Info.plist value for.
    public static func authorizedHelper(
        forTeamOf client: ValidatedPeerCodeSigningRequirement
    ) throws -> ValidatedPeerCodeSigningRequirement {
        // Both texts differ only in the identifier, and a validated one starts
        // with the clause and holds no quote inside the identifier.
        let rest = client.value.dropFirst(identifierClause.count).drop { $0 != "\"" }
        return try validateExpandedRequirement(identifierClause + helperIdentifier + rest, template: authorizedHelperTemplate)
    }

    /// The helper's requirement on the app. The app's identifier belongs to the
    /// Apple account that builds it, so it is read from the helper's signed
    /// Info.plist like the Team ID. It is checked byte by byte, so it cannot hold
    /// a quote, and the whole text must then equal the template for that one name.
    static func validateExpandedClientRequirement(
        _ value: String
    ) throws -> ValidatedPeerCodeSigningRequirement {
        let bytes = Array(value.utf8)
        guard bytes.starts(with: identifierClause.utf8) else {
            throw PeerCodeSigningRequirementError.unexpectedRequirement
        }
        let identifier = String(
            decoding: bytes.dropFirst(identifierClause.utf8.count).prefix { $0 != UInt8(ascii: "\"") },
            as: UTF8.self
        )
        guard isAllowedAppIdentifier(identifier) else {
            throw PeerCodeSigningRequirementError.invalidAppIdentifier
        }
        return try validateExpandedRequirement(value, template: requirementTemplate(identifier: identifier))
    }

    /// `check_app_identifier` in Scripts/app-integration-provisioning.sh applies
    /// the same rules at build time. Names below our own belong to the helper, the
    /// runner and the command-line tool and are never an app.
    static func isAllowedAppIdentifier(_ identifier: String) -> Bool {
        guard identifier.utf8.count <= 155, identifier.utf8.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)
                || $0 == UInt8(ascii: "-") || $0 == UInt8(ascii: ".")
        }) else { return false }
        if identifier == appIdentifier { return true }
        let lowercased = identifier.lowercased()
        guard lowercased != appIdentifier, !lowercased.hasPrefix(appIdentifier + ".") else { return false }
        let parts = identifier.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy {
            !$0.isEmpty && !$0.hasPrefix("-") && !$0.hasSuffix("-")
        }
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

    private static func infoValue(_ key: String, in bundle: Bundle) throws -> String {
        guard let value = bundle.object(forInfoDictionaryKey: key) as? String else {
            throw PeerCodeSigningRequirementError.missingInfoValue
        }
        return value
    }

    private static let identifierClause = "anchor apple generic and identifier \""

    private static func requirementTemplate(identifier: String) -> String {
        identifierClause + "\(identifier)\" "
            + "and certificate leaf[subject.OU] = \"\(developmentTeamBuildSetting)\" "
            + "and ! entitlement[\"com.apple.security.get-task-allow\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.disable-library-validation\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-unsigned-executable-memory\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.disable-executable-page-protection\"] exists "
            + "and ! entitlement[\"com.apple.security.cs.allow-jit\"] exists"
    }
}

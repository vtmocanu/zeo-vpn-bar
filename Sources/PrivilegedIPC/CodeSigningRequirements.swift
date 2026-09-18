public enum PeerCodeSigningRequirements {
    public static let appIdentifier = "io.github.vtmocanu.zeo-vpn-bar"
    public static let helperIdentifier = "io.github.vtmocanu.zeo-vpn-bar.helper"
    public static let machServiceName = helperIdentifier
    public static let developmentTeamBuildSetting = "$(DEVELOPMENT_TEAM)"

    public static let forbiddenEntitlements = [
        "com.apple.security.get-task-allow",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.allow-jit",
    ]

    public static let authorizedClient = requirement(identifier: appIdentifier)
    public static let authorizedHelper = requirement(identifier: helperIdentifier)

    private static func requirement(identifier: String) -> String {
        """
        anchor apple generic
        and identifier "\(identifier)"
        and certificate leaf[subject.OU] = "\(developmentTeamBuildSetting)"
        and ! entitlement["com.apple.security.get-task-allow"] exists
        and ! entitlement["com.apple.security.cs.disable-library-validation"] exists
        and ! entitlement["com.apple.security.cs.allow-dyld-environment-variables"] exists
        and ! entitlement["com.apple.security.cs.allow-unsigned-executable-memory"] exists
        and ! entitlement["com.apple.security.cs.disable-executable-page-protection"] exists
        and ! entitlement["com.apple.security.cs.allow-jit"] exists
        """
    }
}

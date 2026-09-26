import VPNCore

/// A neutral second-factor form for tests that emit or compare an engine
/// challenge.
enum GatewayAuthFormFixture {
    static let challenge: GatewayAuthForm = {
        // Fixed valid values; construction cannot fail.
        let field = try! GatewayAuthForm.Field(
            name: GatewayAuthFieldName(rawValue: "answer")!,
            label: "Enter the code",
            kind: .password
        )
        return try! GatewayAuthForm(
            promptID: ChallengePromptID(rawValue: 1)!,
            formID: GatewayFormID(rawValue: GatewayAuthForm.challengeFormID)!,
            message: "Enter the code",
            banner: nil,
            errorText: nil,
            fields: [field]
        )
    }()
}

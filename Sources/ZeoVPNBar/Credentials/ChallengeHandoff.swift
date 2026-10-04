import VPNCore

/// Transfers one response into its submitting task. The main actor creates
/// it and only that task takes it; no model or view retains the box.
final class ChallengeHandoff: @unchecked Sendable {
    private var response: ChallengeResponse?

    init(_ response: consuming ChallengeResponse) {
        self.response = .some(response)
    }

    func take() -> ChallengeResponse? { response.take() }
}

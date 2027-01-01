import Observation
import OpenConnectEngine
import ProfileStore
import VPNCore
import VPNRuntime

/// One review of a server whose key failed the pin check. It looks again,
/// because the failed attempt does not say which key it saw.
@MainActor @Observable
final class ServerKeyReview: Identifiable {
    enum Phase: Equatable {
        case looking
        case failed(ServerKeyLookFailure)
        /// The server shows the saved key now.
        case sameKey
        case changed(ServerKeyReport)
        case saving
        /// Nothing was changed.
        case refused(UIMessage)
    }

    nonisolated static let title = "Server key changed"
    static let intent = "A trusted certificate does not prove that this change was intended. Ask your IT team if you did not expect it."
    static let approvalNote = "The saved password is asked again. VPN DNS may need your approval again."
    nonisolated static let notTrusted = "Zeo does not offer to trust a changed key that macOS does not trust. "
        + "Get the new pin from your VPN administrator and enter it in the profile."
    static let sameKey = "The key this server shows now is the saved one. Nothing was changed."

    private(set) var phase = Phase.looking
    let savedPin: ServerPin
    /// The profile the review started from.
    private let profile: VPNProfile
    private let endpoint: VPNEndpoint
    @ObservationIgnored private let model: AppModel
    @ObservationIgnored private var look: Task<Void, Never>?

    /// Nil for a profile the review is not made for: it needs one server, one
    /// pin and no portal.
    init?(model: AppModel, profile: VPNProfile) {
        guard let pin = Self.reviewedPin(of: profile), let endpoint = profile.endpoints.first else { return nil }
        self.model = model
        self.profile = profile
        self.endpoint = endpoint
        savedPin = pin
    }

    static func reviewedPin(of profile: VPNProfile) -> ServerPin? {
        guard case .openConnect(let settings)? = profile.backendExtension, profile.endpoints.count == 1,
              settings.serverPins.count == 1, settings.gpEntry != .portal else { return nil }
        return settings.serverPins.first
    }

    /// Only a new key that macOS trusts for this host can be approved here.
    var canApprove: Bool {
        guard case .changed(let report) = phase else { return false }
        return report.opinion == .trusted
    }

    func start() {
        guard look == nil else { return }
        look = Task { [model, endpoint] in
            let result = await model.dependencies.lookAtServerKey(endpoint)
            guard !Task.isCancelled else { return }
            switch result {
            case .failure(let failure): phase = .failed(failure)
            case .success(let report) where report.endpoint != endpoint: phase = .failed(.runnerFailed)
            case .success(let report): phase = report.pin == savedPin ? .sameKey : .changed(report)
            }
        }
    }

    func cancel() { look?.cancel() }

    /// Replaces the saved pin by the shown one, once, and connects. It counts
    /// from the press itself. The result is true when the pin was saved.
    func approve() -> Task<Bool, Never> {
        guard canApprove, case .changed(let report) = phase else { return Task { false } }
        phase = .saving
        model.serverKeyApprovals += 1
        return Task {
            let result = await model.replaceServerPin(of: profile, with: report.pin)
            model.serverKeyApprovals -= 1
            switch result {
            case .success(let saved):
                Task { [model] in await model.connectOnceChecked(saved) }
                return true
            case .failure(let refusal):
                phase = .refused(refusal.message)
                return false
            }
        }
    }
}

struct ServerPinRefusal: Error, Equatable {
    let message: UIMessage
}

extension AppModel {
    func offersKeyReview(_ profile: VPNProfile) -> Bool {
        runtimeStates[profile.id] == .failed(.pinMismatch) && ServerKeyReview.reviewedPin(of: profile) != nil
            && profileEditingBlock == nil && connectControl(for: profile) == .connect
    }

    /// Replaces the one pin of `expected` and nothing else. The store refuses
    /// if the stored settings are no longer those.
    func replaceServerPin(of expected: VPNProfile, with pin: ServerPin) async -> Result<VPNProfile, ServerPinRefusal> {
        if let block = profileEditingBlock { return .failure(.init(message: .profileEditingBlocked(block))) }
        reconnect.endSequence(expected.id)
        reconnect.withdrawLoginStart(expected.id)
        readinessGeneration &+= 1
        profileReadiness[expected.id] = nil
        do {
            let saved = try await profileStore.update(expected) { try $0.replacingServerPins([pin]) }
            await reloadLists()
            return .success(saved)
        } catch {
            await reloadReadiness()
            return .failure(.init(message: (error as? ProfileStoreError).map(UIMessage.profileStore) ?? .unexpected))
        }
    }
}

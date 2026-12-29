import Observation
import VPNCore
import VPNRuntime

/// Runs a popover row's actions and keeps why the last one was refused. Only
/// refusals of the popover's own actions are kept: the model's profile
/// messages also hold those of the window.
@MainActor @Observable
final class PopoverActions {
    enum Action: Equatable, Sendable {
        case connect
        /// Cancels an attempt or disconnects a tunnel.
        case disconnect
        case tryAgain
        case retryCleanup
    }

    private struct Refusal {
        let message: UIMessage
        /// The state revision the action started in.
        let revision: UInt64
    }

    @ObservationIgnored private let model: AppModel
    /// The latest action per profile; an earlier one reports nothing.
    @ObservationIgnored private var latest: [ProfileID: UInt64] = [:]
    private var refusals: [ProfileID: Refusal] = [:]

    init(model: AppModel) {
        self.model = model
    }

    func perform(_ action: Action, on id: ProfileID) async {
        await track(id) { [model] in
            switch action {
            case .connect:
                if case .refused(let refusal)? = await model.connect(id) { return refusal }
                return nil
            case .disconnect:
                await model.disconnect(id)
                return nil
            case .tryAgain:
                return await model.retryCredentialAccess(id)
            case .retryCleanup:
                return await model.retryCleanup(id)
            }
        }
    }

    /// Runs one action and keeps its refusal, unless a later action started
    /// meanwhile. The refusal belongs to the state the action started in.
    func track(_ id: ProfileID, _ run: @MainActor () async -> UIMessage?) async {
        let revision = model.runtimeStateRevisions[id, default: 0]
        let sequence = latest[id, default: 0] &+ 1
        latest[id] = sequence
        refusals[id] = nil
        let message = await run()
        guard latest[id] == sequence else { return }
        refusals[id] = message.map { Refusal(message: $0, revision: revision) }
    }

    /// The refusal to show, until the state the action started in ends.
    func refusal(for id: ProfileID) -> String? {
        guard let refusal = refusals[id], refusal.revision == model.runtimeStateRevisions[id, default: 0] else { return nil }
        return refusal.message.text
    }
}

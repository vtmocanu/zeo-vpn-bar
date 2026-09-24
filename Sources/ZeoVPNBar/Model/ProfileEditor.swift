import Observation
import VPNCore

/// The editor for one create or edit. The draft is kept exactly as typed
/// until a save succeeds.
@MainActor @Observable
final class ProfileEditor {
    let mode: ProfileEditorMode
    var draft: ProfileDraft
    private(set) var fieldErrors: [ProfileField: ProfileFieldError] = [:]
    private(set) var formMessage: UIMessage?
    private(set) var saving = false
    @ObservationIgnored private let model: AppModel

    init(model: AppModel, mode: ProfileEditorMode) {
        self.model = model
        self.mode = mode
        if case .edit(let id) = mode, let profile = model.profiles.first(where: { $0.id == id }) {
            draft = ProfileDraft(profile)
        } else {
            draft = ProfileDraft()
        }
    }

    /// Edits of a profile with an attempt in progress apply to the next one.
    var appliesOnNextConnect: Bool {
        guard case .edit(let id) = mode else { return false }
        return model.runtimeStates[id]?.attemptID != nil
    }

    func addEndpoint() {
        draft.endpoints.append(ProfileDraft.Endpoint())
    }

    func removeEndpoint(at index: Int) {
        guard draft.endpoints.indices.contains(index) else { return }
        draft.endpoints.remove(at: index)
        // Row errors are keyed by index, so shown errors are recomputed.
        if !fieldErrors.isEmpty {
            fieldErrors = ProfileDraftValidator.validate(draft).errors
        }
    }

    /// Validates, then saves. Returns true only when the profile was saved.
    func save() async -> Bool {
        guard !saving else { return false }
        fieldErrors = ProfileDraftValidator.validate(draft).errors
        formMessage = nil
        guard fieldErrors.isEmpty else { return false }
        saving = true
        defer { saving = false }
        switch await model.save(draft, mode: mode) {
        case .saved:
            return true
        case .invalid:
            fieldErrors = ProfileDraftValidator.validate(draft).errors
            return false
        case .failed(let message):
            formMessage = message
            return false
        }
    }
}

import AppControl
import ProfileStore
import VPNCore

/// `zeovpn profile rename` (issue #86): writes a profile's new name and
/// nothing else of it. It does not go through ``save(_:mode:onStored:)``, which
/// builds the profile again from a draft.
extension AppModel {
    /// Whether an open editor could still save its older copy of this profile.
    func isBeingEdited(_ id: ProfileID) -> Bool {
        openEditors.contains { $0.editor?.mayWrite(id) == true }
    }

    /// The one way to open the editor of a saved profile; nil while its new
    /// name is being saved.
    func editor(for id: ProfileID) -> ProfileEditor? {
        renaming.contains(id) ? nil : ProfileEditor(model: self, mode: .edit(id))
    }

    /// The same with `name` typed and added, as the user would do it: nothing
    /// is saved, and a name that is refused stays in the field with the reason.
    func editor(for id: ProfileID, adding name: DNSDomain) -> ProfileEditor? {
        guard let editor = editor(for: id) else { return nil }
        editor.opensAt = .routes
        editor.typedDomain = name.rawValue
        editor.addTypedDomain()
        return editor
    }

    func controlRenameProfile(
        _ selector: String, to newName: String, stillWanted: @escaping @Sendable () -> Bool = { true }
    ) async -> ControlAnswer {
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        if storeStatus == .loading { return .refusal(ControlError(.notReady)) }
        // Before the lookup: without its storage the app lists no profiles.
        if let block = profileEditingBlock { return Self.renameRefusal(block.text) }
        let profile: VPNProfile
        switch resolveControlProfile(selector) {
        case .found(let found): profile = found
        case .refused(let error): return .refusal(error)
        }
        let id = profile.id
        guard (try? profile.renamed(to: newName)) != nil else { return Self.invalidName }
        guard !isBeingEdited(id) else {
            return Self.renameRefusal("This profile is open in the editor. Close the editor and try again.")
        }
        // Nothing is awaited between the check above and this, so no editor
        // can open in between.
        guard renaming.insert(id).inserted else { return .refusal(ControlError(.busy)) }
        defer { renaming.remove(id) }
        // Before the write: a start must not get in while it runs, and a write
        // that fails can still have changed the name.
        reconnect.withdrawLoginStart(id)

        let renamed: VPNProfile
        do {
            let written = try await profileStore.rename(id, to: newName) { listed in
                guard stillWanted() else { return false }
                // The list here may have been older than the store: the
                // selector must still mean this profile, and only it.
                switch AppModel.resolve(selector, in: listed) {
                case .found(let found) where found.id == id: return true
                case .found: throw SelectorChanged(refusal: ControlError(.unknownProfile))
                case .refused(let error): throw SelectorChanged(refusal: error)
                }
            }
            guard let written else { return .refusal(ControlError(.timedOut)) }
            renamed = written
        } catch let error as SelectorChanged {
            return .refusal(error.refusal)
        } catch let error as ProfileStoreError {
            switch error {
            case .profileNotFound, .profileDeletionPending: return .refusal(ControlError(.unknownProfile))
            case .notLoaded, .recoveryRequired, .manifestRecoveryRequired:
                return Self.renameRefusal(UIMessage.profileStore(error).text)
            default:
                // The name may have changed all the same; show what the store has.
                await reloadCatalog()
                return .refusal(ControlError(.profileSaveFailed, message: UIMessage.profileStore(error).text))
            }
        } catch is VPNProfileValidationError {
            return Self.invalidName
        } catch {
            await reloadCatalog()
            return .refusal(ControlError(.profileSaveFailed, message: UIMessage.unexpected.text))
        }
        // As a Save does: a retry that waits is stopped, a connection is not.
        reconnect.endSequence(id)
        await reloadCatalog()
        let shared = profiles.contains { $0.id != id && $0.displayName == renamed.displayName }
        return ControlAnswer(frames: [.profileRenamed(ControlProfileRenamed(
            id: id.rawValue, name: renamed.displayName, nameShared: shared
        ))])
    }

    private struct SelectorChanged: Error { let refusal: ControlError }

    private static func renameRefusal(_ reason: String) -> ControlAnswer {
        .refusal(ControlError(.profileRenameRefused, message: reason))
    }

    private static var invalidName: ControlAnswer {
        .refusal(ControlError(.invalidProfile, fieldErrors: [
            ControlFieldError(field: "name", message: ProfileFieldError.invalidDisplayName.text),
        ]))
    }
}

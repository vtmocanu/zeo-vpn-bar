import Observation
import Foundation
import ProfileStore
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
    private(set) var importing = false
    private(set) var importedIdentities: Set<ClientIdentityID> = []
    @ObservationIgnored private var discarded = false
    /// A throwing write may already have installed a catalog referencing
    /// these IDs. The store's unsavedImports protects them until restart,
    /// when the on-disk catalog and startup sweep decide their ownership.
    @ObservationIgnored private var uncertainImports: Set<ClientIdentityID> = []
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

    /// Ordinary edits apply on the next attempt; changing the client identity
    /// is refused until the current attempt ends.
    var appliesOnNextConnect: Bool {
        guard case .edit(let id) = mode else { return false }
        return model.runtimeStates[id]?.attemptID != nil
    }

    func configureOpenConnect() {
        guard draft.backend == .openConnect, draft.openConnect == nil else { return }
        draft.openConnect = OpenConnectDraft()
    }

    /// The task owns the passphrase, never an observable editor property.
    @discardableResult
    func importClientIdentity(from source: URL, passphrase: consuming SecretBytes) -> Task<Void, Never>? {
        guard !saving, !importing, !discarded,
              draft.openConnect?.engineProtocol == .anyConnect else {
            _ = consume passphrase
            return nil
        }
        if let block = model.profileEditingBlock {
            formMessage = .profileEditingBlocked(block)
            _ = consume passphrase
            return nil
        }
        importing = true
        formMessage = nil
        let handoff = SecretHandoff(passphrase)
        return Task {
            defer { importing = false }
            guard let secret = handoff.take() else { return }
            let access = source.startAccessingSecurityScopedResource()
            defer { if access { source.stopAccessingSecurityScopedResource() } }
            do {
                let identity = try await model.profileStore.importClientIdentity(from: source, passphrase: secret)
                guard !discarded, draft.openConnect?.engineProtocol == .anyConnect else {
                    await model.discardClientIdentity(identity)
                    return
                }
                let previous = draft.openConnect?.clientIdentityID
                importedIdentities.insert(identity)
                draft.openConnect?.clientIdentityID = identity
                if let previous, importedIdentities.remove(previous) != nil {
                    await discardImport(previous)
                }
            } catch let error as ClientIdentityError {
                if !discarded { formMessage = .clientIdentity(error) }
            } catch let error as ProfileStoreError {
                if !discarded { formMessage = .profileStore(error) }
            } catch {
                if !discarded { formMessage = .unexpected }
            }
        }
    }

    func removeDraftIdentity() async {
        let previous = draft.openConnect?.clientIdentityID
        draft.openConnect?.clientIdentityID = nil
        if let previous, importedIdentities.remove(previous) != nil {
            await discardImport(previous)
        }
    }

    func discard() async {
        discarded = true
        // A save may already be persisting this ID. Let its outcome settle
        // before discarding copies, so dismissal cannot delete a saved file.
        guard !saving else { return }
        await discardOwnedImports()
    }

    private func discardOwnedImports() async {
        let identities = importedIdentities
        importedIdentities.removeAll()
        for identity in identities { await discardImport(identity) }
    }

    private func discardImport(_ identity: ClientIdentityID) async {
        guard !uncertainImports.contains(identity) else { return }
        await model.discardClientIdentity(identity)
    }

    func pickerFailed() { formMessage = .unexpected }

    func importEntryTooLong() { formMessage = .clientIdentity(.passphraseTooLong) }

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
        guard !saving, !importing, !discarded else { return false }
        fieldErrors = ProfileDraftValidator.validate(draft).errors
        formMessage = nil
        guard fieldErrors.isEmpty else { return false }
        saving = true
        defer { saving = false }
        switch await model.save(draft, mode: mode) {
        case .saved:
            // The persisted identity now belongs to the profile. Discard only
            // unused imports, including when another backend was selected.
            if draft.backend == .openConnect, let identity = draft.openConnect?.clientIdentityID {
                importedIdentities.remove(identity)
            }
            let unused = importedIdentities
            importedIdentities.removeAll()
            for identity in unused { await discardImport(identity) }
            return true
        case .invalid:
            if discarded { await discardOwnedImports() }
            fieldErrors = ProfileDraftValidator.validate(draft).errors
            return false
        case .failed(let message):
            if case .profileStore = message { uncertainImports.formUnion(importedIdentities) }
            if discarded { await discardOwnedImports() }
            formMessage = message
            return false
        }
    }
}

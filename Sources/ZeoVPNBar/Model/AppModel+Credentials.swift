import CredentialStore
import VPNCore
import VPNRuntime

/// What one credential slot shows in the profile view.
enum CredentialSlotDisplay: Equatable, Sendable {
    case forgetting
    case forgetFailed(status: Int32)
    case memoryOnly
    case persistenceWarning(status: Int32)
    case state(CredentialState)
    case unreadable(UIMessage)
    case unknown

    var text: String {
        switch self {
        case .forgetting: return "Forgetting…"
        case .forgetFailed(let status): return "Still saved: Forget did not complete. " + UIText.keychain(status: status)
        case .memoryOnly: return "Used for this attempt only"
        case .persistenceWarning(let status): return "Could not be saved. " + UIText.keychain(status: status)
        case .unreadable(let message): return message.text
        case .unknown: return "Checking…"
        case .state(let state):
            switch state {
            case .absent: return "Not saved"
            case .saved: return "Saved in Keychain"
            case .savedForOtherServer: return "Saved for other server settings. You will be asked again."
            case .savedWithoutServer: return "Saved without its server. You will be asked once more."
            case .memoryOnly: return "Held for this attempt only"
            case .pendingReplacement: return "Will be saved after sign-in succeeds"
            case .waitingForCredentialAccess: return "Waiting for Keychain"
            case .deletionPending: return "Still saved: Forget did not complete"
            case .persistenceWarning: return "Could not be saved"
            }
        }
    }

    /// Whether Forget (or retrying it) is offered.
    var offersForget: Bool {
        switch self {
        case .forgetFailed, .state(.saved), .state(.savedForOtherServer), .state(.savedWithoutServer),
             .state(.deletionPending):
            return true
        default: return false
        }
    }

    /// The button's title: a Forget that failed is retried.
    var forgetTitle: String {
        switch self {
        case .state(.saved), .state(.savedForOtherServer), .state(.savedWithoutServer): return "Forget"
        default: return "Retry Forget"
        }
    }
}

extension AppModel {
    // MARK: Slots and states

    /// Slots come only from the installed engine; with none, a profile shows
    /// no credential fields.
    func reloadCredentialSlots() async {
        var slots: [ProfileID: [CredentialSlotDescriptor]] = [:]
        for profile in profiles {
            slots[profile.id] = (try? await coordinator.credentialSlots(profileID: profile.id)) ?? []
        }
        credentialSlots = slots
        for profile in profiles {
            await refreshCredentialStates(profile.id)
        }
    }

    func refreshCredentialStates(_ profileID: ProfileID) async {
        guard let profile = profiles.first(where: { $0.id == profileID }) else { return }
        let binding = CredentialBinding(profile: profile)
        for slot in credentialSlots[profileID] ?? [] {
            let key = CredentialKey(profileID: profileID, slotID: slot.id)
            do {
                credentialStates[key] = try await credentialStore.currentState(
                    profileID: profileID, slotID: slot.id, binding: binding
                )
                credentialReadFailures[key] = nil
            } catch let error as CredentialStoreError {
                credentialReadFailures[key] = .credentialStore(error)
            } catch {
                credentialReadFailures[key] = .unexpected
            }
        }
    }

    func slotDisplay(_ profileID: ProfileID, _ slotID: CredentialSlotID) -> CredentialSlotDisplay {
        let key = CredentialKey(profileID: profileID, slotID: slotID)
        if forgetting.contains(key) { return .forgetting }
        if let status = forgetFailures[key] { return .forgetFailed(status: status) }
        if let attemptID = runtimeStates[profileID]?.attemptID,
           memoryOnly.contains(MemoryOnlyCredential(profileID: profileID, attemptID: attemptID, slotID: slotID)) {
            return .memoryOnly
        }
        if let failure = credentialReadFailures[key] { return .unreadable(failure) }
        if credentialStates[key] == .persistenceWarning,
           case .connectedWithPersistenceWarning(_, let statuses)? = runtimeStates[profileID],
           let status = statuses[slotID] {
            return .persistenceWarning(status: status)
        }
        if let state = credentialStates[key] { return .state(state) }
        return .unknown
    }

    func forgottenSlotsWithoutDescriptor(_ profileID: ProfileID) -> [CredentialSlotID] {
        let declared = Set((credentialSlots[profileID] ?? []).map(\.id))
        return forgetFailures.keys.filter { $0.profileID == profileID && !declared.contains($0.slotID) }
            .map(\.slotID).sorted { $0.rawValue < $1.rawValue }
    }

    // MARK: Forget

    /// Deletes one saved credential. Gone is shown only when the store
    /// confirms it; otherwise the failure stays visible with Retry.
    func forget(_ profileID: ProfileID, _ slotID: CredentialSlotID) async {
        let key = CredentialKey(profileID: profileID, slotID: slotID)
        guard !forgetting.contains(key) else { return }
        forgetting.insert(key)
        let outcome = await credentialStore.forget(profileID: profileID, slotID: slotID)
        switch outcome {
        case .removed, .alreadyAbsent:
            forgetFailures[key] = nil
        case .failed(let status, _):
            forgetFailures[key] = status
        }
        forgetting.remove(key)
        await refreshCredentialStates(profileID)
    }

    // MARK: Prompt

    /// The prompt's slot descriptors, in prompt order. With `attempt`, only
    /// while that attempt is the one that asks.
    func promptedSlots(_ profileID: ProfileID, of attempt: AttemptID? = nil) -> [CredentialSlotDescriptor] {
        guard case .waitingForAuthentication(let current, .credentials(let ids))? = runtimeStates[profileID],
              attempt == nil || attempt == current else { return [] }
        let declared = credentialSlots[profileID] ?? []
        return ids.compactMap { id in declared.first { $0.id == id } }
    }

    /// The text above a prompted slot: why it is asked for, if a saved value
    /// was not used, and which servers the attempt signs in at.
    func promptExplanation(
        _ profileID: ProfileID, of attemptID: AttemptID, _ slot: CredentialSlotDescriptor
    ) -> String? {
        guard let details = connectionDetails[profileID], details.attemptID == attemptID,
              let context = details.credentialPrompt else { return nil }
        return CredentialPromptText.explanation(context, slot)
    }

    func remembersByDefault(_ attemptID: AttemptID, _ slot: CredentialSlotDescriptor) -> Bool {
        slot.persistencePolicy == .allowed && rememberPresets[attemptID]?.contains(slot.id) == true
    }

    /// Submits a secret typed for the prompt of `attemptID`. The secret is
    /// moved into the returned task; if that attempt no longer waits on the
    /// slot it is dropped unread, a message says so, and nil is returned.
    @discardableResult
    func submitCredential(
        profileID: ProfileID,
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        secret: consuming SecretBytes,
        remember: Bool
    ) -> Task<Void, Never>? {
        guard case .waitingForAuthentication(attemptID, .credentials(let slots))? = runtimeStates[profileID],
              slots.contains(slotID)
        else {
            _ = consume secret
            profileMessages[profileID] = .promptNoLongerActive
            return nil
        }
        let handoff = SecretHandoff(secret)
        return Task {
            await self.submit(handoff, profileID: profileID, attemptID: attemptID, slotID: slotID, remember: remember)
        }
    }

    private func submit(
        _ handoff: SecretHandoff,
        profileID: ProfileID,
        attemptID: AttemptID,
        slotID: CredentialSlotID,
        remember: Bool
    ) async {
        guard let secret = handoff.take() else { return }
        do {
            try await coordinator.submitCredential(
                profileID: profileID,
                attemptID: attemptID,
                slotID: slotID,
                secret: secret,
                remember: remember
            )
            profileMessages[profileID] = nil
            if !remember, runtimeStates[profileID]?.attemptID == attemptID {
                memoryOnly.insert(MemoryOnlyCredential(profileID: profileID, attemptID: attemptID, slotID: slotID))
            }
        } catch let error as RuntimeError {
            profileMessages[profileID] = .runtime(error)
        } catch {
            profileMessages[profileID] = .unexpected
        }
    }

    /// Reports an entry refused by ``SecretEntry/take(_:maximumBytes:)``.
    func secretTooLong(_ profileID: ProfileID) {
        profileMessages[profileID] = .secretTooLong
    }

    // MARK: Keychain access and persistence

    /// Re-reads saved credentials for a profile waiting on the Keychain.
    /// Returns why this call was refused, if it was.
    @discardableResult
    func retryCredentialAccess(_ profileID: ProfileID) async -> UIMessage? {
        guard case .waitingForCredentialAccess(let attemptID)? = runtimeStates[profileID] else { return nil }
        let refusal: UIMessage
        do {
            try await coordinator.retryCredentialAccess(profileID: profileID, attemptID: attemptID)
            return nil
        } catch let error as RuntimeError {
            refusal = .runtime(error)
        } catch {
            refusal = .unexpected
        }
        profileMessages[profileID] = refusal
        return refusal
    }

    /// The unlock notification is only a hint: it retries every profile that
    /// waits on the Keychain, and a still-locked Keychain simply waits again.
    func keychainMayHaveUnlocked() async {
        let waiting = runtimeStates.compactMap { id, state -> ProfileID? in
            if case .waitingForCredentialAccess = state { return id }
            return nil
        }
        for profileID in waiting {
            await retryCredentialAccess(profileID)
        }
    }

    /// Retries saving the credentials that hit a persistence warning.
    func retryCredentialSave(_ profileID: ProfileID) async {
        guard case .connectedWithPersistenceWarning(let attemptID, _)? = runtimeStates[profileID] else { return }
        do {
            try await coordinator.retryCredentialPersistence(profileID: profileID, attemptID: attemptID)
        } catch let error as RuntimeError {
            profileMessages[profileID] = .runtime(error)
        } catch {
            profileMessages[profileID] = .unexpected
        }
        await refreshCredentialStates(profileID)
    }

    // MARK: Replacement

    /// The saved slots a replacement would prompt for, after a rejection.
    func replaceableSlots(_ profileID: ProfileID) -> Set<CredentialSlotID> {
        guard case .failed(.authenticationRejected)? = runtimeStates[profileID] else { return [] }
        let saved = (credentialSlots[profileID] ?? []).filter {
            let state = credentialStates[CredentialKey(profileID: profileID, slotID: $0.id)]
            return state == .saved || state == .deletionPending
        }
        return Set(saved.map(\.id))
    }

    /// Whether "Replace saved credential" is offered: after a rejection, with
    /// a saved slot, and only while Connect is available.
    func offersReplacement(_ profileID: ProfileID) -> Bool {
        guard let profile = profiles.first(where: { $0.id == profileID }) else { return false }
        return !replaceableSlots(profileID).isEmpty && connectControl(for: profile) == .connect
    }

    /// Starts a new attempt that prompts for the saved slots, with Remember
    /// checked for them, so the replacement is saved only if it signs in.
    func replaceSavedCredential(_ profileID: ProfileID) async {
        let slots = replaceableSlots(profileID)
        guard !slots.isEmpty else { return }
        let attemptID = AttemptID()
        let begun = beginManualConnect(profileID, attemptID)
        await begun.ending?.task.value
        let profile = profiles.first { $0.id == profileID }
        let control = profile.map { connectControl(for: $0, ignoring: begun.ending?.attemptID) }
        guard control == .connect || !begun.permit.isValid else {
            reconnect.manualAttemptRefused(profileID, attemptID)
            if case .unavailable(let reason) = control {
                profileMessages[profileID] = .connectUnavailable(reason)
            }
            return
        }
        rememberPresets[attemptID] = slots
        await startAttempt(profileID, promptingFor: slots, attemptID: attemptID, permit: begun.permit)
    }
}

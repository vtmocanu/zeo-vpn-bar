import Foundation
import ProfileStore
import VPNCore
import VPNRuntime

/// One step of a pending deletion, as shown to the user.
struct PendingCleanupStep: Equatable, Sendable {
    enum Kind: Equatable, Sendable {
        case credentials
        case helperLease
        case clientIdentity
    }

    let kind: Kind
    let status: CleanupStepStatus

    /// How far the step is, for its symbol.
    enum Outcome: Equatable, Sendable {
        case done
        case pending
        case failed
    }

    var outcome: Outcome {
        switch status {
        case .completed: return .done
        case .pending: return .pending
        case .failed: return .failed
        }
    }

    var isPermanentFailure: Bool {
        if case .failed(retryable: false, _) = status { return true }
        return false
    }

    var text: String {
        let subject = switch kind {
        case .credentials: "Remove saved credentials"
        case .helperLease: "Release helper lease"
        case .clientIdentity: "Remove client certificate copy"
        }
        switch status {
        case .pending:
            return subject + ": pending"
        case .completed:
            return subject + ": done"
        case .failed(let retryable, let code):
            let cause: String
            switch kind {
            case .credentials:
                cause = UIText.keychain(status: Int32(clamping: code))
            case .helperLease:
                cause = CleanupFailureCode(rawValue: code).map(UIText.cleanupCode) ?? "code \(code)"
            case .clientIdentity:
                cause = "error \(code)"
            }
            return subject + ": failed, " + cause + (retryable ? "" : " (will not be retried automatically)")
        }
    }
}

/// A deleted profile whose cleanup is not finished. Each cleanup record is
/// its own row until the store no longer lists it.
struct PendingDeletion: Identifiable, Equatable, Sendable {
    let id: ProfileID
    /// The name seen this session, if any.
    let name: String?
    let steps: [PendingCleanupStep]

    var shortID: String { String(id.rawValue.prefix(8)) }

    var hasPermanentFailure: Bool { steps.contains(where: \.isPermanentFailure) }

    /// With every step done, only what no step records can be left.
    var rest: String? {
        steps.allSatisfy { $0.outcome == .done }
            ? "These steps are done. What is left is to take back the approval of its names, or to record the result. Retry Cleanup tries again." : nil
    }

    var title: String {
        if let name { return DisplayText.sanitize(name) + " (" + shortID + ")" }
        return "Profile " + shortID
    }
}

/// One read of the pending deletions: its order, and the profiles then listed,
/// also those that need a newer version.
struct CleanupRead: Equatable, Sendable {
    let number: UInt64
    let profiles: [ProfileID]
}

/// The profiles and the pending deletions that were read for them.
struct SettledSidebar: Equatable, Sendable {
    let profiles: [ProfileID]
    let pending: [ProfileID]
}

/// How a profile edit ended.
enum ProfileSaveOutcome: Equatable, Sendable {
    case saved(ProfileID)
    case invalid
    case failed(UIMessage)
}

/// Whether the editor creates a profile or edits an existing one.
enum ProfileEditorMode: Equatable, Sendable {
    case create
    case edit(ProfileID)
}

extension AppModel {
    // MARK: Lists

    /// Reloads profiles, cleanup records, slots, credential states, and seeds
    /// runtime states.
    func reloadLists() async {
        storeMessage = nil
        guard storeStatus == .ready else {
            catalogReadFailed()
            profiles = []
            newerProfiles = []
            applyNotificationProfiles()
            pendingDeletions = []
            profilesWithLeaseRecords = []
            profileReadiness = [:]
            openVPNStates = [:]
            connectionDetails = [:]
            readTunnels()
            await reloadCertificateDetails()
            settleReadiness()
            return
        }
        await reloadCatalog()
        await reloadOpenVPN()
        await reloadCertificateDetails()
        await reloadCleanupLists()
        await reloadCredentialSlots()
        await reloadReadiness()
        await seedRuntimeStates()
        connectionDetails = connectionDetails.filter { id, _ in profiles.contains { $0.id == id } }
        await seedConnectionDetails()
    }

    /// Reads the profiles again, and nothing else about them.
    func reloadCatalog() async { showCatalog(await profileStore.listing()) }

    /// Refuses an answer that is older than the one shown, a failure as well:
    /// reads overlap, and an older one that ends later would bring old names
    /// and settings back, or take back what is known by now.
    func showCatalog(_ listing: ProfileListing) {
        guard listing.revision >= catalogRevision else { return }
        catalogRevision = listing.revision
        switch listing.result {
        case .success(let listed):
            profiles = listed
            newerProfiles = listing.newer
            catalogIsCurrent = true
            applyNotificationProfiles()
            endControlActionsForRemovedProfiles()
            for profile in listed { namesSeen[profile.id] = profile.displayName }
            for profile in listing.newer { namesSeen[profile.id] = profile.displayName }
        case .failure(let error):
            catalogReadFailed()
            storeMessage = .profileStore(error)
        }
    }

    /// Whether two versions of one profile differ at most in the name, which
    /// neither a settings check nor a connection depends on.
    nonisolated static func sameSettings(_ a: VPNProfile, _ b: VPNProfile) -> Bool {
        a.hasSameSettings(as: b)
    }

    /// Reloads pending deletions and outstanding lease records. Nothing is
    /// listed while the cleanup records need recovery: they cannot be read.
    func reloadCleanupLists() async {
        manifestInRecovery = await profileStore.manifestState == .recovery
        let read = beginCleanupRead()
        guard storeStatus == .ready, !manifestInRecovery else {
            cleanupReadFailed(read)
            pendingDeletions = []
            profilesWithLeaseRecords = []
            return
        }
        do {
            let entries = try await profileStore.cleanupEntries()
            let rows = entries.map { entry in
                PendingDeletion(
                    id: entry.profileID,
                    name: namesSeen[entry.profileID],
                    steps: entry.steps.map(Self.step)
                )
            }
            guard showPendingDeletions(rows, from: read) else { return }
            let pending = Set(entries.map(\.profileID))
            let leased = Set(try await profileStore.leaseIntents().map(\.profileID))
            guard cleanupReadShown == read.number else { return }
            profilesWithLeaseRecords = leased.subtracting(pending)
        } catch let error as ProfileStoreError {
            cleanupReadFailed(read)
            storeMessage = .profileStore(error)
        } catch {
            cleanupReadFailed(read)
            storeMessage = .unexpected
        }
    }

    /// The profiles listed are not known to be the stored ones, so no pair is
    /// settled until they are read again.
    func catalogReadFailed() {
        catalogIsCurrent = false
        settledSidebar = nil
    }

    /// Counts as shown, so that an older read that succeeds later cannot
    /// settle the lists again. An older failure changes nothing.
    func cleanupReadFailed(_ read: CleanupRead) {
        guard read.number >= cleanupReadShown else { return }
        cleanupReadShown = read.number
        settledSidebar = nil
    }

    /// Call right before reading the pending deletions.
    func beginCleanupRead() -> CleanupRead {
        cleanupReadsBegun &+= 1
        return CleanupRead(number: cleanupReadsBegun, profiles: listedIDs)
    }

    /// Every profile in the sidebar, also those that need a newer version.
    var listedIDs: [ProfileID] { profiles.map(\.id) + newerProfiles.map(\.id) }

    /// Shows the rows of one read and settles the sidebar with them. Refuses a
    /// read that ends after a newer one was shown, or that began before the
    /// profiles changed; the reload that changed them reads again. A deleted
    /// profile's row can then not be lost to an older read. Without a current
    /// catalog the rows are shown, but nothing is settled.
    func showPendingDeletions(_ rows: [PendingDeletion], from read: CleanupRead) -> Bool {
        guard read.number > cleanupReadShown, read.profiles == listedIDs else { return false }
        cleanupReadShown = read.number
        pendingDeletions = rows
        settledSidebar = catalogIsCurrent ? SettledSidebar(profiles: read.profiles, pending: rows.map(\.id)) : nil
        return true
    }

    private static func step(_ step: CleanupStep) -> PendingCleanupStep {
        switch step {
        case .credentialSweep(_, let status): return PendingCleanupStep(kind: .credentials, status: status)
        case .helperLeaseRecover(_, let status): return PendingCleanupStep(kind: .helperLease, status: status)
        case .removeClientIdentity(_, let status): return PendingCleanupStep(kind: .clientIdentity, status: status)
        }
    }

    // MARK: Editing

    /// Why profile changes are refused right now, if they are.
    var profileEditingBlock: ProfileEditingBlock? {
        guard storeStatus == .ready else { return .storeUnavailable }
        if manifestInRecovery { return .cleanupRecordsNeedRecovery }
        return nil
    }

    /// Creates or updates a profile from a draft that already validated.
    /// Create mints a new profile ID; edit keeps the existing profile ID.
    /// `onStored` gets the exact profile once it is written. With `expected`
    /// an edit is refused if the stored settings are no longer those. A caller
    /// that can save again passes the same `newID` each time: a save that was
    /// reported as failed can have stored the profile.
    func save(
        _ draft: ProfileDraft, mode: ProfileEditorMode, newID: ProfileID = ProfileID(), expecting expected: VPNProfile? = nil,
        onStored: (VPNProfile) -> Void = { _ in }
    ) async -> ProfileSaveOutcome {
        if let block = profileEditingBlock { return .failed(.profileEditingBlocked(block)) }
        var markedProfile: ProfileID?
        defer {
            if let id = markedProfile {
                identitySaves.remove(id)
                applyNotificationCertificates()
            }
        }
        var effectiveDraft = draft
        if case .edit(let id) = mode {
            reconnect.endSequence(id)
            reconnect.withdrawLoginStart(id)
            do {
                guard let existing = try await profileStore.profile(id: id) else {
                    return .failed(.profileStore(.profileNotFound))
                }
                effectiveDraft.backend = existing.backend
                if effectiveDraft.openConnect == nil, case .openConnect(let settings)? = existing.backendExtension {
                    effectiveDraft.openConnect = OpenConnectDraft(settings)
                }
            } catch let error as ProfileStoreError {
                return .failed(.profileStore(error))
            } catch { return .failed(.unexpected) }
        }
        let validation = ProfileDraftValidator.validate(effectiveDraft)
        guard let endpoints = validation.endpoints, validation.isValid else { return .invalid }
        var releasedIdentity: ClientIdentityID?
        do {
            let profile: VPNProfile
            switch mode {
            case .create:
                profile = try VPNProfile(
                    id: newID,
                    displayName: draft.displayName,
                    backend: draft.backend,
                    endpoints: endpoints,
                    backendExtension: validation.backendExtension
                )
            case .edit(let id):
                // Editing must never re-add a profile that is gone.
                guard let existing = try await profileStore.profile(id: id) else {
                    return .failed(.profileStore(.profileNotFound))
                }
                if let block = profileEditingBlock { return .failed(.profileEditingBlocked(block)) }
                let oldIdentity = Self.clientIdentity(existing.backendExtension)
                let newIdentity = Self.clientIdentity(validation.backendExtension)
                // One idle rule also preserves the active prompt's declared
                // slots when a first identity is added, not only file lifetime.
                if oldIdentity != newIdentity {
                    guard !identitySaves.contains(id) else { return .failed(.profileSaveBusy) }
                    identitySaves.insert(id)
                    markedProfile = id
                    guard connectionStarts[id, default: 0] == 0 else { return .failed(.certificateNeedsIdle) }
                    let state = await coordinator.state(of: id)
                    guard state.attemptID == nil else { return .failed(.certificateNeedsIdle) }
                    if let block = profileEditingBlock { return .failed(.profileEditingBlocked(block)) }
                    releasedIdentity = oldIdentity
                }
                profile = try VPNProfile(
                    id: existing.id,
                    displayName: draft.displayName,
                    backend: existing.backend,
                    endpoints: endpoints,
                    backendExtension: validation.backendExtension,
                    networkPolicyExtension: NetworkPolicy.leavingOut(Array(draft.leftOutRoutes), adding: Array(draft.addedRoutes),
                                                                     names: Array(draft.addedNames), servers: draft.dnsServers,
                                                                     usesGatewayRoutes: draft.usesGatewayRoutes, usesGatewayNames: draft.usesGatewayNames,
                                                                     // No editor for them yet: a save keeps them.
                                                                     hosts: existing.networkPolicyExtension?.hostEntries ?? [])
                )
            }
            readinessGeneration &+= 1
            profileReadiness[profile.id] = nil
            // A notice about the old certificate ends before it is replaced.
            if markedProfile != nil { applyNotificationCertificates() }
            if let expected {
                _ = try await profileStore.update(expected) { _ in profile }
            } else {
                try await profileStore.upsert(profile)
            }
            onStored(profile)
            if let releasedIdentity {
                await discardClientIdentity(releasedIdentity)
                // A2 exception: retire this engine's passphrase after changing
                // its identity; descriptors do not expose retired slots.
                await forget(profile.id, OpenConnectEditorSlots.certificatePassphrase)
            }
            await reloadLists()
            return .saved(profile.id)
        } catch let error as ProfileStoreError where error == .savedNotSynced || error == .writeOutcomeUnknown {
            // The new version is or may be the one in use. Its certificate must
            // not get the old one's passphrase, which can be typed again. The
            // old copy itself stays.
            if releasedIdentity != nil, case .edit(let id) = mode {
                await forget(id, OpenConnectEditorSlots.certificatePassphrase)
            }
            await reloadLists()
            return .failed(.profileStore(error))
        } catch let error as ProfileStoreError {
            await reloadReadiness()
            return .failed(.profileStore(error))
        } catch let error as ClientIdentityError {
            await reloadReadiness()
            return .failed(.clientIdentity(error))
        } catch {
            await reloadReadiness()
            return .invalid
        }
    }

    static func clientIdentity(_ backendExtension: BackendExtension?) -> ClientIdentityID? {
        switch backendExtension {
        case .openConnect(let settings)?: settings.clientIdentityID
        case nil: nil
        }
    }

    /// Explicit removal releases unsavedImports; a sweep alone cannot do so.
    func discardClientIdentity(_ identity: ClientIdentityID) async {
        do {
            try await profileStore.removeClientIdentity(identity)
            identityCleanupFailures[identity] = nil
        } catch ClientIdentityError.identityInUse {
            // A saved profile now owns the copy; it is no longer an orphan.
            identityCleanupFailures[identity] = nil
        } catch let error as ClientIdentityError {
            identityCleanupFailures[identity] = .clientIdentity(error)
        } catch let error as ProfileStoreError {
            identityCleanupFailures[identity] = .profileStore(error)
        } catch {
            identityCleanupFailures[identity] = .unexpected
        }
    }

    /// A result belongs only to the query generation and profile it read.
    func reloadReadiness() async {
        readinessGeneration &+= 1
        let generation = readinessGeneration
        defer { if readinessGeneration == generation { settleReadiness() } }
        profileReadiness = [:]
        for profile in profiles {
            let result: ProfileReadinessDisplay
            do {
                switch try await coordinator.availability(profileID: profile.id) {
                case .backendNotInstalled(let backend): result = .notInstalled(backend)
                case .available:
                    result = try await coordinator.readiness(profileID: profile.id) == .ready ? .ready : .incomplete
                }
            } catch { result = .unavailable }
            guard readinessGeneration == generation, profiles.contains(where: { Self.sameSettings($0, profile) }) else { return }
            profileReadiness[profile.id] = result
            reconnect.readinessChanged(profile.id)
            if profileMessages[profile.id] == .connectUnavailable(.checkingSettings) {
                profileMessages[profile.id] = nil
            }
        }
    }

    /// The newest settings check ended, with or without a result for every
    /// profile. Waiters look again; being resumed is not itself a result.
    private func settleReadiness() {
        settledReadinessGeneration = readinessGeneration
        let waiters = readinessWaiters
        readinessWaiters = []
        for waiter in waiters { waiter.resume() }
    }

    /// Connects `saved` once its settings check has a result, through the
    /// ordinary ``connect(_:attemptID:)`` and its checks. Starts nothing if
    /// the profile was deleted or changed again meanwhile, except for its
    /// name, or the store stopped being ready.
    func connectOnceChecked(_ saved: VPNProfile) async -> AttemptStart? {
        // Announced now, so a Disconnect during the check withdraws it.
        let attemptID = AttemptID()
        let begun = beginManualConnect(saved.id, attemptID)
        var isListed: Bool { profiles.contains { Self.sameSettings($0, saved) } }
        while storeStatus == .ready, isListed {
            if profileReadiness[saved.id] != nil {
                // The list can be older than the store while another save
                // finishes, and a new check can start during this read.
                guard let stored = try? await profileStore.profile(id: saved.id), Self.sameSettings(stored, saved) else { break }
                if storeStatus == .ready, isListed, profileReadiness[saved.id] != nil {
                    return await connect(saved.id, attemptID: attemptID, begun: begun, expecting: saved)
                }
            } else if settledReadinessGeneration == readinessGeneration {
                // The last check ended without reaching this profile.
                await reloadReadiness()
            } else {
                await withCheckedContinuation { readinessWaiters.append($0) }
            }
        }
        reconnect.manualAttemptRefused(saved.id, attemptID)
        return nil
    }

    // MARK: Deletion and cleanup

    /// Deletes through the runtime. Success is shown only once the store no
    /// longer lists a cleanup record for the profile.
    func deleteProfile(_ id: ProfileID) async {
        if let block = profileEditingBlock {
            profileMessages[id] = .profileEditingBlocked(block)
            return
        }
        reconnect.disarm(id)
        let name = namesSeen[id]
        // A waiting `zeovpn connect` or `disconnect` holds its final state
        // until the outcome is known: deleted if the profile is removed, its
        // real result otherwise.
        beginControlDeletion(id)
        applyNotificationCertificates()
        // The profile then stays in the file. If the record of its deletion
        // could not be taken back, the next start finishes the deletion.
        var isRefused = false
        do {
            try await coordinator.deleteProfile(id: id)
            profileMessages[id] = nil
        } catch RuntimeError.profileStore(.deletionNotTakenBack) {
            isRefused = true
            profileMessages[id] = .deletionFinishesLater(name: name)
        } catch let error as RuntimeError {
            isRefused = error == .profileStore(.profilesFileChanged)
            profileMessages[id] = .runtime(error)
        } catch {
            profileMessages[id] = .unexpected
        }
        await removeOpenVPNLeftovers()
        await reloadLists()
        if !isRefused { await removeChecks(ofMissing: [id]) }
        endControlDeletion(id)
        applyNotificationCertificates()
        if isConfirmedGone(id) {
            reconnect.remove(id)
            forgetNamesApproval(id)
            notice = .profileDeleted(name: name)
        }
    }

    /// Retries owed cleanup for one profile. Refused unless the profile store
    /// and the cleanup records are both readable. `includingPermanentFailures`
    /// is only honoured for a pending deletion with a permanently failed
    /// step, after the user confirmed it. Returns why this call was refused,
    /// if it was.
    @discardableResult
    func retryCleanup(_ id: ProfileID, includingPermanentFailures: Bool = false) async -> UIMessage? {
        if let block = profileEditingBlock {
            profileMessages[id] = .profileEditingBlocked(block)
            return .profileEditingBlocked(block)
        }
        let row = pendingDeletions.first { $0.id == id }
        if includingPermanentFailures, row?.hasPermanentFailure != true { return nil }
        var refusal: UIMessage?
        do {
            try await coordinator.retryCleanup(profileID: id, includingPermanentFailures: includingPermanentFailures)
        } catch let error as RuntimeError {
            refusal = .runtime(error)
        } catch {
            refusal = .unexpected
        }
        profileMessages[id] = refusal
        await reloadLists()
        if let row, isConfirmedGone(id) {
            notice = .cleanupCompleted(name: row.name)
        }
        return refusal
    }

    /// A live profile's unreleased lease. Retry cleanup is offered whether or
    /// not the failure is retryable: the plain retry re-runs lease recovery
    /// for a live profile. Retry anyway applies only to pending deletions.
    func leaseReleaseCleanup(_ id: ProfileID) -> CleanupSummary? {
        guard case .cleanupPending(let summary)? = runtimeStates[id], summary.scope == .leaseRelease else { return nil }
        return summary
    }

    /// True only when the cleanup records were read and neither they nor the
    /// catalog list the profile. The store and manifest checks are defence in
    /// depth: deletion and retry are already refused before they run in
    /// either recovery state.
    private func isConfirmedGone(_ id: ProfileID) -> Bool {
        storeStatus == .ready
            && !manifestInRecovery
            && storeMessage == nil
            && !pendingDeletions.contains { $0.id == id }
            && !profiles.contains { $0.id == id }
            && !newerProfiles.contains { $0.id == id }
    }

    // MARK: Profile store recovery

    /// The version that wrote a store this build cannot read, if newer.
    var newerStoreVersion: Int? {
        guard case .recovery(let report) = storeStatus,
              case .schemaMismatch(let found) = report.reason,
              found > VPNProfileContract.schemaVersion
        else {
            return nil
        }
        return found
    }

    /// Whether "Restore from backup" is offered: a validated backup exists,
    /// the store is not from a newer version, and the cleanup records are
    /// readable.
    var canRestoreProfiles: Bool {
        guard case .recovery(let report) = storeStatus else { return false }
        return report.backupAvailable && newerStoreVersion == nil && !manifestInRecovery
    }

    func restoreProfilesFromBackup() async {
        guard canRestoreProfiles, let checks else { return }
        reconnect.disarmAll()
        let hadChecks = !checks.profiles.isEmpty
        var failure: UIMessage?
        do {
            try await checks.restoreProfiles(of: profileStore)
            retainedProfilesCopy = await profileStore.hasRetainedCorruptProfiles
        } catch let error as ProfileStoreError {
            failure = .profileStore(error)
        } catch let error as LocalPreferencesError {
            failure = .localPreferences(error)
        } catch let error as CheckClearingError {
            failure = .checksNotCleared(error)
        } catch {
            failure = .unexpected
        }
        // The VPNs' checks go first and do not come back.
        if let reason = failure, hadChecks, case .ready? = checks.state, checks.profiles.isEmpty { failure = .checksWereCleared(reason) }
        // The restore clears the automatic options first, so they can be
        // cleared although it then failed.
        await readLocalPreferences()
        storeMessage = failure
        guard failure == nil else { return }
        await readStoreState()
        await resumeCleanupIfReady()
        await reloadLists()
    }

    /// Removes the damaged profiles file kept by this session's restore.
    func removeRetainedProfilesCopy() async {
        // If the flag and the store disagree and the store is in recovery,
        // the store call would remove the primary file, so it is made only
        // when the store reports ready.
        guard retainedProfilesCopy, storeStatus == .ready, await profileStore.state == .ready else { return }
        do {
            try await profileStore.discardCorruptOriginal()
            retainedProfilesCopy = false
            storeMessage = nil
            notice = .retainedCopyRemoved
        } catch let error as ProfileStoreError {
            storeMessage = .profileStore(error)
        } catch {
            storeMessage = .unexpected
        }
    }

    /// Writes the store's own secret-free diagnostic report to `url`.
    func exportDiagnostic(to url: URL) async {
        do {
            try await profileStore.exportDiagnostic(to: url)
        } catch let error as ProfileStoreError {
            storeMessage = .profileStore(error)
        } catch {
            storeMessage = .unexpected
        }
    }

    // MARK: Cleanup record recovery

    func restoreCleanupRecords() async {
        guard manifestInRecovery else { return }
        do {
            try await profileStore.restoreManifestFromBackup()
            retainedManifestCopy = await profileStore.hasRetainedCorruptManifest
            storeMessage = nil
        } catch let error as ProfileStoreError {
            storeMessage = .profileStore(error)
            return
        } catch {
            storeMessage = .unexpected
            return
        }
        await afterCleanupRecordRecovery()
    }

    /// Destructive: pending deletions and helper lease records are lost. The
    /// view asks for confirmation first.
    func discardCleanupRecords() async {
        guard manifestInRecovery else { return }
        do {
            try await profileStore.discardCorruptManifest()
            storeMessage = nil
        } catch ProfileStoreError.notInRecovery {
            // The file turned out to be good, so nothing was discarded.
            storeMessage = nil
        } catch let error as ProfileStoreError {
            storeMessage = .profileStore(error)
            return
        } catch {
            storeMessage = .unexpected
            return
        }
        await afterCleanupRecordRecovery()
    }

    func removeRetainedManifestCopy() async {
        guard retainedManifestCopy else { return }
        do {
            try await profileStore.discardRetainedCorruptManifest()
            retainedManifestCopy = false
            storeMessage = nil
            notice = .retainedCopyRemoved
        } catch let error as ProfileStoreError {
            storeMessage = .profileStore(error)
        } catch {
            storeMessage = .unexpected
        }
    }

    private func afterCleanupRecordRecovery() async {
        await readStoreState()
        await resumeCleanupIfReady()
        await reloadLists()
    }
}

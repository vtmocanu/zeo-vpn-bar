import AppControl
import AppKit
import CredentialStore
import Foundation
import LocalChecks
import Observation
import PrivilegedIPC
import ProfileStore
import VPNCore
import VPNRuntime

/// All callbacks enqueue into this stream, preserving each runtime's order.
enum RuntimeEvent: Sendable {
    /// `breaks`: how often the tunnel broke until then, for the checks.
    case state(ProfileID, ProfileRuntimeState, breaks: UInt64)
    case details(ProfileID, RuntimeConnectionDetails, breaks: UInt64)
    case ended(ProfileID, AttemptEndReport)
}

/// Whether the profile store could be loaded, and in which state.
enum StoreStatus: Equatable, Sendable {
    case loading
    case ready
    case recovery(RecoveryReport)
    /// The store could not be read at all; nothing was modified.
    case unreadable(UIMessage)
}

/// A short confirmation shown once an outcome is confirmed.
enum UINotice: Equatable, Sendable {
    case profileDeleted(name: String?)
    case cleanupCompleted(name: String?)
    case retainedCopyRemoved
}

/// One (profile, slot) credential.
struct CredentialKey: Hashable, Sendable {
    let profileID: ProfileID
    let slotID: CredentialSlotID
}

/// A secret that was used for one attempt without being remembered.
struct MemoryOnlyCredential: Hashable, Sendable {
    let profileID: ProfileID
    let attemptID: AttemptID
    let slotID: CredentialSlotID
}

/// The app's single main-actor model. It owns the runtime coordinator built
/// from ``AppDependencies`` and mirrors runtime, store, credential, and helper
/// state for the views. Views never call a store or the runtime directly.
@MainActor @Observable
final class AppModel {
    @ObservationIgnored let dependencies: AppDependencies
    @ObservationIgnored let coordinator: RuntimeCoordinator
    /// The Checks page and its schedule.
    @ObservationIgnored let checks: ChecksModel?
    @ObservationIgnored private var drain: Task<Void, Never>?
    @ObservationIgnored private var endEvents: () -> Void = {}
    /// See ``stop()``.
    @ObservationIgnored private var stopping: Task<Void, Never>?
    /// Actions on the helper or the login item that are under way.
    @ObservationIgnored private var actionsUnderWay = 0
    @ObservationIgnored private var actionsEnded: [CheckedContinuation<Void, Never>] = []
    /// The last write of a certificate's mark.
    @ObservationIgnored var certificateMark: Task<Void, Never>?
    var isStopped: Bool { stopping != nil }
    /// The open surfaces that may hold typed text; see ``watch(_:)``.
    @ObservationIgnored var promptSessions: [WeakPromptSession] = []
    /// Whether the system tells the app about sleep; see ``offersPopoverSignIn(in:)``.
    var sleepIsReported = false
    /// Off until every way of closing the popover is proven to empty its fields
    /// (PRD #45). Nothing in the app sets it.
    var popoverSignInIsProven = false
    @ObservationIgnored private var started = false

    // MARK: Store

    var storeStatus: StoreStatus = .loading
    /// Fail-closed until the store has been read.
    var manifestInRecovery = true {
        // A recovery drops what waits to be connected after the login.
        didSet { if manifestInRecovery { reconnect.withdrawAllLoginStarts() } }
    }
    var profiles: [VPNProfile] = []
    /// Kept in the file as they are; this version cannot use them. Whatever
    /// removes things of deleted profiles must count them as existing.
    var newerProfiles: [NewerProfile] = []
    /// Nil until the store has been read; every option then counts as off.
    var localPreferences: LocalPreferences?
    var pendingDeletions: [PendingDeletion] = []
    /// Both sidebar lists as last read together, or nil once a later read
    /// failed; see `showPendingDeletions`.
    var settledSidebar: SettledSidebar?
    /// The last read of the profiles succeeded.
    var catalogIsCurrent = false
    /// The store's revision of the last answer about the profiles that counted.
    @ObservationIgnored var catalogRevision: UInt64 = 0
    /// Reads of the pending deletions: begun, and the latest one shown.
    @ObservationIgnored var cleanupReadsBegun: UInt64 = 0
    @ObservationIgnored var cleanupReadShown: UInt64 = 0
    /// Live profiles with helper lease records still outstanding.
    var profilesWithLeaseRecords: Set<ProfileID> = []
    /// A corrupt profiles file kept by a restore in this session.
    var retainedProfilesCopy = false
    /// A corrupt cleanup manifest kept by a restore in this session.
    var retainedManifestCopy = false
    /// The latest store-level error: a recovery action, or reading the lists.
    /// Cleared each time the lists are reloaded.
    var storeMessage: UIMessage?
    /// Why the last cleanup resume was refused, if it was.
    var cleanupResumeMessage: UIMessage?
    var notice: UINotice?
    /// What the popover asked the main window to show; the window takes it once.
    var windowRequest: WindowRequest?
    /// Display names seen this session, so a pending deletion can still be
    /// named after its profile left the catalog.
    @ObservationIgnored var namesSeen: [ProfileID: String] = [:]

    // MARK: Runtime

    /// The latest state per profile, in runtime order.
    var runtimeStates: [ProfileID: ProfileRuntimeState] = [:]
    /// Advanced each time a profile's state changes, so a caller can tell that
    /// a state ended even if an equal one follows later.
    var runtimeStateRevisions: [ProfileID: UInt64] = [:]
    var connectionDetails: [ProfileID: RuntimeConnectionDetails] = [:] {
        didSet {
            for (id, details) in connectionDetails {
                guard let metadata = details.metadata else { continue }
                let reported = ReportedNetwork(metadata)
                if reportedNetworks[id] != reported { reportedNetworks[id] = reported }
            }
        }
    }
    /// What each VPN reported last, also after it disconnected.
    private(set) var reportedNetworks: [ProfileID: ReportedNetwork] = [:]
    @ObservationIgnored var detailsGeneration: [ProfileID: UInt64] = [:]
    /// The tunnels that the VPNs' checks may use now.
    @ObservationIgnored var usableTunnels: [ProfileID: UsableTunnel] = [:]
    /// The number of breaks that came with the last event of each profile.
    @ObservationIgnored var tunnelBreaks: [ProfileID: UInt64] = [:]
    /// Finds a tunnel's interface; tests replace it.
    @ObservationIgnored var tunnelPath: @MainActor (TunnelInterfaceName) -> TunnelPath? = { TunnelPath(interfaceName: $0.rawValue) }
    /// The connected VPNs that have routes for the same addresses, also those
    /// whose line the user turned off.
    var routeOverlaps: [RouteOverlap] = []
    @ObservationIgnored var overlapReading: OverlapReading?
    /// The wait before a new reading counts; tests replace it.
    @ObservationIgnored var overlapSettle: @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(2)) }
    /// Open `logs --follow` connections, keyed by registration identity.
    @ObservationIgnored var controlFollows: [ObjectIdentifier: ControlFollowRegistration] = [:]
    /// `zeovpn connect` and `disconnect` calls waiting for a final state.
    @ObservationIgnored var controlActions: [ObjectIdentifier: ControlActionWatch] = [:]
    /// Deletion calls in progress per profile (they can overlap), so the
    /// profile's actions hold until the last one returns.
    @ObservationIgnored var controlDeletions: [ProfileID: Int] = [:]
    /// The latest action error per profile.
    var profileMessages: [ProfileID: UIMessage] = [:]
    var profileReadiness: [ProfileID: ProfileReadinessDisplay] = [:]
    @ObservationIgnored var readinessGeneration: UInt64 = 0
    /// The newest generation whose query ended, and who waits for the next.
    @ObservationIgnored var settledReadinessGeneration: UInt64 = 0
    /// Approvals of a changed server key, from the press until the profile was
    /// written or refused.
    @ObservationIgnored var serverKeyApprovals = 0
    @ObservationIgnored var readinessWaiters: [CheckedContinuation<Void, Never>] = []
    /// Covers a connect call before its runtime state reaches the mirror.
    var connectionStarts: [ProfileID: Int] = [:]
    /// How many attempts have been started so far; it never goes down.
    @ObservationIgnored var attemptsStarted: [ProfileID: UInt64] = [:]
    /// Held through identity persistence and cleanup, independently of queries.
    var identitySaves: Set<ProfileID> = []
    var identityCleanupFailures: [ClientIdentityID: UIMessage] = [:]

    /// Every editor made and not yet gone; see ``isBeingEdited(_:)``.
    @ObservationIgnored var openEditors: [OpenEditor] = []
    /// Profiles whose new name is being saved for `zeovpn profile rename`. No
    /// editor opens for them: it would show, and later save, the old name.
    var renaming: Set<ProfileID> = []

    /// What is known about the imports of the listed OpenVPN profiles.
    var openVPNStates: [ProfileID: OpenVPNProfiles.Status] = [:]
    /// Until its new import was read, no notice is due for the old one.
    @ObservationIgnored var importReplacements: Set<ProfileID> = []

    // MARK: Client certificates

    /// What the certificates of saved profiles show about themselves. One
    /// without stored details has no entry.
    var certificateDetails: [ClientIdentityID: ClientIdentityDetails] = [:]
    /// The time every shown expiry is measured from.
    var certificateNow = Date()
    @ObservationIgnored var draftCertificateExpiry: Date?
    @ObservationIgnored var certificateGeneration: UInt64 = 0
    @ObservationIgnored var certificateTimer: Task<Void, Never>?
    @ObservationIgnored var certificateObservers: [any NSObjectProtocol] = []
    /// The date, the calendar, the clock and the wait of the expiry timer, and
    /// where date changes are posted; tests replace them before the model starts.
    @ObservationIgnored var certificateDate: @MainActor () -> Date = { Date() }
    @ObservationIgnored var certificateCalendar: @MainActor () -> Calendar = { .current }
    @ObservationIgnored var certificateInstant: @MainActor () -> ContinuousClock.Instant = { .now }
    @ObservationIgnored var certificateSleep: @Sendable (ContinuousClock.Instant) async throws -> Void = {
        try await Task.sleep(until: $0, clock: .continuous)
    }
    @ObservationIgnored var certificateNotices: NotificationCenter = .default

    // MARK: Approval of names

    /// What waits and what is kept, for each profile whose page was opened.
    var namesApprovals: [ProfileID: NamesApprovalState] = [:]
    @ObservationIgnored var namesApprovalReads: [ProfileID: UInt64] = [:]
    /// What the app knew when the helper said that names are not proven gone.
    /// It proves nothing about them, whatever it says.
    @ObservationIgnored var namesEvidenceAtTakeBack: [ProfileID: NamesEvidence] = [:]
    /// The connection whose names the user took back: it asks for nothing in the popover.
    var namesTakenBack: [ProfileID: AttemptID] = [:]

    // MARK: Automatic reconnect

    @ObservationIgnored private(set) lazy var reconnect = makeReconnectSupervisor()
    /// Requests to turn the option off that are still being saved.
    @ObservationIgnored var reconnectOffRequests: [ProfileID: Int] = [:]
    /// Test seam: awaited after a change of the option was written, before it
    /// is read back.
    @ObservationIgnored var beforePreferencesReadback: (@MainActor () async -> Void)?
    /// The clocks and the wait of the retry delays; tests replace them before
    /// the model starts.
    @ObservationIgnored var reconnectNow: @MainActor () -> ReconnectClockReading = { .current() }
    @ObservationIgnored var reconnectSleep: @Sendable (Duration) async throws -> Void = {
        try await Task.sleep(for: $0, clock: .continuous)
    }

    /// Watches the connected VPNs for one that receives nothing any more.
    @ObservationIgnored private(set) lazy var health = makeHealthMonitor()

    /// How long a restored connection has to hold before the user is told.
    /// Time asleep does not count. Tests replace it before the model starts.
    @ObservationIgnored var reconnectionHold: @Sendable () async throws -> Void = {
        try await Task.sleep(for: .seconds(60), clock: .suspending)
    }

    // MARK: Notifications

    /// Tests replace it before the model starts.
    @ObservationIgnored lazy var notifications = makeNotifications()
    /// The time a window gets to draw what just happened; tests replace it.
    @ObservationIgnored var notificationSettle: @MainActor () async -> Void = { try? await Task.sleep(for: .milliseconds(500)) }
    /// See ``NotificationDispatcher``; tests replace it.
    @ObservationIgnored var notificationUntilShown: @MainActor () async -> Void = { try? await Task.sleep(for: .seconds(10)) }
    /// Nothing is posted about the checks before: they start on their own, and
    /// the user can have turned that off.
    @ObservationIgnored var knowsNotificationSettings = false
    /// The profile page in the main window, while there is one.
    @ObservationIgnored weak var profilePage: ProfilePageProbe.CardView?
    /// The page's warning about the client certificate, while it shows one.
    @ObservationIgnored weak var certificateLine: CertificateWarningProbe.LineView?
    /// A click on a notification waits here until a view opens the window.
    var opensMainWindow = false
    /// The running app was opened again. Unlike above, whoever opened it decides
    /// whether the app becomes the active one: `open -g` leaves it as it is.
    var reopensMainWindow = false
    /// ⌘Q in the main window waits for the user's answer.
    var asksToQuit = false
    /// The open sheets that can show that question, the front one last.
    var quitSheets: [QuitSheet] = []

    // MARK: Open at login

    /// See ``LaunchMark``.
    @ObservationIgnored var openedAtLogin: Bool?
    @ObservationIgnored var loginMarkIsMeasured = LaunchMark.isMeasured(ProcessInfo.processInfo.operatingSystemVersion)
    /// The clock and the wait of the starts at login; tests replace them
    /// before the model starts.
    @ObservationIgnored var loginNow: @Sendable () -> ContinuousClock.Instant = { .now }
    @ObservationIgnored var loginSleep: @Sendable (Duration) async -> Void = {
        try? await Task.sleep(for: $0, clock: .continuous)
    }
    @ObservationIgnored var loginInterval: Duration = .seconds(2)
    /// How often owed cleanup is asked for again while a profile waits.
    @ObservationIgnored var loginCleanupInterval: Duration = .seconds(10)
    @ObservationIgnored var loginCleanup = LoginCleanup()
    /// Test seam: awaited by a start at login that is on its way, right before
    /// it goes to the runtime.
    @ObservationIgnored var loginStartHandedOver: (@MainActor () async -> Void)?
    /// What macOS reported last; nil before the first read.
    var loginItemStatus: LoginItemStatus?
    var loginItemIsChanging = false
    /// The value of the last change, if macOS did not make it.
    var loginItemFailedChange: Bool?
    @ObservationIgnored var loginItemReads: UInt64 = 0
    @ObservationIgnored var loginItemPublishedRead: UInt64 = 0

    // MARK: Credentials

    var credentialSlots: [ProfileID: [CredentialSlotDescriptor]] = [:]
    /// Slots with a saved entry that the profile does not ask for now, or
    /// whose settings cannot be read. They can only be forgotten.
    var unaskedSlots: [ProfileID: [CredentialSlotDescriptor]] = [:]
    var credentialStates: [CredentialKey: CredentialState] = [:]
    var credentialReadFailures: [CredentialKey: UIMessage] = [:]
    var forgetting: Set<CredentialKey> = []
    /// The OSStatus of a Forget that did not confirm removal.
    var forgetFailures: [CredentialKey: Int32] = [:]
    /// Secrets submitted without Remember for the current attempt.
    var memoryOnly: Set<MemoryOnlyCredential> = []
    /// Slots whose Remember starts checked in the attempt's prompt (replacement).
    var rememberPresets: [AttemptID: Set<CredentialSlotID>] = [:]

    // MARK: Helper

    var helperStatus: HelperStatus = .unavailable
    var helperMessage: UIMessage?
    /// The removal phase laid over every helper status read. An incomplete
    /// removal carries the profile IDs whose lease records remain. Set it
    /// only through ``setHelperRemovalPhase(_:)``, which advances
    /// ``helperPhaseGeneration``.
    private(set) var helperRemovalPhase: HelperRemovalPhase?
    /// Advanced by every removal phase change and registration submit, so a
    /// status read started before one is never published after it.
    @ObservationIgnored var helperPhaseGeneration: UInt64 = 0
    /// The phase generation of the last helper status read that was
    /// published, so a caller can tell a fresh status from a discarded read.
    @ObservationIgnored var helperPublishedGeneration: UInt64?
    /// The registration seen by that published read: `unavailable` alone
    /// does not say whether the helper is registered.
    @ObservationIgnored var helperPublishedRegistration: HelperRegistrationObservation?
    /// The status read in flight, if any, and the generation it started under.
    @ObservationIgnored var helperRefresh: (generation: UInt64, task: Task<Void, Never>)?
    /// How many calls joined a status read already in flight. Read only by
    /// tests, to know a caller joined a held read before they act.
    @ObservationIgnored var helperReadJoins = 0
    /// Each `zeovpn helper remove` waiting for its result, so quit can end it.
    @ObservationIgnored var controlHelperQueues: [ObjectIdentifier: ControlFollowQueue] = [:]
    /// The one registration in flight; the window and every command join it.
    @ObservationIgnored var helperRegistration: Task<HelperRegistrationResult, Never>?
    /// Each `zeovpn helper install` waiting for the helper to become ready.
    @ObservationIgnored var controlHelperWaiters: [ObjectIdentifier: HelperInstallWaiter] = [:]
    /// Re-reads the helper status while any install waiter exists, and only then.
    @ObservationIgnored var helperWaitLoop: Task<Void, Never>?
    /// How often the wait loop re-reads the helper status.
    @ObservationIgnored var helperWaitInterval: Duration = .seconds(2)
    /// The longest an install waiter is kept, whatever its client asked for.
    @ObservationIgnored var helperWaiterLifetime: Duration = .seconds(3600)
    /// Removals started in this app session: an install waiter compares it
    /// with its value on arrival to tell a helper paused by a removal during
    /// its wait from one paused by an earlier removal.
    @ObservationIgnored var helperRemovalsStarted: UInt64 = 0
    /// A removal was started and the helper has not been seen ready since: a
    /// paused helper is then explained by that removal.
    var helperRemovalUnresolved = false
    /// The status reads that follow while a cleanup holds the helper; see
    /// ``CleanupHold``.
    @ObservationIgnored var helperCleanupCheck: Task<Void, Never>?
    /// The current run of unreachable reads of an enabled registration, if
    /// any; see ``HelperUnresponsiveness``.
    @ObservationIgnored var helperUnresponsive: HelperUnresponsiveEpisode?
    /// The one delayed status read for that episode, so an idle app still
    /// confirms `notResponding`; keyed to the episode, cancelled when it ends.
    @ObservationIgnored var helperUnresponsiveCheck: Task<Void, Never>?
    /// How long an episode lasts before a fresh failed read is `notResponding`.
    @ObservationIgnored var helperUnresponsiveThreshold: Duration = HelperUnresponsiveness.threshold
    /// The least gap between counted failed reads; injectable for tests.
    @ObservationIgnored var helperUnresponsiveSpacing: Duration = HelperUnresponsiveness.spacing
    /// How long after the threshold the delayed read runs.
    @ObservationIgnored var helperUnresponsiveMargin: Duration = .milliseconds(500)
    /// The clock episodes are measured on; tests replace it.
    @ObservationIgnored var helperNow: @MainActor () -> ContinuousClock.Instant = { ContinuousClock.now }
    /// How the delayed read waits; tests replace it.
    @ObservationIgnored var helperSleep: @Sendable (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    /// Quits the app as the menu's Quit does; tests replace it.
    @ObservationIgnored var terminateApp: @MainActor () -> Void = {}
    /// A `zeovpn quit` has been answered; later ones join it.
    @ObservationIgnored var controlQuitRequested = false
    /// Test seam: awaited once a guarded quit's check found that the app may
    /// quit, before it looks again for a pending quit.
    @ObservationIgnored var guardedQuitChecked: (@MainActor () async -> Void)?

    /// The one way to change the removal phase: a status read that started
    /// under the old phase is then discarded instead of published.
    func setHelperRemovalPhase(_ phase: HelperRemovalPhase?) {
        if phase == .removing {
            helperRemovalsStarted &+= 1
            helperRemovalUnresolved = true
        }
        helperRemovalPhase = phase
        advanceHelperPhase()
    }

    /// The one way to advance ``helperPhaseGeneration``. An unresponsive
    /// episode belongs to the generation it began in, so it ends here, with
    /// its delayed read, before any read of the new generation is published.
    func advanceHelperPhase() {
        helperPhaseGeneration &+= 1
        helperUnresponsiveCheck?.cancel()
        helperUnresponsiveCheck = nil
        helperUnresponsive = nil
    }

    init(dependencies: AppDependencies) {
        self.dependencies = dependencies
        terminateApp = dependencies.terminate
        checks = dependencies.checks?()
        checks?.networkPeriod = dependencies.networkPeriod
        let (events, continuation) = AsyncStream.makeStream(of: RuntimeEvent.self, bufferingPolicy: .unbounded)
        // Said here and not when the event is received: a check must not use a
        // tunnel that broke while an earlier event is still worked on.
        let noteTunnel: @Sendable (ProfileID, Bool) -> UInt64
        if let checks { noteTunnel = checks.noteTunnel } else { noteTunnel = { _, _ in 0 } }
        coordinator = RuntimeCoordinator(
            profileStore: dependencies.profileStore,
            credentialStore: dependencies.credentialStore,
            helper: dependencies.helperLeaseService,
            engineService: dependencies.engineService,
            adapters: dependencies.adapters,
            clock: dependencies.clock,
            timeouts: dependencies.timeouts,
            takeBackApproval: { [approvals = dependencies.namesApproval, status = dependencies.helperStatusSource] profileID in
                await NamesApprovalCleanup.isGone(profileID, approvals: approvals, status: status)
            },
            // Runs inside a profile runtime: it only enqueues.
            observer: { profileID, state in
                continuation.yield(.state(profileID, state, breaks: noteTunnel(profileID, !Self.isConnected(state))))
            },
            detailsObserver: { profileID, details in
                continuation.yield(.details(profileID, details, breaks: noteTunnel(profileID, Self.usableInterface(details) == nil)))
            },
            attemptEndObserver: { profileID, report in
                continuation.yield(.ended(profileID, report))
            }
        )
        endEvents = { continuation.finish() }
        checks?.vpnName = { [weak self] id in self?.profiles.first { $0.id == id }.map { DisplayText.sanitize($0.displayName) } }
        drain = Task { [weak self] in
            for await event in events {
                guard let self else { return }
                await self.receive(event)
            }
        }
    }

    var credentialStore: CredentialStore { dependencies.credentialStore }
    var profileStore: ProfileStore { dependencies.profileStore }

    // MARK: Startup

    /// Loads the stores, resumes owed cleanup, reads the helper status, and
    /// listens for the unlock hint. Runs once.
    func start() async {
        guard !started else { return }
        started = true
        let launchedAt = loginNow()
        // A file of its own: checks work in whatever state the profiles are.
        checks?.failuresWereCounted = { [weak self] in self?.applyNotificationChecks() }
        await checks?.start()
        await loadStores()
        await refreshHelperStatus()
        await refreshLoginItem()
        observeCertificateDates()
        planLoginConnects(launchedAt: launchedAt)
    }

    /// Ends everything this model does, for good: attempts, reconnects, checks,
    /// timers and observers. Once this returns, for every caller, nothing of it
    /// runs or writes a file any more. An action of the user that is still in the
    /// middle of its steps is refused by the closed store at the next one.
    /// Call it after ``start()`` has returned, when no view shows the model.
    func stop() async {
        if stopping == nil { stopping = Task { await end() } }
        await stopping?.value
    }

    /// Does work that reaches a service outside this model. After ``stop()`` it
    /// does nothing and returns nil; what began before is waited for.
    func unlessStopped<T>(_ work: () async -> T) async -> T? {
        guard !isStopped else { return nil }
        actionsUnderWay += 1
        let result = await work()
        actionsUnderWay -= 1
        if actionsUnderWay == 0 {
            for waiting in actionsEnded { waiting.resume() }
            actionsEnded = []
        }
        return result
    }

    private func end() async {
        coordinator.markQuitting()
        reconnect.disarmAll()
        health.stopAll()
        finishControlFollows()
        notifications.shutDown()
        for observer in certificateObservers { certificateNotices.removeObserver(observer) }
        certificateObservers = []
        await checks?.stop()
        await withTaskGroup(of: Void.self) { [coordinator] group in
            for profileID in Set(profiles.map(\.id)).union(runtimeStates.keys) {
                group.addTask { await coordinator.disconnect(profileID: profileID) }
            }
        }
        endEvents()
        await drain?.value
        if actionsUnderWay > 0 { await withCheckedContinuation { actionsEnded.append($0) } }
        _ = await helperRegistration?.value
        await helperRefresh?.task.value
        // After the final states, which can have set these.
        var waits = [certificateTimer, helperWaitLoop, helperUnresponsiveCheck, helperCleanupCheck].compactMap(\.self)
        if let wait = overlapReading?.wait { waits.append(wait) }
        for wait in waits { wait.cancel() }
        advanceHelperPhase()
        for wait in waits { await wait.value }
        await certificateMark?.value
        await profileStore.endUse()
    }

    /// Loads both stores. Cleanup resumes only when the profiles and the
    /// cleanup records are both readable.
    func loadStores() async {
        // Read before the profiles: a check is only ever added to a profile that
        // exists, so one without a profile then is left over.
        let withChecks = checks?.profiles ?? []
        await profileStore.waitForOtherCopies()
        do {
            try await profileStore.load()
        } catch let error as ProfileStoreError {
            await profilesAreUnreadable(.profileStore(error))
            return
        } catch {
            await profilesAreUnreadable(.unexpected)
            return
        }
        await readStoreState()
        await resumeCleanupIfReady()
        await reloadLists()
        await removeChecks(ofMissing: withChecks)
    }

    /// The checks still run and can notify, so their settings have to hold.
    private func profilesAreUnreadable(_ message: UIMessage) async {
        storeStatus = .unreadable(message)
        let read = await profileStore.localPreferences
        checks?.newCheckSchedule = read.newCheckSchedule
        applyNotificationSettings(read)
    }

    /// Reads both states and the preferences before publishing either state,
    /// so no gate opens on a half-read store.
    func readStoreState() async {
        let state = await profileStore.state
        let manifest = await profileStore.manifestState
        await readLocalPreferences()
        manifestInRecovery = manifest == .recovery
        switch state {
        case .ready:
            storeStatus = .ready
        case .recovery(let report):
            reconnect.disarmAll()
            storeStatus = .recovery(report)
        }
    }

    func resumeCleanupIfReady() async {
        guard storeStatus == .ready, !manifestInRecovery else { return }
        do {
            try await coordinator.resumeCleanup()
            cleanupResumeMessage = nil
            await removeOpenVPNLeftovers()
        } catch let error as RuntimeError {
            cleanupResumeMessage = .runtime(error)
        } catch {
            cleanupResumeMessage = .unexpected
        }
    }

    // MARK: Runtime events

    private func receive(_ event: RuntimeEvent) async {
        let profileID: ProfileID
        let state: ProfileRuntimeState
        switch event {
        case .details(let id, let details, let breaks):
            tunnelBreaks[id] = breaks
            detailsGeneration[id, default: 0] &+= 1
            connectionDetails[id] = details
            watchHealth(of: id)
            readRouteOverlaps()
            readTunnels()
            notifyOfLocalRanges(id)
            notifyControlFollowers(id, details)
            return
        case .ended(let id, let report):
            reconnect.attemptEnded(id, report)
            notifications.handle { $0.attemptEnded(id, report, visible: $1) }
            notifications.sounds.handle { $0.attemptEnded(id, report) }
            return
        case .state(let id, let value, let breaks):
            tunnelBreaks[id] = breaks
            profileID = id
            state = value
        }
        apply(profileID, state)
        notifyControlActions(profileID, state)
        switch state {
        case .connected, .connectedWithPersistenceWarning, .failed, .disconnected, .cleanupPending:
            await refreshCredentialStates(profileID)
            await reloadCleanupLists()
            // A settled attempt takes or releases a helper lease, so the
            // status line's lease count is read again here, by a read that
            // starts after the settle: one already in flight may predate it.
            await refreshHelperStatus(startingNewRead: true)
        case .connecting, .waitingForAuthentication, .waitingForCredentialAccess, .finalizingCredentials,
             .disconnecting:
            break
        }
    }

    private func apply(_ profileID: ProfileID, _ state: ProfileRuntimeState) {
        let previous = runtimeStates[profileID]?.attemptID
        if runtimeStates[profileID] != state { runtimeStateRevisions[profileID, default: 0] &+= 1 }
        runtimeStates[profileID] = state
        watchHealth(of: profileID)
        readRouteOverlaps()
        readTunnels()
        reconnect.stateChanged(profileID, state)
        notifyOfState(profileID, state)
        notifyOfLocalRanges(profileID)
        let current = state.attemptID
        memoryOnly = memoryOnly.filter { $0.profileID != profileID || $0.attemptID == current }
        if let previous, previous != current { rememberPresets[previous] = nil }
    }

    /// Seeds a state for profiles the runtime has not reported on yet.
    func seedRuntimeStates() async {
        for profile in profiles where runtimeStates[profile.id] == nil {
            let state = await coordinator.state(of: profile.id)
            if runtimeStates[profile.id] == nil {
                runtimeStates[profile.id] = state
            }
        }
    }

    /// The optional query is a per-call test seam, never model state.
    func seedConnectionDetails(query: ((ProfileID) async -> RuntimeConnectionDetails)? = nil) async {
        for profile in profiles where connectionDetails[profile.id] == nil {
            let generation = detailsGeneration[profile.id, default: 0]
            let details: RuntimeConnectionDetails
            if let query { details = await query(profile.id) }
            else { details = await coordinator.connectionDetails(profileID: profile.id) }
            guard detailsGeneration[profile.id, default: 0] == generation,
                  profiles.contains(profile) else { continue }
            connectionDetails[profile.id] = details
            watchHealth(of: profile.id)
        }
        readRouteOverlaps()
        readTunnels()
    }
}

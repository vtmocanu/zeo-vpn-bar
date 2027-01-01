import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import VPNCore
import FixtureDNSRecord

/// The helper's lease and lifecycle coordinator.
///
/// One instance is shared by every connection. All state sits behind one lock
/// and each operation, including a whole unregister cleanup pass, runs under
/// it, so operations are serialized. The coordinator never calls back into a
/// router (lock order: router, then coordinator).
///
/// Durable state is one journal snapshot written before each mutation is
/// applied to disk. Memory mirrors only what the journal has committed: a
/// write that fails before its rename changes nothing, and a write whose
/// rename succeeded is committed. The one fail-safe exception is
/// `lifecycle.beginUnregister`, which sets quiescing in memory before
/// persisting it and stays quiescing when that write fails. Capability verifiers are memory-only: after a helper
/// restart a restored lease can no longer be queried or removed by capability
/// and is cleaned up through `lease.recover` or `lifecycle.beginUnregister`.
///
/// A journal or store that cannot be trusted puts the coordinator into a
/// degraded mode that needs manual recovery: it reports `quiescing`, refuses
/// every lease operation and cancel, and never rewrites the journal. Its
/// unregister reports `complete` only when `leases/` is verifiably empty.
///
/// It also owns the engine supervisor and is its ledger: the lease check and
/// every engine journal and lease-directory write go through this lock. A
/// lease that owns an engine is removed only after the engine is gone:
/// removal, recovery and unregister start the stop and answer a retryable
/// failure meanwhile, without waiting under the lock.
///
/// Ownership is memory-only. The connection that created a lease, or later
/// started its engine, owns it until that connection ends; a restored lease
/// has no owner. While a lease has an owner, no other connection can recover
/// it or begin an unregister. A complete unregister belongs to its connection
/// in the same way, so no other one can reopen the helper just before the
/// service is unregistered.
public final class LeaseCoordinator: PrivilegedOperationCoordinating, HelperHealthProviding, @unchecked Sendable {
    /// The single compiled-in storage root.
    static let productionRoot = "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.helper"
    static let maximumLeases = LeaseJournalSnapshot.maximumLeases
    static let maximumTombstones = LeaseJournalSnapshot.maximumTombstones

    private struct TrackedLease {
        var leaseID: LeaseID
        var profileID: ProfileID
        var createOperationID: OperationID
        var phase: LeaseJournalSnapshot.Phase
        /// `nil` for a lease restored from the journal or whose capability was
        /// never delivered.
        var verifier: CapabilityVerifier?
        /// The journaled engine record, when the lease owns an engine.
        var engine: LeaseJournalSnapshot.Engine?
        /// The live connection this lease belongs to; `nil` once it ended.
        var owner: EngineConnectionToken?

        func isOwnedByOther(than connection: EngineConnectionToken) -> Bool {
            owner.map { $0 != connection } ?? false
        }
    }

    private enum RemovalOutcome {
        case removed
        case alreadyAbsent
        case failed(LeaseCleanupErrorCode)
    }

    private enum Degradation {
        /// The root or `leases/` could not be opened or verified.
        case unverifiableStore
        /// The store is verified but the journal cannot be trusted.
        case invalidJournal(LeaseStore)
    }

    private let lock = NSLock()
    private let random: CapabilityRandomSource
    private let store: LeaseStore?
    private var degradation: Degradation?
    private var mode: LeaseJournalSnapshot.Mode = .active
    private var leases: [TrackedLease] = []
    /// The live connection whose unregister cleanup answered `complete`.
    private var unregisterOwner: EngineConnectionToken?
    private var tombstones: [LeaseJournalSnapshot.Tombstone] = []
    private var quarantinedIdentities: [UInt32] = []
    /// Engines whose teardown or protection cleanup is unproven, by lease
    /// and attempt. Memory only; the journal records stay authoritative.
    private var cleanupPending: Set<String> = []
    /// New engines and reactivation are refused while any engine's
    /// cleanup is pending ("trusted cleanup pending").
    private var trustedCleanupPending: Bool {
        !cleanupPending.isEmpty
    }
    private static func pendingKey(_ leaseID: LeaseID, _ attemptID: AttemptID) -> String { leaseID.rawValue + "|" + attemptID.rawValue }
    /// Created before the journal is loaded; it never holds its own lock
    /// while calling back here.
    let engineSupervisor: EngineSupervisor

    /// The production coordinator: the compiled-in root, owner UID 0, the system
    /// random source, POSIX primitives and the root engine seams. A helper not running as root starts
    /// degraded without touching the file system.
    public convenience init() {
        if geteuid() == 0 {
            self.init(
                root: Self.productionRoot,
                expectedOwnerUID: 0,
                random: SystemCapabilityRandomSource(),
                fileSystem: POSIXLeaseFileSystem(),
                engineEnvironment: .production()
            )
        } else {
            self.init(unverifiedWithRandom: SystemCapabilityRandomSource())
        }
    }

    private init(unverifiedWithRandom random: CapabilityRandomSource) {
        self.random = random
        self.engineSupervisor = EngineSupervisor(environment: .unavailable)
        self.store = nil
        self.degradation = .unverifiableStore
        self.mode = .quiescing
        engineSupervisor.attach(ledger: self)
    }

    /// Opens and reconciles the store at `root`: the production root path
    /// (through `init()`) and the test seam.
    init(
        root: String,
        expectedOwnerUID: uid_t,
        random: CapabilityRandomSource,
        fileSystem: LeaseFileSystem,
        engineEnvironment: EngineEnvironment = .unavailable
    ) {
        self.random = random
        self.engineSupervisor = EngineSupervisor(environment: engineEnvironment)
        let opened = try? LeaseStore.open(root: root, expectedOwnerUID: expectedOwnerUID, fileSystem: fileSystem)
        self.store = opened
        engineSupervisor.attach(ledger: self)
        guard let opened else {
            degradation = .unverifiableStore
            mode = .quiescing
            // No store, so no journal, but the range sweep needs neither.
            engineSupervisor.sweepReservedRangeWhileDegraded()
            return
        }
        load(from: opened)
    }

    // MARK: Startup

    private func load(from store: LeaseStore) {
        let snapshot: LeaseJournalSnapshot
        do {
            switch try store.readJournal() {
            case .missing:
                // A missing journal is only a fresh store when no lease
                // directory exists; otherwise state was lost.
                guard try !store.hasLeaseDirectoryEntries() else {
                    return degrade(store)
                }
                snapshot = .empty
            case .bytes(let data):
                snapshot = try LeaseJournalCodec.decode(data)
            case .oversized, .notRegularFile:
                return degrade(store)
            }
        } catch {
            return degrade(store)
        }

        store.removeStaleTemporaryJournal()
        mode = snapshot.mode
        tombstones = snapshot.tombstones
        quarantinedIdentities = snapshot.quarantinedIdentities
        leases = snapshot.leases.map {
            TrackedLease(
                leaseID: $0.leaseID,
                profileID: $0.profileID,
                createOperationID: $0.createOperationID,
                phase: $0.phase,
                verifier: nil,
                engine: $0.engine
            )
        }
        // Every engine left by the previous helper is pending until its
        // record is cleared, before anything is served.
        cleanupPending = Set(leases.compactMap { lease in lease.engine.map { Self.pendingKey(lease.leaseID, $0.attemptID) } })
        // The previous helper's engines: tear them down and sweep the
        // reserved range before anything is served.
        engineSupervisor.recoverAtStartup(journaled: leases.compactMap { lease in
            lease.engine.map { (leaseID: lease.leaseID, record: $0) }
        })
        // Finish removals interrupted after their intent was journaled. A
        // failure leaves the lease cleanup-pending for a later retry.
        for leaseID in leases.filter({ $0.phase == .removing }).map(\.leaseID) {
            _ = remove(leaseID: leaseID, in: store)
        }
        engineSupervisor.checkUnrecordedResolverKeys()
    }

    private func degrade(_ store: LeaseStore) {
        degradation = .invalidJournal(store)
        mode = .quiescing
        // The journal cannot say which engines ran, but the range sweep does
        // not need it: every reserved UID without a directory record is
        // still swept before anything is served.
        engineSupervisor.sweepReservedRangeWhileDegraded()
    }

    // MARK: Health

    public func currentHealth() -> HealthResult {
        lock.lock()
        defer { lock.unlock() }
        let count: Int
        switch degradation {
        case .none:
            count = leases.count
        case .invalidJournal(let store):
            count = (try? store.leaseDirectoryListing().leaseIDs.count) ?? 0
        case .unverifiableStore:
            count = 0
        }
        let clamped = UInt16(min(count, Self.maximumLeases))
        let reportedMode: HelperMode = isOperational && mode == .active && !trustedCleanupPending ? .active : .quiescing
        if let health = try? HealthResult(
            mode: reportedMode,
            buildVersion: HelperBuildMetadata.buildVersion,
            activeLeaseCount: clamped
        ) {
            return health
        }
        // Unreachable while the count is clamped; a zero count is always valid.
        return try! HealthResult(mode: .quiescing, buildVersion: HelperBuildMetadata.buildVersion, activeLeaseCount: 0)
    }

    // MARK: Dispatch

    public func handle(
        operation: PrivilegedIPCOperation,
        payload: JSONValue,
        requestID: RequestID,
        negotiatedVersion: UInt16,
        connection: EngineConnectionToken
    ) -> ResponseBody {
        lock.lock()
        defer { lock.unlock() }
        do {
            switch operation {
            case .leaseCreate:
                return try create(RequestPayloadDecoders.decodeLeaseCreate(payload), connection: connection)
            case .leaseQuery:
                return try query(RequestPayloadDecoders.decodeLeaseQuery(payload))
            case .leaseRemove:
                return try remove(RequestPayloadDecoders.decodeLeaseRemove(payload))
            case .leaseRecover:
                return try recover(RequestPayloadDecoders.decodeLeaseRecover(payload), connection: connection)
            case .lifecycleBeginUnregister:
                _ = try RequestPayloadDecoders.decodeBeginUnregister(payload)
                return beginUnregister(connection: connection)
            case .lifecycleCancelUnregister:
                _ = try RequestPayloadDecoders.decodeCancelUnregister(payload)
                return cancelUnregister(connection: connection)
            case .negotiate, .health, .engineStart, .engineStartOpenVPN, .engineStatus, .engineStop, .engineReconnect, .engineInternet,
                 .dnsApproval, .dnsApprove, .dnsWithdraw, .error:
                // Unreachable through the router: native and engine operations
                // are never routed here.
                return failure(.invalidRequest)
            }
        } catch let error as CodecSemanticError {
            return failure(error.code)
        } catch {
            return failure(.invalidRequest)
        }
    }

    public func connectionEnded(_ connection: EngineConnectionToken) {
        lock.lock()
        defer { lock.unlock() }
        for index in leases.indices where leases[index].owner == connection {
            leases[index].owner = nil
        }
        if unregisterOwner == connection { unregisterOwner = nil }
    }

    /// Whether the helper could end now without losing anything that the next
    /// one does not read from the journal. For a caller that lets no request in
    /// meanwhile.
    ///
    /// A lease without owner and engine does not count: it is in the journal,
    /// the next helper reads it from there, and nobody loses a connection.
    ///
    /// The supervisor is asked first: once every engine has exited, none can
    /// still get a journal record.
    func hasNothingToLose() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard engineSupervisor.isIdle else { return false }
        return isOperational && unregisterOwner == nil && cleanupPending.isEmpty
            && leases.allSatisfy { $0.engine == nil && $0.owner == nil && $0.phase != .removing }
    }

    // MARK: lease.create

    private func create(_ request: LeaseCreateRequest, connection: EngineConnectionToken) -> ResponseBody {
        guard let store = operationalStore() else { return failure(.quiescing) }
        guard mode == .active else { return failure(.quiescing) }

        if let existing = leases.first(where: { $0.createOperationID == request.operationID }) {
            guard existing.profileID == request.profileID else { return failure(.conflict) }
            return success(PayloadEncoders.leaseCreateResultPayload(.alreadyCreated(leaseID: existing.leaseID)))
        }
        if tombstones.contains(where: { $0.createOperationID == request.operationID }) {
            return failure(.conflict)
        }
        guard leases.count < Self.maximumLeases else { return failure(.conflict) }

        var staging = [UInt8](repeating: 0, count: LeaseCapability.byteCount)
        defer { staging.withUnsafeMutableBytes { wipe($0) } }
        guard staging.withUnsafeMutableBytes({ random.fill($0) }),
              let capability = try? LeaseCapability(copying: staging)
        else {
            return failure(.internalFailure)
        }
        let verifier = CapabilityVerifier.derive(from: capability)

        var leaseID = LeaseID()
        while leases.contains(where: { $0.leaseID == leaseID }) {
            leaseID = LeaseID()
        }
        leases.append(TrackedLease(
            leaseID: leaseID,
            profileID: request.profileID,
            createOperationID: request.operationID,
            phase: .active,
            verifier: verifier,
            owner: connection
        ))
        guard persist(store) else {
            leases.removeLast()
            return failure(.internalFailure)
        }
        do {
            try store.makeLeaseDirectory(leaseID)
        } catch {
            // Roll the record back so the operation ID is not consumed. If the
            // rollback cannot be journaled, keep memory equal to the journal:
            // the record stays, without a verifier, for `lease.recover`.
            let index = leases.count - 1
            leases.removeLast()
            if !persist(store) {
                leases.insert(TrackedLease(
                    leaseID: leaseID,
                    profileID: request.profileID,
                    createOperationID: request.operationID,
                    phase: .active,
                    verifier: nil,
                    owner: connection
                ), at: index)
            }
            return failure(.internalFailure)
        }
        return success(PayloadEncoders.leaseCreateResultPayload(.created(leaseID: leaseID, capability: capability)))
    }

    // MARK: lease.query / lease.remove

    private func query(_ request: borrowing LeaseQueryRequest) -> ResponseBody {
        guard operationalStore() != nil else { return failure(.quiescing) }
        let presented = request.withCapabilityBytes { CapabilityVerifier.derive(fromCapabilityBytes: $0) }
        guard let index = matchingLease(profileID: request.profileID, leaseID: request.leaseID, presented: presented) else {
            return failure(.notFound)
        }
        let state: LeaseState = leases[index].phase == .removing ? .cleanupPending : .active
        return success(PayloadEncoders.leaseQueryResultPayload(LeaseQueryResult(state: state)))
    }

    private func remove(_ request: borrowing LeaseRemoveRequest) -> ResponseBody {
        guard let store = operationalStore() else { return failure(.quiescing) }
        let presented = request.withCapabilityBytes { CapabilityVerifier.derive(fromCapabilityBytes: $0) }
        let leaseID = request.leaseID
        let tracked = leases.contains { $0.leaseID == leaseID }
        guard matchingLease(profileID: request.profileID, leaseID: leaseID, presented: presented) != nil else {
            // An untracked lease ID is already gone (idempotent remove); a
            // tracked lease with the wrong profile or capability is untouched.
            guard tracked else {
                return success(PayloadEncoders.leaseRemoveResultPayload(LeaseRemoveResult(outcome: .alreadyAbsent)))
            }
            return failure(.notFound)
        }
        switch remove(leaseID: leaseID, in: store) {
        case .removed:
            return success(PayloadEncoders.leaseRemoveResultPayload(LeaseRemoveResult(outcome: .removed)))
        case .alreadyAbsent:
            return success(PayloadEncoders.leaseRemoveResultPayload(LeaseRemoveResult(outcome: .alreadyAbsent)))
        case .failed(let code):
            return singleLeaseFailure(code)
        }
    }

    /// Finds the lease whose full tuple matches. The verifier comparison always
    /// runs, against a placeholder when there is no stored verifier, and both
    /// halves of the predicate are evaluated without short-circuiting.
    private func matchingLease(profileID: ProfileID, leaseID: LeaseID, presented: CapabilityVerifier) -> Int? {
        let index = leases.firstIndex { $0.leaseID == leaseID }
        let stored = index.flatMap { leases[$0].verifier }
        let verifierMatches = presented.matches(stored ?? CapabilityVerifier.placeholder)
        let profileMatches = index.map { leases[$0].profileID == profileID } ?? false
        let found = (bit(stored != nil) & bit(verifierMatches) & bit(profileMatches)) == 1
        return found ? index : nil
    }

    // MARK: lease.recover

    private func recover(_ request: LeaseRecoverRequest, connection: EngineConnectionToken) -> ResponseBody {
        guard let store = operationalStore() else { return failure(.quiescing) }
        if let lease = leases.first(where: { $0.createOperationID == request.operationID }) {
            guard lease.profileID == request.profileID else { return failure(.conflict) }
            // Retryable: the caller's cleanup stays owed until the owner's
            // connection ended.
            guard !lease.isOwnedByOther(than: connection) else { return failure(.internalFailure) }
            switch remove(leaseID: lease.leaseID, in: store) {
            case .removed:
                return success(PayloadEncoders.leaseRecoverResultPayload(LeaseRecoverResult(outcome: .removed)))
            case .alreadyAbsent:
                return success(PayloadEncoders.leaseRecoverResultPayload(LeaseRecoverResult(outcome: .alreadyAbsent)))
            case .failed(let code):
                return singleLeaseFailure(code)
            }
        }
        if let tombstone = tombstones.first(where: { $0.createOperationID == request.operationID }) {
            guard tombstone.profileID == request.profileID else { return failure(.conflict) }
            return success(PayloadEncoders.leaseRecoverResultPayload(LeaseRecoverResult(outcome: .alreadyAbsent)))
        }
        // Unknown: burn the operation ID so a delayed create with it cannot
        // produce a lease nobody will clean up. The burn lasts while the
        // tombstone survives the FIFO bound.
        let evicted = appendTombstone(.init(createOperationID: request.operationID, profileID: request.profileID))
        guard persist(store) else {
            tombstones.removeLast()
            if let evicted { tombstones.insert(evicted, at: 0) }
            return failure(.internalFailure)
        }
        return success(PayloadEncoders.leaseRecoverResultPayload(LeaseRecoverResult(outcome: .alreadyAbsent)))
    }

    // MARK: lifecycle

    private func beginUnregister(connection: EngineConnectionToken) -> ResponseBody {
        let store: LeaseStore
        switch degradation {
        case .unverifiableStore:
            return failure(.internalFailure)
        case .invalidJournal(let degradedStore):
            // No journal to trust: report every lease-named entry for manual
            // recovery and touch nothing. Any other entry is state nobody can
            // account for, so the outcome is unknown rather than complete.
            guard let listing = try? degradedStore.leaseDirectoryListing(),
                  listing.otherEntryCount == 0
            else {
                return failure(.internalFailure)
            }
            let results = listing.leaseIDs.prefix(Self.maximumLeases).map {
                LeaseCleanupResult(leaseID: $0, outcome: .failed(.journalInvalid))
            }
            return unregisterResult(Array(results))
        case .none:
            guard let operational = self.store else { return failure(.internalFailure) }
            store = operational
        }

        // Refused before anything changes while another live connection owns a
        // lease or a finished unregister.
        guard !leases.contains(where: { $0.isOwnedByOther(than: connection) }),
              unregisterOwner == nil || unregisterOwner == connection
        else {
            return failure(.conflict)
        }
        unregisterOwner = nil

        // Quiesce in memory first so no create can slip in, then persist before
        // any cleanup. A failed persist stays quiesced and cleans nothing.
        mode = .quiescing
        guard persist(store) else { return failure(.internalFailure) }

        // An entry that is not a lease directory is state nobody can account
        // for, so the cleanup cannot be reported, let alone as complete.
        guard let listing = try? store.leaseDirectoryListing(), listing.otherEntryCount == 0 else {
            return failure(.internalFailure)
        }
        let entries = listing.leaseIDs
        let trackedIDs = Set(leases.map(\.leaseID))
        // A directory with no record has no proof of ownership: report it and
        // never remove it.
        var failures = entries.filter { !trackedIDs.contains($0) }.map {
            LeaseCleanupResult(leaseID: $0, outcome: .failed(.ownershipMismatch))
        }
        var cleaned: [LeaseCleanupResult] = []
        for leaseID in leases.map(\.leaseID).sorted(by: { $0.rawValue < $1.rawValue }) {
            switch remove(leaseID: leaseID, in: store) {
            case .removed:
                cleaned.append(LeaseCleanupResult(leaseID: leaseID, outcome: .removed))
            case .alreadyAbsent:
                cleaned.append(LeaseCleanupResult(leaseID: leaseID, outcome: .alreadyAbsent))
            case .failed(let code):
                failures.append(LeaseCleanupResult(leaseID: leaseID, outcome: .failed(code)))
            }
        }
        if failures.isEmpty { unregisterOwner = connection }
        // Failures first so a truncated report still shows every reason the
        // outcome is partial.
        return unregisterResult(Array((failures + cleaned).prefix(Self.maximumLeases)))
    }

    private func unregisterResult(_ results: [LeaseCleanupResult]) -> ResponseBody {
        let partial = results.contains {
            if case .failed = $0.outcome { true } else { false }
        }
        guard let result = try? BeginUnregisterResult(outcome: partial ? .partial : .complete, leases: results) else {
            return failure(.internalFailure)
        }
        return success(PayloadEncoders.beginUnregisterResultPayload(result))
    }

    private func cancelUnregister(connection: EngineConnectionToken) -> ResponseBody {
        guard let store = operationalStore(), !trustedCleanupPending else { return failure(.quiescing) }
        guard mode == .quiescing else {
            return success(PayloadEncoders.cancelUnregisterResultPayload(CancelUnregisterResult(outcome: .alreadyActive)))
        }
        guard unregisterOwner == nil || unregisterOwner == connection else { return failure(.conflict) }
        mode = .active
        guard persist(store) else {
            mode = .quiescing
            return failure(.internalFailure)
        }
        unregisterOwner = nil
        return success(PayloadEncoders.cancelUnregisterResultPayload(CancelUnregisterResult(outcome: .active)))
    }

    // MARK: Removal

    /// Removes one tracked lease: verify ownership, journal the intent, remove
    /// the empty directory, then drop the record and tombstone its operation ID.
    /// An ownership mismatch or an uncommitted intent leaves the lease in its
    /// previous phase and its directory untouched; a failure after the intent
    /// is committed leaves it cleanup-pending for a retry.
    private func remove(leaseID: LeaseID, in store: LeaseStore) -> RemovalOutcome {
        guard let index = leases.firstIndex(where: { $0.leaseID == leaseID }) else {
            return .alreadyAbsent
        }
        // A lease that owns an engine goes only after the engine is gone.
        // The stop starts here and the caller retries; nothing waits.
        if engineSupervisor.stopForLeaseRemoval(leaseID, journaled: leases[index].engine) || leases[index].engine != nil {
            return .failed(.cleanupFailed)
        }
        let state: LeaseStore.DirectoryState
        do {
            state = try store.directoryState(leaseID)
        } catch {
            return .failed(.cleanupFailed)
        }
        if state == .foreign { return .failed(.ownershipMismatch) }

        let previousPhase = leases[index].phase
        leases[index].phase = .removing
        guard persist(store) else {
            leases[index].phase = previousPhase
            return .failed(.cleanupFailed)
        }

        var outcome = RemovalOutcome.alreadyAbsent
        if state == .owned {
            do {
                try store.removeEngineIdentityFile(leaseID)
                try store.removeLeaseDirectory(leaseID)
                outcome = .removed
            } catch let error as LeaseFileSystemError where error.code == ENOENT {
                outcome = .alreadyAbsent
            } catch {
                return .failed(.cleanupFailed)
            }
        }

        let removed = leases.remove(at: index)
        let evicted = appendTombstone(.init(createOperationID: removed.createOperationID, profileID: removed.profileID))
        guard persist(store) else {
            // Keep memory equal to the journal, which still records the removal
            // intent; a retry finds the directory gone and finishes.
            tombstones.removeLast()
            if let evicted { tombstones.insert(evicted, at: 0) }
            leases.insert(removed, at: index)
            return .failed(.cleanupFailed)
        }
        return outcome
    }

    /// Appends a tombstone, evicting the oldest past the bound. Returns the
    /// evicted entry so a failed persist can restore it.
    private func appendTombstone(_ tombstone: LeaseJournalSnapshot.Tombstone) -> LeaseJournalSnapshot.Tombstone? {
        tombstones.append(tombstone)
        guard tombstones.count > Self.maximumTombstones else { return nil }
        return tombstones.removeFirst()
    }

    /// M3 D2c-1: the fixture DNS activation as it stands now. Read fresh on
    /// every call; a degraded or unverified store is refused even when the
    /// file itself is valid.
    func fixtureActivation(now: Int64, probe: any FixtureOwnerProbe) -> FixtureActivationRead {
        let file: FixtureActivationFile
        lock.lock()
        if isOperational, let store { file = store.readFixtureActivation() } else { file = .refused(.degraded) }
        lock.unlock()
        return FixtureActivationRead.evaluate(file, now: now, probe: probe)
    }

    /// The user's approvals as they stand now, under the same rules.
    func dnsApprovals(uid: UInt32?, profileID: ProfileID, now: Int64) -> DNSApprovals {
        let grant: FixtureActivationFile?, own: FixtureActivationFile
        lock.lock()
        if isOperational, let store {
            grant = store.readPilotGrant()
            own = uid.map { store.readApproval(uid: $0, profileID: profileID) } ?? .absent
        } else {
            (grant, own) = (.refused(.degraded), .refused(.degraded))
        }
        lock.unlock()
        return DNSApprovals(user: UserApprovalRead.evaluate(own, uid: uid ?? 0, profileID: profileID), grant: PilotGrantRead.evaluate(grant, now: now))
    }

    func saveDNSApproval(_ approval: DNSApproval) -> LeaseStore.ApprovalWrite {
        lock.lock()
        defer { lock.unlock() }
        guard isOperational, let store else { return .unchanged }
        return store.writeApproval(approval)
    }

    /// Takes from the user's approvals the servers and keys that the profile
    /// no longer lists. False when an old one could still count.
    func narrowDNSApproval(uid: UInt32, profileID: ProfileID, to gateways: ProfileGateways) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard isOperational, let store else { return false }
        switch UserApprovalRead.evaluate(store.readApproval(uid: uid, profileID: profileID), uid: uid, profileID: profileID) {
        case .none: return true
        case .unreadable: return false
        case .decided(let approval):
            let narrowed = approval.narrowed(to: gateways)
            return narrowed == approval || store.writeApproval(narrowed) == .saved
        }
    }

    func takeBackDNSApproval(uid: UInt32, profileID: ProfileID, now: Int64) -> LeaseStore.TakingBack {
        lock.lock()
        defer { lock.unlock() }
        guard isOperational, let store else { return .notSaved }
        let grant: LeaseStore.GrantConcern = switch PilotGrantRead.evaluate(store.readPilotGrant(), now: now) {
        case .notArmed, .absent: .none
        case .active(let grant): grant.uid == uid && grant.entries.contains { $0.profileID == profileID } ? .named : .none
        case .refused, .invalid: .unknown
        }
        return store.takeBackApproval(uid: uid, profileID: profileID, now: now, grant: grant)
    }

    func proposePilot(_ proposal: DNSPilotProposal) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard isOperational, let store else { return false }
        return store.writePilotProposal(proposal)
    }

    func withdrawPilotProposal(uid: UInt32, profileID: ProfileID) {
        lock.lock()
        defer { lock.unlock() }
        guard isOperational, let store else { return }
        store.removePilotProposal(uid: uid, profileID: profileID)
    }

    // MARK: Helpers

    private var isOperational: Bool {
        if case .none = degradation { true } else { false }
    }

    private func bit(_ value: Bool) -> UInt8 {
        value ? 1 : 0
    }

    private func operationalStore() -> LeaseStore? {
        isOperational ? store : nil
    }

    private func snapshot() -> LeaseJournalSnapshot {
        LeaseJournalSnapshot(
            schemaVersion: LeaseJournalSnapshot.currentSchemaVersion,
            mode: mode,
            leases: leases.map {
                .init(
                    leaseID: $0.leaseID,
                    profileID: $0.profileID,
                    createOperationID: $0.createOperationID,
                    phase: $0.phase,
                    engine: $0.engine
                )
            },
            tombstones: tombstones,
            quarantinedIdentities: quarantinedIdentities
        )
    }

    /// Writes the snapshot. `true` means committed (the rename succeeded).
    private func persist(_ store: LeaseStore) -> Bool {
        guard let data = try? LeaseJournalCodec.encode(snapshot()) else { return false }
        do {
            try store.writeJournal(data)
            return true
        } catch {
            return false
        }
    }

    /// A single-lease cleanup failure. An ownership mismatch is permanent, so it
    /// is a non-retryable `conflict`; anything else is a retryable
    /// `internalFailure`.
    private func singleLeaseFailure(_ code: LeaseCleanupErrorCode) -> ResponseBody {
        code == .ownershipMismatch ? failure(.conflict) : failure(.internalFailure)
    }

    private func success(_ result: JSONValue) -> ResponseBody {
        .success(result)
    }

    private func failure(_ code: PrivilegedIPCErrorCode) -> ResponseBody {
        .failure(CodecErrorCatalog.payload(for: code))
    }

    private func wipe(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress else { return }
        memset_s(base, buffer.count, 0, buffer.count)
    }
}

// MARK: Engine ledger

extension LeaseCoordinator: EngineLeaseLedger {
    func checkLease(profileID: ProfileID, leaseID: LeaseID, capability: UnsafeRawBufferPointer) -> EngineLeaseCheck {
        let presented = CapabilityVerifier.derive(fromCapabilityBytes: capability)
        lock.lock()
        defer { lock.unlock() }
        guard operationalStore() != nil else { return .unavailable }
        guard let index = matchingLease(profileID: profileID, leaseID: leaseID, presented: presented),
              leases[index].phase == .active
        else {
            return .notFound
        }
        return .valid(acceptingStarts: mode == .active && !trustedCleanupPending)
    }

    func claimLease(profileID: ProfileID, leaseID: LeaseID, for connection: EngineConnectionToken) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard operationalStore() != nil, mode == .active, !trustedCleanupPending,
              let index = leases.firstIndex(where: { $0.leaseID == leaseID }),
              leases[index].profileID == profileID, leases[index].phase == .active
        else {
            return false
        }
        leases[index].owner = connection
        return true
    }

    func occupiedEngineResources() -> (units: Set<Int>, identities: Set<UInt32>) {
        lock.lock()
        defer { lock.unlock() }
        let engines = leases.compactMap(\.engine)
        return (
            Set(engines.map(\.interfaceUnit)),
            Set(engines.map(\.engineUID)).union(engines.map(\.engineGID)).union(quarantinedIdentities)
        )
    }

    func reserveEngine(_ intent: EngineIntent) -> EngineReservation {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(), !trustedCleanupPending, mode == .active,
              let index = leases.firstIndex(where: { $0.leaseID == intent.leaseID }),
              leases[index].phase == .active
        else {
            return .leaseUnavailable
        }
        if let existing = leases[index].engine,
           existing.attemptID != intent.attemptID || existing.process != nil || existing.holdsNetworkState {
            return .leaseUnavailable
        }
        let others = leases.enumerated().filter { $0.offset != index }.compactMap(\.element.engine)
        if others.contains(where: { $0.interfaceUnit == intent.interfaceUnit }) {
            return .unitTaken
        }
        let heldIdentities = Set(others.map(\.engineUID)).union(others.map(\.engineGID)).union(quarantinedIdentities)
        guard !heldIdentities.contains(intent.uid), !heldIdentities.contains(intent.gid) else {
            return .identityTaken
        }
        let previous = leases[index].engine
        leases[index].engine = LeaseJournalSnapshot.Engine(
            attemptID: intent.attemptID,
            interfaceUnit: intent.interfaceUnit,
            engineUID: intent.uid,
            engineGID: intent.gid
        )
        guard persist(store) else {
            leases[index].engine = previous
            return .notWritten
        }
        return .reserved
    }

    func recordEngineProcess(leaseID: LeaseID, attemptID: AttemptID, process: EngineProcessIdentity) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              let index = leases.firstIndex(where: { $0.leaseID == leaseID }),
              let previous = leases[index].engine,
              previous.attemptID == attemptID
        else {
            return false
        }
        var updated = previous
        updated.processID = process.processID
        updated.processStartSeconds = process.startSeconds
        updated.processStartMicroseconds = process.startMicroseconds
        leases[index].engine = updated
        guard persist(store) else {
            leases[index].engine = previous
            return false
        }
        return true
    }

    func writeEngineIdentityFile(leaseID: LeaseID, bytes: UnsafeRawBufferPointer, uid: UInt32, gid: UInt32) throws -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              let engine = leases.first(where: { $0.leaseID == leaseID })?.engine,
              engine.engineUID == uid, engine.engineGID == gid
        else {
            throw LeaseFileSystemError(code: EPERM)
        }
        return try store.writeEngineIdentityFile(leaseID, bytes: bytes, uid: uid, gid: gid)
    }

    func removeEngineIdentityFile(leaseID: LeaseID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store else { return false }
        return (try? store.removeEngineIdentityFile(leaseID)) != nil
    }

    func updateProtectionRoutes(leaseID: LeaseID, attemptID: AttemptID, routes: [LeaseJournalSnapshot.ProtectionRoute]) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              let index = leases.firstIndex(where: { $0.leaseID == leaseID }),
              let previous = leases[index].engine,
              previous.attemptID == attemptID
        else {
            return false
        }
        // Production encoding does not validate, so the proposed journal is
        // validated here exactly as the decoder will (per-engine bounds and
        // keys, journal-wide key uniqueness) and never written otherwise.
        // Only the protection list is replaced: resolver and guard records
        // (schema v6) stay, so a route update never drops owed DNS cleanup.
        var network = previous.network ?? .init(protectionRoutes: [])
        network.protectionRoutes = routes
        let replacement: LeaseJournalSnapshot.Network? = routes.isEmpty && !network.carriesDNS ? nil : network
        var proposed = snapshot()
        proposed.leases[index].engine?.network = replacement
        guard (try? LeaseJournalCodec.validate(proposed)) != nil else { return false }
        leases[index].engine?.network = replacement
        guard persist(store) else {
            leases[index].engine = previous
            return false
        }
        return true
    }

    /// M3 D1: replaces one engine's resolver and guard records (schema v6),
    /// keeping its protection routes. Nil clears a member; a caller clears one
    /// only on a verified outcome (the resolver proven absent or removed by its
    /// live session, the guard proven absent after its delete). Validated
    /// exactly as the decoder will validate a v6 file, then persisted; builds
    /// that cannot write v6 refuse and nothing changes.
    func updateDNSRecords(leaseID: LeaseID, attemptID: AttemptID, resolvers: [LeaseJournalSnapshot.Resolver]?,
                          guards: [LeaseJournalSnapshot.Guard]?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              let index = leases.firstIndex(where: { $0.leaseID == leaseID }),
              let previous = leases[index].engine,
              previous.attemptID == attemptID
        else {
            return false
        }
        var network = previous.network ?? .init(protectionRoutes: [])
        network.resolvers = resolvers
        network.guards = guards
        let replacement: LeaseJournalSnapshot.Network? = network.protectionRoutes.isEmpty && !network.carriesDNS ? nil : network
        var proposed = snapshot()
        proposed.leases[index].engine?.network = replacement
        if replacement?.carriesDNS == true { proposed.schemaVersion = 6 }
        guard (try? LeaseJournalCodec.validate(proposed)) != nil else { return false }
        leases[index].engine?.network = replacement
        guard persist(store) else {
            leases[index].engine = previous
            return false
        }
        return true
    }

    func transferProtectionRoute(key: String, from source: LeaseID, attempt sourceAttempt: AttemptID,
                                 to target: LeaseID, attempt targetAttempt: AttemptID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              leases.first(where: { $0.leaseID == source })?.engine?.attemptID == sourceAttempt,
              leases.first(where: { $0.leaseID == target })?.engine?.attemptID == targetAttempt,
              let moved = try? snapshot().transferringProtectionRoute(key: key, from: source, to: target)
        else {
            return false
        }
        // `snapshot()` keeps the tracked order, so the engines map back by index.
        let previous = leases.map(\.engine)
        for index in leases.indices { leases[index].engine = moved.leases[index].engine }
        guard persist(store) else {
            for index in leases.indices { leases[index].engine = previous[index] }
            return false
        }
        return true
    }

    func protectionRoutes(leaseID: LeaseID, attemptID: AttemptID) -> [LeaseJournalSnapshot.ProtectionRoute] {
        lock.lock()
        defer { lock.unlock() }
        guard let engine = leases.first(where: { $0.leaseID == leaseID })?.engine, engine.attemptID == attemptID else { return [] }
        return engine.network?.protectionRoutes ?? []
    }

    func dnsRecords(leaseID: LeaseID, attemptID: AttemptID) -> DNSRecordsRead {
        lock.lock()
        defer { lock.unlock() }
        guard let engine = leases.first(where: { $0.leaseID == leaseID })?.engine, engine.attemptID == attemptID else {
            return .attemptMismatch
        }
        return ResolverJournalMapping.read(engine.network)
    }

    func dnsGuardPrefixes(excludingLease leaseID: LeaseID) -> [IPPrefix] {
        lock.lock()
        defer { lock.unlock() }
        return leases.filter { $0.leaseID != leaseID }
            .flatMap { $0.engine?.network?.guards ?? [] }.compactMap { IPPrefix(rawValue: $0.prefix) }
    }

    func hasDNSResolver(profileID: ProfileID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return leases.contains { $0.profileID == profileID && !($0.engine?.network?.resolvers ?? []).isEmpty }
    }

    func dnsResolverLeases(excludingLease leaseID: LeaseID) -> [LeaseID: AttemptID] {
        lock.lock()
        defer { lock.unlock() }
        var held: [LeaseID: AttemptID] = [:]
        for lease in leases where lease.leaseID != leaseID {
            guard let engine = lease.engine, !(engine.network?.resolvers ?? []).isEmpty else { continue }
            held[lease.leaseID] = engine.attemptID
        }
        return held
    }

    func allProtectionRoutes() -> [LeaseJournalSnapshot.ProtectionRoute] {
        lock.lock()
        defer { lock.unlock() }
        return leases.flatMap { $0.engine?.network?.protectionRoutes ?? [] }
    }

    func journaledAttempt(leaseID: LeaseID) -> AttemptID? {
        lock.lock()
        defer { lock.unlock() }
        return leases.first(where: { $0.leaseID == leaseID })?.engine?.attemptID
    }

    func journaledEngines() -> [(leaseID: LeaseID, attemptID: AttemptID, interfaceUnit: Int)] {
        lock.lock()
        defer { lock.unlock() }
        return leases.compactMap { lease in lease.engine.map { (lease.leaseID, $0.attemptID, $0.interfaceUnit) } }
    }

    func markCleanupPending(leaseID: LeaseID, attemptID: AttemptID) {
        lock.lock()
        defer { lock.unlock() }
        guard leases.first(where: { $0.leaseID == leaseID })?.engine?.attemptID == attemptID else { return }
        cleanupPending.insert(Self.pendingKey(leaseID, attemptID))
    }

    func clearEngine(leaseID: LeaseID, attemptID: AttemptID, quarantining uid: UInt32?) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(),
              let index = leases.firstIndex(where: { $0.leaseID == leaseID }),
              let previous = leases[index].engine,
              previous.attemptID == attemptID,
              !previous.holdsNetworkState
        else {
            return false
        }
        let previousQuarantine = quarantinedIdentities
        leases[index].engine = nil
        if let uid, !quarantinedIdentities.contains(uid) {
            quarantinedIdentities.append(uid)
        }
        guard persist(store) else {
            leases[index].engine = previous
            quarantinedIdentities = previousQuarantine
            return false
        }
        cleanupPending.remove(Self.pendingKey(leaseID, attemptID))
        return true
    }

    func isQuarantined(_ uid: UInt32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return quarantinedIdentities.contains(uid)
    }

    func quarantine(_ uid: UInt32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(), LeaseJournalSnapshot.engineIdentities.contains(uid) else { return false }
        guard !quarantinedIdentities.contains(uid) else { return true }
        quarantinedIdentities.append(uid)
        guard persist(store) else {
            quarantinedIdentities.removeLast()
            return false
        }
        return true
    }

    func journaledEngineIdentities() -> [UInt32] {
        lock.lock()
        defer { lock.unlock() }
        return leases.compactMap(\.engine?.engineUID)
    }

    func releaseQuarantine(_ uid: UInt32) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let store = operationalStore(), let position = quarantinedIdentities.firstIndex(of: uid) else { return false }
        quarantinedIdentities.remove(at: position)
        guard persist(store) else {
            quarantinedIdentities.insert(uid, at: position)
            return false
        }
        return true
    }
}

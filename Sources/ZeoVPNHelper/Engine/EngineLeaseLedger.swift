import Foundation
import PrivilegedIPC
import VPNCore
#if ZEOVPN_ROUTE_SLICE
import FixtureDNSRecord
#endif

/// What the lease tuple check found.
enum EngineLeaseCheck: Equatable, Sendable {
    /// The tuple matches a tracked, active lease. New engines start only
    /// while the helper is active, not quiescing.
    case valid(acceptingStarts: Bool)
    /// No tracked, active lease with this profile, ID and capability; the
    /// answer is identical whichever part failed.
    case notFound
    /// The store or journal is degraded.
    case unavailable
}

/// Journal phase 1 for one engine: what it will hold, before anything is
/// created.
struct EngineIntent: Equatable, Sendable {
    let leaseID: LeaseID
    let attemptID: AttemptID
    let interfaceUnit: Int
    let uid: UInt32
    let gid: UInt32
}

enum EngineReservation: Equatable, Sendable {
    case reserved
    /// Another engine's journal record holds the unit.
    case unitTaken
    /// Another engine holds the UID or GID, or it is quarantined.
    case identityTaken
    /// The lease is gone, removing, or already has another attempt's engine.
    case leaseUnavailable
    /// The journal write did not commit.
    case notWritten
}

/// The lease coordinator's side of engine supervision: the lease check and
/// every journal and lease-directory write. Each call takes the coordinator
/// lock for its own duration only; the supervisor never holds its own lock
/// while calling here, and the coordinator never calls back while holding
/// its lock except to start a stop, which does not wait.
protocol EngineLeaseLedger: AnyObject, Sendable {
    func checkLease(profileID: ProfileID, leaseID: LeaseID, capability: UnsafeRawBufferPointer) -> EngineLeaseCheck
    /// Makes `connection` the lease's owner, for a start whose capability was
    /// checked and whose engine is registered. `false`, with the owner
    /// unchanged, when the lease is gone or being removed, or new engines may
    /// not start: an unregister that began after the check wins.
    func claimLease(profileID: ProfileID, leaseID: LeaseID, for connection: EngineConnectionToken) -> Bool
    /// Units and identities held by journaled engines, and quarantined UIDs.
    func occupiedEngineResources() -> (units: Set<Int>, identities: Set<UInt32>)
    /// Journals the intent, replacing the same attempt's earlier intent (a
    /// retry after `EBUSY`), after re-checking under the lock that no other
    /// engine holds the unit or identity.
    func reserveEngine(_ intent: EngineIntent) -> EngineReservation
    /// Journal phase 2. `false` when it did not commit.
    func recordEngineProcess(leaseID: LeaseID, attemptID: AttemptID, process: EngineProcessIdentity) -> Bool
    /// Writes `client.p12` in the lease directory, owned by the engine's UID
    /// and GID with mode 0400, and returns a fresh read-only descriptor at
    /// offset 0.
    func writeEngineIdentityFile(leaseID: LeaseID, bytes: UnsafeRawBufferPointer, uid: UInt32, gid: UInt32) throws -> Int32
    /// Unlinks `client.p12` by its fixed name; an absent file is success.
    func removeEngineIdentityFile(leaseID: LeaseID) -> Bool
    /// Replaces the engine's protection routes in one journal write; an
    /// empty list removes its network state. `false` when the lease or
    /// attempt does not match, a key is already held by another engine, or
    /// the write did not commit (the previous state is kept).
    func updateProtectionRoutes(leaseID: LeaseID, attemptID: AttemptID, routes: [LeaseJournalSnapshot.ProtectionRoute]) -> Bool
    /// Moves one protection route, by key and record unchanged, from the
    /// source engine to the target engine in one journal write
    /// (`LeaseJournalSnapshot.transferringProtectionRoute`). `false` when
    /// either lease or attempt does not match, the transfer is refused, or
    /// the write did not commit (the previous state is kept).
    func transferProtectionRoute(key: String, from source: LeaseID, attempt sourceAttempt: AttemptID,
                                 to target: LeaseID, attempt targetAttempt: AttemptID) -> Bool
    /// M3 D1d: the engine's DNS cleanup records (journal v6) for recovery.
    /// `.absent` only for the matching attempt with no such record.
    func dnsRecords(leaseID: LeaseID, attemptID: AttemptID) -> DNSRecordsRead
    #if ZEOVPN_ROUTE_SLICE
    /// M3 D2c-2: the fixture DNS activation, read beside the journal.
    func fixtureActivation(now: Int64, probe: any FixtureOwnerProbe) -> FixtureActivationRead
    /// The user's approvals for one profile, read beside the journal: the one
    /// given in the app, and the administrator's grant. Nil has only the latter.
    func dnsApprovals(uid: UInt32?, profileID: ProfileID, now: Int64) -> DNSApprovals
    func saveDNSApproval(_ approval: DNSApproval) -> LeaseStore.ApprovalWrite
    func narrowDNSApproval(uid: UInt32, profileID: ProfileID, to gateways: ProfileGateways) -> Bool
    func takeBackDNSApproval(uid: UInt32, profileID: ProfileID, now: Int64) -> LeaseStore.TakingBack
    /// Whether a lease of the profile still has a resolver record: its entry
    /// is published, about to be, or not yet proven gone.
    func hasDNSResolver(profileID: ProfileID) -> Bool
    /// Leaves what an attempt would publish for the user to approve.
    func proposePilot(_ proposal: DNSPilotProposal) -> Bool
    /// Removes what an earlier attempt left there for this user and profile.
    func withdrawPilotProposal(uid: UInt32, profileID: ProfileID)
    /// Every guard prefix journaled under any lease but `leaseID`.
    func dnsGuardPrefixes(excludingLease leaseID: LeaseID) -> [IPPrefix]
    /// Every other lease with a resolver record, and the attempt it belongs
    /// to: its entry is published, or not yet proven gone.
    func dnsResolverLeases(excludingLease leaseID: LeaseID) -> [LeaseID: AttemptID]
    #endif
    /// Replaces the engine's resolver and guard records in one journal
    /// write, keeping its protection routes; nil clears a member. `false`
    /// when the lease or attempt does not match, the records are invalid, or
    /// the write did not commit (the previous state is kept).
    func updateDNSRecords(leaseID: LeaseID, attemptID: AttemptID, resolvers: [LeaseJournalSnapshot.Resolver]?,
                          guards: [LeaseJournalSnapshot.Guard]?) -> Bool
    /// Clears the engine record. A UID whose sweep found survivors is
    /// quarantined in the same write. Refused while the record still holds
    /// network state.
    func clearEngine(leaseID: LeaseID, attemptID: AttemptID, quarantining uid: UInt32?) -> Bool
    /// The engine's committed protection routes; empty when it has none or
    /// the lease or attempt does not match.
    func protectionRoutes(leaseID: LeaseID, attemptID: AttemptID) -> [LeaseJournalSnapshot.ProtectionRoute]
    /// Every journaled engine's protection routes.
    func allProtectionRoutes() -> [LeaseJournalSnapshot.ProtectionRoute]
    /// The attempt the lease's engine record names; nil without a record.
    func journaledAttempt(leaseID: LeaseID) -> AttemptID?
    /// Every journaled engine record: lease, attempt and interface unit.
    func journaledEngines() -> [(leaseID: LeaseID, attemptID: AttemptID, interfaceUnit: Int)]
    /// Marks an engine whose teardown or protection cleanup is unproven.
    /// Route-slice builds then refuse new engines and reactivation until
    /// its record is cleared. Memory only: every startup re-derives it.
    func markCleanupPending(leaseID: LeaseID, attemptID: AttemptID)
    func isQuarantined(_ uid: UInt32) -> Bool
    /// Keeps a UID out of the pool until a later sweep finds it empty.
    func quarantine(_ uid: UInt32) -> Bool
    /// UIDs of engines still in the journal.
    func journaledEngineIdentities() -> [UInt32]
    /// Returns a UID to the pool after a sweep confirmed it empty.
    func releaseQuarantine(_ uid: UInt32) -> Bool
}

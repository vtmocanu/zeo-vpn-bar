import CredentialStore
import Foundation
import HelperClient
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Remembers only that a password is saved, never what was typed.
final class DemoCredentialBackend: CredentialBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var saved: Set<CredentialItemKey>

    init(saved: Set<CredentialItemKey> = []) { self.saved = saved }

    func exists(_ key: CredentialItemKey) throws -> Bool { lock.withLock { saved.contains(key) } }

    func copy(_ key: CredentialItemKey) throws -> SecretBytes? {
        try exists(key) ? SecretBytes(copying: [0x78]) : nil
    }

    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws {
        guard lock.withLock({ saved.insert(key).inserted }) else { throw CredentialStoreError.duplicateItem }
    }

    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws {
        guard try exists(key) else { throw CredentialStoreError.itemNotFound }
    }

    func delete(_ key: CredentialItemKey) throws -> Bool { lock.withLock { saved.remove(key) != nil } }

    func deleteAll(forProfile profileID: ProfileID) throws -> Int {
        lock.withLock {
            let owned = saved.filter { $0.profileID == profileID }
            saved.subtract(owned)
            return owned.count
        }
    }
}

/// A helper that is installed at first, and can be removed and installed again.
actor DemoHelper: HelperStatusSource, HelperLeaseService, HelperRemovalSource {
    private var isInstalled = true
    private var leases: Set<LeaseID> = []

    func observe() async -> HelperObservation {
        guard isInstalled else { return HelperObservation(registration: .notRegistered, probe: nil) }
        return HelperObservation(registration: .enabled, probe: .healthy(mode: .active, activeLeaseCount: UInt16(clamping: leases.count)))
    }

    func register() async -> HelperRegistrationResult {
        isInstalled = true
        return .submitted
    }

    @MainActor func openSystemSettings() {}

    func leaseCreate(profileID: ProfileID, operationID: OperationID) async -> LeaseCreateOutcome {
        guard isInstalled, let capability = try? LeaseCapability(copying: [UInt8](repeating: 0, count: LeaseCapability.byteCount)) else {
            return .failed(.unavailable)
        }
        let lease = LeaseID()
        leases.insert(lease)
        return .created(leaseID: lease, capability: capability)
    }

    func leaseRemove(profileID: ProfileID, leaseID: LeaseID, capability: borrowing LeaseCapability) async -> LeaseReleaseOutcome {
        leases.remove(leaseID) == nil ? .alreadyAbsent : .removed
    }

    func leaseRecover(profileID: ProfileID, operationID: OperationID) async -> LeaseReleaseOutcome { .alreadyAbsent }

    func remove(ledgerPolicy: HelperRemovalLedgerPolicy, hooks: HelperRemovalHooks) async -> HelperRemovalOutcome {
        _ = await hooks.drainLedger()
        isInstalled = false
        leases = []
        await hooks.afterServiceCall()
        return .removed
    }

    func resume() async -> HelperResumeOutcome { .resumed }
}

actor DemoLoginItem: LoginItemService {
    private var isOn = false
    func status() async -> LoginItemStatus { isOn ? .on : .off }
    func turnOn() async { isOn = true }
    func turnOff() async { isOn = false }
    @MainActor func openSystemSettings() {}
}

/// Gives the example certificate instead of a dialog with the user's files.
struct DemoSystemActions: SystemActions {
    let certificate: URL?
    func certificateFile() -> CertificateFileSource { certificate.map { .file($0) } ?? .none }
    func reportDestination(suggestedName: String) -> URL? { nil }
    func openNotificationSettings() {}
}

import CredentialStore
import Foundation
import HelperClient
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Remembers only that a password is saved, never what was typed.
final class DemoCredentialBackend: CredentialBackend, @unchecked Sendable {
    private let lock = NSLock()
    /// With the servers that each one is for.
    private var saved: [CredentialItemKey: CredentialBinding]

    init(saved: [CredentialItemKey: CredentialBinding] = [:]) { self.saved = saved }

    func exists(_ key: CredentialItemKey) throws -> Bool { lock.withLock { saved[key] != nil } }

    func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch? {
        lock.withLock { saved[key] }.map { CredentialBindingMatch(stored: $0.fingerprint, wanted: binding) }
    }

    func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome {
        switch try match(key, binding) {
        case nil: return .absent
        case .same?: return .found(SecretBytes(copying: [0x78]))
        case .otherServer?: return .savedForOtherServer
        case .withoutServer?: return .savedWithoutServer
        }
    }

    func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        try lock.withLock {
            guard saved[key] == nil else { throw CredentialStoreError.duplicateItem }
            saved[key] = binding
        }
    }

    func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        try lock.withLock {
            guard saved[key] != nil else { throw CredentialStoreError.itemNotFound }
            saved[key] = binding
        }
    }

    func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID] {
        lock.withLock { saved.keys.filter { $0.profileID == profileID }.map(\.slotID) }
    }

    func delete(_ key: CredentialItemKey) throws -> Bool { lock.withLock { saved.removeValue(forKey: key) != nil } }

    func deleteAll(forProfile profileID: ProfileID) throws -> Int {
        lock.withLock {
            let before = saved.count
            saved = saved.filter { $0.key.profileID != profileID }
            return before - saved.count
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
    func notificationSettingsPage() -> URL? { nil }
}

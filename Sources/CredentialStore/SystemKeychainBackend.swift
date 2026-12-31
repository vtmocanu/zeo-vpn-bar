import Foundation
import Security
import VPNCore

/// The production ``CredentialBackend`` backed by the macOS Data Protection
/// Keychain.
///
/// Every remembered value is a `kSecClassGenericPassword` item under the constant
/// service ``VPNCore/CredentialContract/keychainService`` with
/// ``CredentialItemKey/account`` as `kSecAttrAccount`. Items are device-local and
/// available only while unlocked, matching the fixed decision in the PRD:
///
/// - `kSecUseDataProtectionKeychain: true`
/// - `kSecAttrSynchronizable: false`
/// - `kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
///
/// `kSecAttrGeneric` holds the fingerprint of the servers and pins the value
/// was saved for (``VPNCore/CredentialBinding``).
///
/// This type is intentionally not exercised in CI: the real Keychain prompts or
/// hangs on headless machines (PRD Risks: "Keychain integration prompts or hangs
/// CI"). Behaviour is validated in CI through `InMemoryCredentialBackend` (in the
/// test-only `CredentialStoreTestSupport` target). Real Keychain operations are
/// checked manually in signed local app lanes; record read/query and write
/// evidence separately.
public struct SystemKeychainBackend: CredentialBackend {
    public init() {}

    public func exists(_ key: CredentialItemKey) throws -> Bool {
        var query = baseQuery(key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnData] = false
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw mapStatus(status)
        }
    }

    public func match(_ key: CredentialItemKey, _ binding: CredentialBinding) throws -> CredentialBindingMatch? {
        var query = baseQuery(key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnAttributes] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let attributes = item as? [CFString: Any] else {
                throw CredentialStoreError.keychainFailure(status: errSecInternalError)
            }
            return CredentialBindingMatch(stored: attributes[kSecAttrGeneric] as? Data, wanted: binding)
        case errSecItemNotFound:
            return nil
        default:
            throw mapStatus(status)
        }
    }

    public func copy(_ key: CredentialItemKey, for binding: CredentialBinding) throws -> CredentialReadOutcome {
        var query = baseQuery(key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnData] = true
        query[kSecReturnAttributes] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let found = item as? [CFString: Any], let data = found[kSecValueData] as? Data else {
                throw CredentialStoreError.keychainFailure(status: errSecInternalError)
            }
            switch CredentialBindingMatch(stored: found[kSecAttrGeneric] as? Data, wanted: binding) {
            case .same: return .found(SecretBytes(copying: [UInt8](data)))
            case .otherServer: return .savedForOtherServer
            case .withoutServer: return .savedWithoutServer
            }
        case errSecItemNotFound:
            return .absent
        default:
            throw mapStatus(status)
        }
    }

    public func add(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        var attributes = baseQuery(key)
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = Data(secret.withUnsafeBytes { Array($0) })
        attributes[kSecAttrGeneric] = binding.fingerprint
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw mapStatus(status) }
    }

    public func update(_ key: CredentialItemKey, secret: borrowing SecretBytes, binding: CredentialBinding) throws {
        let query = baseQuery(key)
        let attributes: [CFString: Any] = [
            kSecValueData: Data(secret.withUnsafeBytes { Array($0) }),
            kSecAttrGeneric: binding.fingerprint,
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        guard status == errSecSuccess else { throw mapStatus(status) }
    }

    public func delete(_ key: CredentialItemKey) throws -> Bool {
        let status = SecItemDelete(baseQuery(key) as CFDictionary)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw mapStatus(status)
        }
    }

    public func deleteAll(forProfile profileID: ProfileID) throws -> Int {
        var removed = 0
        for account in try accounts(forProfile: profileID) {
            var deletion = serviceQuery()
            deletion[kSecAttrAccount] = account
            let deleteStatus = SecItemDelete(deletion as CFDictionary)
            switch deleteStatus {
            case errSecSuccess: removed += 1
            case errSecItemNotFound: continue
            default: throw mapStatus(deleteStatus)
            }
        }
        return removed
    }

    public func slots(forProfile profileID: ProfileID) throws -> [CredentialSlotID] {
        try accounts(forProfile: profileID).compactMap {
            CredentialSlotID(rawValue: String($0.dropFirst(profileID.rawValue.count + 1)))
        }
    }

    private func accounts(forProfile profileID: ProfileID) throws -> [String] {
        var query = serviceQuery()
        query[kSecMatchLimit] = kSecMatchLimitAll
        query[kSecReturnAttributes] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return []
        default: throw mapStatus(status)
        }

        guard let items = result as? [[String: Any]] else { return [] }
        let prefix = "\(profileID.rawValue):"
        return items.compactMap { $0[kSecAttrAccount as String] as? String }.filter { $0.hasPrefix(prefix) }
    }

    // MARK: Queries

    /// The service-scoped attributes shared by every query: constant service,
    /// Data Protection Keychain, and non-synchronizing.
    private func serviceQuery() -> [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false,
            kSecAttrService: CredentialContract.keychainService,
        ]
    }

    /// The service query narrowed to one item by account.
    private func baseQuery(_ key: CredentialItemKey) -> [CFString: Any] {
        var query = serviceQuery()
        query[kSecAttrAccount] = key.account
        return query
    }

    private func mapStatus(_ status: OSStatus) -> CredentialStoreError {
        switch status {
        case errSecItemNotFound: return .itemNotFound
        case errSecDuplicateItem: return .duplicateItem
        case errSecInteractionNotAllowed: return .interactionNotAllowed
        default: return .keychainFailure(status: status)
        }
    }
}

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

    public func copy(_ key: CredentialItemKey) throws -> SecretBytes? {
        var query = baseQuery(key)
        query[kSecMatchLimit] = kSecMatchLimitOne
        query[kSecReturnData] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw CredentialStoreError.keychainFailure(status: errSecInternalError)
            }
            return SecretBytes(copying: [UInt8](data))
        case errSecItemNotFound:
            return nil
        default:
            throw mapStatus(status)
        }
    }

    public func add(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws {
        var attributes = baseQuery(key)
        attributes[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        attributes[kSecValueData] = Data(secret.withUnsafeBytes { Array($0) })
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw mapStatus(status) }
    }

    public func update(_ key: CredentialItemKey, secret: borrowing SecretBytes) throws {
        let query = baseQuery(key)
        let attributes = [kSecValueData: Data(secret.withUnsafeBytes { Array($0) })] as CFDictionary
        let status = SecItemUpdate(query as CFDictionary, attributes)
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
        var query = serviceQuery()
        query[kSecMatchLimit] = kSecMatchLimitAll
        query[kSecReturnAttributes] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess: break
        case errSecItemNotFound: return 0
        default: throw mapStatus(status)
        }

        guard let items = result as? [[String: Any]] else { return 0 }
        let prefix = "\(profileID.rawValue):"
        var removed = 0
        for item in items {
            guard let account = item[kSecAttrAccount as String] as? String,
                  account.hasPrefix(prefix)
            else {
                continue
            }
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

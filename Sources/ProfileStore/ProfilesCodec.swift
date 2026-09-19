import Foundation
import VPNCore

/// Serializes and reconstructs the schema-v1 profiles file.
///
/// Encoding emits all six profile keys always (extensions as explicit `null`)
/// using the canonical encoder. Decoding never trusts field values: it maps the
/// parsed tree back through VPNCore's throwing initializers, so every host,
/// port, name, count, duplicate, and extension rule is enforced by VPNCore, not
/// re-implemented here.
enum ProfilesCodec {
    // MARK: Encoding

    static func encode(_ catalog: ProfileCatalog) throws -> Data {
        try JSONEncoder.canonical.encode(PersistedRoot(catalog))
    }

    private struct PersistedRoot: Encodable {
        let schemaVersion: Int
        let profiles: [PersistedProfile]

        init(_ catalog: ProfileCatalog) {
            schemaVersion = VPNProfileContract.schemaVersion
            profiles = catalog.profiles.map(PersistedProfile.init)
        }

        enum CodingKeys: String, CodingKey {
            case schemaVersion
            case profiles
        }
    }

    private struct PersistedProfile: Encodable {
        let profile: VPNProfile

        init(_ profile: VPNProfile) {
            self.profile = profile
        }

        enum CodingKeys: String, CodingKey {
            case id
            case displayName
            case backend
            case endpoints
            case backendExtension
            case networkPolicyExtension
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(profile.id, forKey: .id)
            try container.encode(profile.displayName, forKey: .displayName)
            try container.encode(profile.backend.rawValue, forKey: .backend)
            try container.encode(profile.endpoints.map(PersistedEndpoint.init), forKey: .endpoints)
            // M1 emits and accepts only null extensions.
            try container.encodeNil(forKey: .backendExtension)
            try container.encodeNil(forKey: .networkPolicyExtension)
        }
    }

    private struct PersistedEndpoint: Encodable {
        let host: String
        let port: UInt16

        init(_ endpoint: VPNEndpoint) {
            host = endpoint.host
            port = endpoint.port
        }

        enum CodingKeys: String, CodingKey {
            case host
            case port
        }
    }

    // MARK: Decoding

    /// Strictly decodes bytes as a schema-v1 catalog (parse, version check, map),
    /// returning the catalog or a categorised failure reason.
    static func decodeStrict(_ data: Data) -> Result<ProfileCatalog, RecoveryReport.Reason> {
        let value: JSONValue
        do {
            value = try JSONScanner.parse(data, maxDepth: ProfileStoreLimits.maximumNestingDepth)
        } catch {
            return .failure(.malformedJSON)
        }
        guard let version = peekVersion(value), version == VPNProfileContract.schemaVersion else {
            return .failure(.malformedJSON)
        }
        return mapV1(value)
    }

    /// Extracts the integer `schemaVersion` from a parsed root, without imposing
    /// any v1-specific structure, so the loader can route by version first.
    static func peekVersion(_ value: JSONValue) -> Int? {
        guard case .object(let root) = value, case .number(let token)? = root["schemaVersion"] else {
            return nil
        }
        return integerValue(from: token)
    }

    /// Maps a parsed v1 tree to a catalog, rejecting unknown keys and delegating
    /// value validation to VPNCore.
    static func mapV1(_ value: JSONValue) -> Result<ProfileCatalog, RecoveryReport.Reason> {
        guard case .object(let root) = value else { return .failure(.malformedJSON) }
        guard Set(root.keys) == Set(VPNProfileContract.rootKeys) else { return .failure(.unknownKeys) }
        guard case .number(let versionToken)? = root["schemaVersion"],
              integerValue(from: versionToken) == VPNProfileContract.schemaVersion
        else {
            return .failure(.malformedJSON)
        }
        guard case .array(let rawProfiles)? = root["profiles"] else { return .failure(.malformedJSON) }
        guard rawProfiles.count <= VPNProfileContract.maximumProfiles else {
            return .failure(.tooManyProfiles)
        }

        var catalog = ProfileCatalog()
        for rawProfile in rawProfiles {
            switch mapProfile(rawProfile) {
            case .success(let profile):
                do {
                    try catalog.insertUnique(profile)
                } catch ProfileStoreError.duplicateProfileID {
                    return .failure(.duplicateID)
                } catch ProfileStoreError.profileLimitExceeded {
                    return .failure(.tooManyProfiles)
                } catch {
                    return .failure(.malformedJSON)
                }
            case .failure(let reason):
                return .failure(reason)
            }
        }
        return .success(catalog)
    }

    private static func mapProfile(_ value: JSONValue) -> Result<VPNProfile, RecoveryReport.Reason> {
        guard case .object(let object) = value else { return .failure(.malformedJSON) }
        guard Set(object.keys) == Set(VPNProfileContract.profileKeys) else { return .failure(.unknownKeys) }

        guard case .string(let idString)? = object["id"], let id = ProfileID(rawValue: idString) else {
            return .failure(.validationFailed(.invalidProfileID))
        }
        guard case .string(let displayName)? = object["displayName"] else { return .failure(.malformedJSON) }
        guard case .string(let backendString)? = object["backend"],
              let backend = VPNBackend(rawValue: backendString)
        else {
            return .failure(.validationFailed(.invalidBackend))
        }
        // A v1 file carrying a non-null extension is undecodable: reject it,
        // never pass it through and never rewrite the primary.
        guard case .null? = object["backendExtension"] else {
            return .failure(.validationFailed(.unsupportedExtension))
        }
        guard case .null? = object["networkPolicyExtension"] else {
            return .failure(.validationFailed(.unsupportedExtension))
        }
        guard case .array(let rawEndpoints)? = object["endpoints"] else { return .failure(.malformedJSON) }

        var endpoints: [VPNEndpoint] = []
        for rawEndpoint in rawEndpoints {
            switch mapEndpoint(rawEndpoint) {
            case .success(let endpoint): endpoints.append(endpoint)
            case .failure(let reason): return .failure(reason)
            }
        }

        do {
            let profile = try VPNProfile(
                id: id,
                displayName: displayName,
                backend: backend,
                endpoints: endpoints
            )
            return .success(profile)
        } catch let error as VPNProfileValidationError {
            return .failure(.validationFailed(mapProfileError(error)))
        } catch {
            return .failure(.malformedJSON)
        }
    }

    private static func mapEndpoint(_ value: JSONValue) -> Result<VPNEndpoint, RecoveryReport.Reason> {
        guard case .object(let object) = value else { return .failure(.malformedJSON) }
        guard Set(object.keys) == Set(VPNProfileContract.endpointKeys) else { return .failure(.unknownKeys) }
        guard case .string(let host)? = object["host"] else { return .failure(.malformedJSON) }
        guard case .number(let portToken)? = object["port"], let port = integerValue(from: portToken) else {
            return .failure(.validationFailed(.invalidPort))
        }
        do {
            return .success(try VPNEndpoint(host: host, port: port))
        } catch let error as VPNEndpointValidationError {
            return .failure(.validationFailed(mapEndpointError(error)))
        } catch {
            return .failure(.malformedJSON)
        }
    }

    private static func mapProfileError(_ error: VPNProfileValidationError) -> ValidationFailureKind {
        switch error {
        case .invalidDisplayName: return .invalidDisplayName
        case .invalidEndpointCount: return .invalidEndpointCount
        case .duplicateEndpoint: return .duplicateEndpoint
        case .unsupportedExtension: return .unsupportedExtension
        }
    }

    private static func mapEndpointError(_ error: VPNEndpointValidationError) -> ValidationFailureKind {
        switch error {
        case .invalidHost: return .invalidHost
        case .invalidPort: return .invalidPort
        }
    }
}

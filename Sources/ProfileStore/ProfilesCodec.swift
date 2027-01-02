import Foundation
import StrictJSON
import VPNCore

/// Serializes and reconstructs the schema-v1 profiles file.
///
/// Encoding emits all six profile keys always, using the canonical encoder.
/// An OpenConnect extension is written as its versioned envelope with every
/// payload key present (optional ones as `null`), a network policy as an
/// envelope of the same form; an absent extension is written as `null`. Decoding never trusts field values: it maps the
/// parsed tree back through VPNCore's throwing initializers, so every host,
/// port, name, count, duplicate, and extension rule is enforced by VPNCore, not
/// re-implemented here.
///
/// A profile that says itself that a newer version wrote it is kept as a
/// ``NewerProfile`` beside the others; see ``mapProfile(_:)`` for the rule. So
/// a new field, or a new meaning of one, always needs a higher version of the
/// extension that holds it. Anything else that is not understood is damage, and
/// fails the whole file.
enum ProfilesCodec {
    // MARK: Encoding

    static func encode(_ catalog: ProfileCatalog) throws -> Data {
        var data = Data(#"{"profiles":["#.utf8)
        for (index, entry) in catalog.entries.enumerated() {
            if index > 0 { data.append(UInt8(ascii: ",")) }
            switch entry {
            case .known(let profile): data += try JSONEncoder.canonical.encode(PersistedProfile(profile))
            // Not through the encoder, which would write its numbers anew.
            case .newer(let profile): data += profile.json.written
            }
        }
        data += Data(#"],"schemaVersion":\#(VPNProfileContract.schemaVersion)}"#.utf8)
        return data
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
            switch profile.backendExtension {
            case .openConnect(let settings)?:
                try container.encode(PersistedExtension(settings), forKey: .backendExtension)
            case nil:
                try container.encodeNil(forKey: .backendExtension)
            }
            if let policy = profile.networkPolicyExtension {
                try container.encode(PersistedNetworkPolicy(policy), forKey: .networkPolicyExtension)
            } else {
                try container.encodeNil(forKey: .networkPolicyExtension)
            }
        }
    }

    /// The `{"payload": {"routes": {"exclude": […]}}, "schemaVersion": 1}`
    /// envelope of a network policy; one with added routes is version 2 and
    /// has `include` beside `exclude`; one with a DNS setting is version 3
    /// and has `"dns": {"extraDomains": […], "servers": […]}` too; one that
    /// does not use what the gateway reports is version 4, with `usePushed` in
    /// `routes` and `usePushedDomains` in `dns`.
    private struct PersistedNetworkPolicy: Encodable {
        struct Payload: Encodable {
            struct Routes: Encodable {
                let exclude: [String]
                /// Nil writes no member at all.
                let include: [String]?, usePushed: Bool?
            }
            struct DNS: Encodable { let extraDomains: [String], servers: [String], usePushedDomains: Bool? }
            /// Nil writes no member at all.
            let dns: DNS?
            struct Host: Encodable { let address: String, name: String }
            /// Nil writes no member at all.
            let hosts: [Host]?
            let routes: Routes
        }

        let payload: Payload
        let schemaVersion: UInt16

        init(_ policy: NetworkPolicy) {
            let version = policy.storedSchemaVersion, hasSwitches = version >= NetworkPolicy.schemaVersion
            payload = Payload(
                dns: version >= NetworkPolicy.addingNamesSchemaVersion
                    ? .init(extraDomains: policy.extraDomains.map(\.rawValue), servers: policy.dnsServers.map(\.rawValue),
                            usePushedDomains: hasSwitches ? policy.usesGatewayNames : nil) : nil,
                hosts: version >= NetworkPolicy.hostsSchemaVersion
                    ? policy.hostEntries.map { .init(address: $0.address.rawValue, name: $0.name.rawValue) } : nil,
                routes: .init(exclude: policy.excludedRoutes.map(\.rawValue),
                              include: version == NetworkPolicy.leavingOutSchemaVersion ? nil : policy.includedRoutes.map(\.rawValue),
                              usePushed: hasSwitches ? policy.usesGatewayRoutes : nil))
            schemaVersion = version
        }
    }

    /// The `{"payload": …, "schemaVersion": …}` envelope of an OpenConnect
    /// extension.
    private struct PersistedExtension: Encodable {
        let settings: OpenConnectSettings

        init(_ settings: OpenConnectSettings) {
            self.settings = settings
        }

        enum CodingKeys: String, CodingKey {
            case payload
            case schemaVersion
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(PersistedOpenConnectPayload(settings), forKey: .payload)
            try container.encode(OpenConnectSettings.schemaVersion, forKey: .schemaVersion)
        }
    }

    private struct PersistedOpenConnectPayload: Encodable {
        let settings: OpenConnectSettings

        init(_ settings: OpenConnectSettings) {
            self.settings = settings
        }

        enum CodingKeys: String, CodingKey {
            case authGroup
            case clientIdentityID
            case gpEntry
            case engineProtocol = "protocol"
            case serverPins
            case username
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(settings.authGroup?.rawValue, forKey: .authGroup)
            try container.encode(settings.clientIdentityID?.rawValue, forKey: .clientIdentityID)
            try container.encode(settings.gpEntry?.rawValue, forKey: .gpEntry)
            try container.encode(settings.engineProtocol.rawValue, forKey: .engineProtocol)
            try container.encode(settings.serverPins.map(\.rawValue), forKey: .serverPins)
            try container.encode(settings.username?.rawValue, forKey: .username)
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
            case .success(let entry):
                do {
                    try catalog.insertUnique(entry)
                } catch ProfileStoreError.duplicateProfileID {
                    return .failure(.duplicateID)
                } catch ProfileStoreError.profileLimitExceeded {
                    return .failure(.tooManyProfiles)
                } catch ClientIdentityError.identityInUse {
                    return .failure(.validationFailed(.duplicateClientIdentity))
                } catch {
                    return .failure(.malformedJSON)
                }
            case .failure(let reason):
                return .failure(reason)
            }
        }
        return .success(catalog)
    }

    /// A profile is one of a newer version if its backend has a name that is not
    /// known here, or an extension has a higher version than is known here, and
    /// everything else in it is valid. Damage beside such a part still fails.
    private static func mapProfile(_ value: JSONValue) -> Result<ProfileCatalog.Entry, RecoveryReport.Reason> {
        guard case .object(let object) = value else { return .failure(.malformedJSON) }
        guard Set(object.keys) == Set(VPNProfileContract.profileKeys) else { return .failure(.unknownKeys) }

        guard case .string(let idString)? = object["id"], let id = ProfileID(rawValue: idString) else {
            return .failure(.validationFailed(.invalidProfileID))
        }
        guard case .string(let displayName)? = object["displayName"] else { return .failure(.malformedJSON) }
        guard case .string(let backendString)? = object["backend"], isBackendName(backendString) else {
            return .failure(.validationFailed(.invalidBackend))
        }
        let backend = VPNBackend(rawValue: backendString)
        var isNewer = backend == nil
        var backendExtension: BackendExtension?
        if isNewerEnvelope(object["backendExtension"], than: newestExtensionVersion(of: backend)) {
            isNewer = true
        } else {
            switch mapBackendExtension(object["backendExtension"]) {
            case .success(let decoded): backendExtension = decoded
            case .failure(let reason): return .failure(reason)
            }
        }
        var networkPolicy: NetworkPolicy?
        if isNewerEnvelope(object["networkPolicyExtension"], than: Int(NetworkPolicy.hostsSchemaVersion)) {
            isNewer = true
        } else {
            switch mapNetworkPolicy(object["networkPolicyExtension"]) {
            case .success(let decoded): networkPolicy = decoded
            case .failure(let reason): return .failure(reason)
            }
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
            // For a newer one this only checks the parts that are known.
            let profile = try VPNProfile(
                id: id,
                displayName: displayName,
                backend: backend ?? .openConnect,
                endpoints: endpoints,
                backendExtension: backendExtension,
                networkPolicyExtension: networkPolicy
            )
            guard isNewer else { return .success(.known(profile)) }
            return .success(.newer(NewerProfile(id: id, displayName: profile.displayName, json: value)))
        } catch let error as VPNProfileValidationError {
            return .failure(.validationFailed(mapProfileError(error)))
        } catch {
            return .failure(.malformedJSON)
        }
    }

    /// Whether this can be the name of a backend, known here or not.
    private static func isBackendName(_ text: String) -> Bool {
        (1...64).contains(text.utf8.count) && text.utf8.allSatisfy { byte in
            switch byte {
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "0")...UInt8(ascii: "9"): true
            default: false
            }
        }
    }

    /// 0 for a backend without an extension: every version is newer then.
    private static func newestExtensionVersion(of backend: VPNBackend?) -> Int {
        switch backend {
        case .openConnect?: Int(OpenConnectSettings.schemaVersion)
        case .openVPN?, nil: 0
        }
    }

    /// Whether the value is an extension envelope of a version above `known`.
    /// Its payload is an object in every version; what is in it is not looked at.
    private static func isNewerEnvelope(_ value: JSONValue?, than known: Int) -> Bool {
        guard case .object(let envelope)? = value, Set(envelope.keys) == Set(VPNProfileContract.extensionKeys),
              case .object? = envelope["payload"],
              case .number(let token)? = envelope["schemaVersion"], let version = integerValue(from: token)
        else { return false }
        return version > known
    }

    /// Maps the `backendExtension` value: `null`, or the OpenConnect envelope
    /// at extension schema version 1 with exactly the frozen payload keys.
    /// - An envelope or payload object with other keys is `unknownKeys`.
    /// - A `schemaVersion` that is not the integer 1 (another number, or not
    ///   a number) is `unsupportedExtension`.
    /// - A value that is neither null nor an object, a payload that is not an
    ///   object, and any payload value VPNCore rejects are `invalidExtension`.
    /// Whether the backend may carry the extension is VPNProfile's rule.
    private static func mapBackendExtension(_ value: JSONValue?) -> Result<BackendExtension?, RecoveryReport.Reason> {
        mapEnvelope(value, versions: [OpenConnectSettings.schemaVersion], keys: { _ in OpenConnectSettings.payloadKeys }).flatMap { envelope in
            guard let payload = envelope?.payload else { return .success(nil) }
            guard let settings = mapOpenConnectSettings(payload) else {
                return .failure(.validationFailed(.invalidExtension))
            }
            return .success(.openConnect(settings))
        }
    }

    /// Maps the `networkPolicyExtension` value by the same rules. A policy
    /// that changes nothing is written as `null`, and any other in the oldest
    /// version that can hold it, so a version with an empty list of its own is
    /// `invalidExtension` like any other list VPNCore rejects.
    private static func mapNetworkPolicy(_ value: JSONValue?) -> Result<NetworkPolicy?, RecoveryReport.Reason> {
        mapEnvelope(value, versions: NetworkPolicy.schemaVersions, keys: NetworkPolicy.payloadKeys(schemaVersion:)).flatMap { envelope in
            guard let (version, payload) = envelope else { return .success(nil) }
            guard case .object(let routes)? = payload["routes"] else {
                return .failure(.validationFailed(.invalidExtension))
            }
            guard let keys = NetworkPolicy.routesKeys(schemaVersion: version), Set(routes.keys) == Set(keys) else { return .failure(.unknownKeys) }
            var names: [DNSDomain]? = [], servers: [IPAddressLiteral]? = []
            var usesRoutes: Bool? = true, usesNames: Bool? = true
            if keys.contains("usePushed") { usesRoutes = flag(routes["usePushed"]) }
            if let value = payload["dns"] {
                guard case .object(let dns) = value else { return .failure(.validationFailed(.invalidExtension)) }
                let dnsKeys = NetworkPolicy.dnsKeys(schemaVersion: version)
                guard Set(dns.keys) == Set(dnsKeys) else { return .failure(.unknownKeys) }
                names = list(dns["extraDomains"], DNSDomain.init(rawValue:))
                servers = list(dns["servers"], IPAddressLiteral.init(rawValue:))
                if dnsKeys.contains("usePushedDomains") { usesNames = flag(dns["usePushedDomains"]) }
            }
            var hosts: [HostEntry]? = []
            if let value = payload["hosts"] {
                guard case .array(let elements) = value else { return .failure(.validationFailed(.invalidExtension)) }
                for element in elements {
                    guard case .object(let host) = element else { return .failure(.validationFailed(.invalidExtension)) }
                    guard Set(host.keys) == ["address", "name"] else { return .failure(.unknownKeys) }
                    // Kept only in the one form that is written.
                    guard case .string(let name)? = host["name"], case .string(let address)? = host["address"],
                          let entry = try? HostEntry(name: name, address: address),
                          entry.name.rawValue == name, entry.address.rawValue == address
                    else { hosts = nil; break }
                    hosts?.append(entry)
                }
            }
            guard let hosts, let excludes = list(routes["exclude"], IPPrefix.init(rawValue:)), let names, let servers, let usesRoutes, let usesNames,
                  let includes = keys.contains("include") ? list(routes["include"], IPPrefix.init(rawValue:)) : [],
                  let policy = try? NetworkPolicy(excludedRoutes: excludes, includedRoutes: includes, extraDomains: names, dnsServers: servers,
                                                 usesGatewayRoutes: usesRoutes, usesGatewayNames: usesNames, hostEntries: hosts),
                  policy.storedSchemaVersion == version
            else {
                return .failure(.validationFailed(.invalidExtension))
            }
            return .success(policy)
        }
    }

    private static func flag(_ value: JSONValue?) -> Bool? { if case .bool(let flag)? = value { flag } else { nil } }

    /// Nil unless the value is an array of texts that `parse` accepts.
    private static func list<Element>(_ value: JSONValue?, _ parse: (String) -> Element?) -> [Element]? {
        guard case .array(let elements)? = value else { return nil }
        var result: [Element] = []
        for element in elements {
            guard case .string(let text) = element, let parsed = parse(text) else { return nil }
            result.append(parsed)
        }
        return result
    }

    /// The version and payload of an extension envelope, or nil for `null`.
    private static func mapEnvelope(
        _ value: JSONValue?, versions: [UInt16], keys: (UInt16) -> [String]
    ) -> Result<(version: UInt16, payload: [String: JSONValue])?, RecoveryReport.Reason> {
        switch value {
        case .null?:
            return .success(nil)
        case .object(let envelope)?:
            guard Set(envelope.keys) == Set(VPNProfileContract.extensionKeys) else { return .failure(.unknownKeys) }
            guard case .number(let versionToken)? = envelope["schemaVersion"],
                  let version = versions.first(where: { integerValue(from: versionToken) == Int($0) })
            else {
                return .failure(.validationFailed(.unsupportedExtension))
            }
            guard case .object(let payload)? = envelope["payload"] else {
                return .failure(.validationFailed(.invalidExtension))
            }
            guard Set(payload.keys) == Set(keys(version)) else { return .failure(.unknownKeys) }
            return .success((version, payload))
        default:
            return .failure(.validationFailed(.invalidExtension))
        }
    }

    /// Rebuilds the settings through VPNCore's validating initializers; any
    /// wrong type, grammar failure or settings rule yields nil.
    private static func mapOpenConnectSettings(_ payload: [String: JSONValue]) -> OpenConnectSettings? {
        guard case .string(let protocolToken)? = payload["protocol"],
              let engineProtocol = OpenConnectProtocol(rawValue: protocolToken),
              case .array(let rawPins)? = payload["serverPins"]
        else {
            return nil
        }
        var pins: [ServerPin] = []
        for rawPin in rawPins {
            guard case .string(let token) = rawPin, let pin = ServerPin(rawValue: token) else { return nil }
            pins.append(pin)
        }
        guard case .some(let gpEntry) = mapOptional(payload["gpEntry"], GlobalProtectEntry.init(rawValue:)),
              case .some(let authGroup) = mapOptional(payload["authGroup"], OpenConnectAuthGroup.init(rawValue:)),
              case .some(let username) = mapOptional(payload["username"], VPNUsername.init(rawValue:)),
              case .some(let identity) = mapOptional(payload["clientIdentityID"], ClientIdentityID.init(rawValue:))
        else {
            return nil
        }
        return try? OpenConnectSettings(
            engineProtocol: engineProtocol,
            gpEntry: gpEntry,
            authGroup: authGroup,
            username: username,
            serverPins: pins,
            clientIdentityID: identity
        )
    }

    /// `null` maps to `.some(nil)`; a string the initializer accepts maps to
    /// `.some(value)`; anything else, including a missing key, maps to nil.
    private static func mapOptional<Value>(
        _ value: JSONValue?,
        _ make: (String) -> Value?
    ) -> Value?? {
        switch value {
        case .null?:
            return .some(nil)
        case .string(let raw)?:
            guard let mapped = make(raw) else { return nil }
            return .some(mapped)
        default:
            return nil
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

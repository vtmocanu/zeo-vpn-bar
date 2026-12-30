import Foundation

public enum VPNProfileContract {
    public static let schemaVersion = 1
    public static let maximumProfiles = 128
    public static let rootKeys = ["profiles", "schemaVersion"]
    public static let profileKeys = [
        "backend",
        "backendExtension",
        "displayName",
        "endpoints",
        "id",
        "networkPolicyExtension",
    ]
    public static let endpointKeys = ["host", "port"]
    public static let extensionKeys = ["payload", "schemaVersion"]
}

public enum VPNBackend: String, CaseIterable, Sendable {
    case openConnect
    case openVPN
}

public enum VPNProfileValidationError: Error, Equatable, Sendable {
    case invalidDisplayName
    case invalidEndpointCount
    case duplicateEndpoint
    case unsupportedExtension
}

/// A profile's typed backend extension. Only OpenConnect defines one; on disk
/// it keeps the `{"payload": …, "schemaVersion": …}` envelope.
public enum BackendExtension: Equatable, Sendable {
    case openConnect(OpenConnectSettings)

    public var schemaVersion: UInt16 {
        switch self {
        case .openConnect: OpenConnectSettings.schemaVersion
        }
    }
}

public struct VPNProfile: Identifiable, Equatable, Sendable {
    public let id: ProfileID
    public let displayName: String
    public let backend: VPNBackend
    public let endpoints: [VPNEndpoint]
    /// OpenConnect settings, or nil. An OpenConnect profile with nil loads and
    /// is incomplete; its adapter reports that at connect.
    public let backendExtension: BackendExtension?
    /// What the user changed about the reported networks, or nil. It does not
    /// depend on the backend.
    public let networkPolicyExtension: NetworkPolicy?

    public init(
        id: ProfileID = ProfileID(),
        displayName: String,
        backend: VPNBackend,
        endpoints: [VPNEndpoint],
        backendExtension: BackendExtension? = nil,
        networkPolicyExtension: NetworkPolicy? = nil
    ) throws {
        switch (backend, backendExtension) {
        case (_, nil), (.openConnect, .openConnect?):
            break
        case (.openVPN, _?):
            throw VPNProfileValidationError.unsupportedExtension
        }

        let normalizedDisplayName = displayName
            .precomposedStringWithCanonicalMapping
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard (1...80).contains(normalizedDisplayName.count),
              normalizedDisplayName.utf8.count <= 256,
              normalizedDisplayName.unicodeScalars.allSatisfy({
                  !CharacterSet.controlCharacters.contains($0) && !isLineOrParagraphSeparator($0)
              })
        else {
            throw VPNProfileValidationError.invalidDisplayName
        }

        guard (1...16).contains(endpoints.count) else {
            throw VPNProfileValidationError.invalidEndpointCount
        }

        guard Set(endpoints).count == endpoints.count else {
            throw VPNProfileValidationError.duplicateEndpoint
        }

        self.id = id
        self.displayName = normalizedDisplayName
        self.backend = backend
        self.endpoints = endpoints
        self.backendExtension = backendExtension
        self.networkPolicyExtension = networkPolicyExtension
    }

    /// Whether two versions of one profile differ at most in the name. It
    /// compares the whole profile, and both ways: a later field that
    /// ``renamed(to:)`` forgets to copy can then only make them differ.
    public func hasSameSettings(as other: Self) -> Bool {
        (try? renamed(to: other.displayName)) == other && (try? other.renamed(to: displayName)) == self
    }

    /// The same profile with other pins; nil settings have none to replace.
    public func replacingServerPins(_ pins: [ServerPin]) throws -> Self {
        guard case .openConnect(let settings)? = backendExtension else {
            throw VPNProfileValidationError.unsupportedExtension
        }
        return try Self(
            id: id, displayName: displayName, backend: backend, endpoints: endpoints,
            backendExtension: .openConnect(OpenConnectSettings(
                engineProtocol: settings.engineProtocol, gpEntry: settings.gpEntry, authGroup: settings.authGroup,
                username: settings.username, serverPins: pins, clientIdentityID: settings.clientIdentityID
            )),
            networkPolicyExtension: networkPolicyExtension
        )
    }

    public func renamed(to displayName: String) throws -> Self {
        try Self(
            id: id,
            displayName: displayName,
            backend: backend,
            endpoints: endpoints,
            backendExtension: backendExtension,
            networkPolicyExtension: networkPolicyExtension
        )
    }
}

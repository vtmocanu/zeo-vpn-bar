import VPNCore

/// The editable form of a profile. Values stay exactly as typed; they are
/// never normalized in place, so a failed save loses no edit.
struct ProfileDraft: Equatable, Sendable {
    struct Endpoint: Equatable, Sendable {
        var host: String
        var port: String

        init(host: String = "", port: String = "443") {
            self.host = host
            self.port = port
        }
    }

    var displayName: String
    var backend: VPNBackend
    var endpoints: [Endpoint]

    init(displayName: String = "", backend: VPNBackend = .openConnect, endpoints: [Endpoint] = [Endpoint()]) {
        self.displayName = displayName
        self.backend = backend
        self.endpoints = endpoints
    }

    init(_ profile: VPNProfile) {
        displayName = profile.displayName
        backend = profile.backend
        endpoints = profile.endpoints.map { Endpoint(host: $0.host, port: String($0.port)) }
    }
}

/// The form field an error belongs to.
enum ProfileField: Hashable, Sendable {
    case displayName
    case endpointCount
    case host(Int)
    case port(Int)
    /// The row repeats an earlier row's normalized host and port.
    case duplicate(Int)
}

enum ProfileFieldError: Equatable, Sendable {
    case invalidDisplayName
    case invalidEndpointCount
    case invalidHost
    case invalidPort
    case duplicateEndpoint

    var text: String {
        switch self {
        case .invalidDisplayName:
            return "Enter a name of 1 to 80 characters (at most 256 bytes) without control characters or line breaks."
        case .invalidEndpointCount:
            return "Add between 1 and 16 endpoints."
        case .invalidHost:
            return "Enter a hostname or an IP address, without a scheme, port, or path."
        case .invalidPort:
            return "Enter a port from 1 to 65535."
        case .duplicateEndpoint:
            return "This endpoint repeats an earlier one."
        }
    }
}

struct ProfileDraftValidation: Equatable, Sendable {
    let errors: [ProfileField: ProfileFieldError]
    /// The normalized endpoints, when every row is valid.
    let endpoints: [VPNEndpoint]?

    var isValid: Bool { errors.isEmpty }
}

/// Maps a draft to field-specific errors using the VPNCore validators, so the
/// form accepts exactly what ``VPNCore/VPNProfile`` accepts.
enum ProfileDraftValidator {
    /// A fixed neutral endpoint used to check the name when a row is invalid.
    private static let probeEndpoint = try? VPNEndpoint(host: "vpn.example.com", port: 443)

    static func validate(_ draft: ProfileDraft) -> ProfileDraftValidation {
        var errors: [ProfileField: ProfileFieldError] = [:]
        var endpoints: [VPNEndpoint] = []
        var rowsValid = true

        for (index, row) in draft.endpoints.enumerated() {
            let port = Int(row.port)
            do {
                _ = try VPNEndpoint(host: row.host, port: 1)
            } catch {
                errors[.host(index)] = .invalidHost
            }
            if let port, (try? VPNEndpoint(host: "vpn.example.com", port: port)) != nil {
                if errors[.host(index)] == nil, let endpoint = try? VPNEndpoint(host: row.host, port: port) {
                    endpoints.append(endpoint)
                    continue
                }
            } else {
                errors[.port(index)] = .invalidPort
            }
            rowsValid = false
        }

        if !(1...16).contains(draft.endpoints.count) {
            errors[.endpointCount] = .invalidEndpointCount
        }

        if rowsValid {
            var seen: Set<VPNEndpoint> = []
            if let first = endpoints.firstIndex(where: { !seen.insert($0).inserted }) {
                errors[.duplicate(first)] = .duplicateEndpoint
            }
        }

        let nameEndpoints = errors.isEmpty ? endpoints : probeEndpoint.map { [$0] } ?? []
        do {
            _ = try VPNProfile(displayName: draft.displayName, backend: draft.backend, endpoints: nameEndpoints)
        } catch VPNProfileValidationError.invalidDisplayName {
            errors[.displayName] = .invalidDisplayName
        } catch {
            // Endpoint count and duplicates are reported per field above.
        }

        return ProfileDraftValidation(errors: errors, endpoints: rowsValid ? endpoints : nil)
    }
}

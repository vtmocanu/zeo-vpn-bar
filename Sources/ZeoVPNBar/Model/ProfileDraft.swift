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
    /// Nil represents an incomplete profile until Configure is chosen.
    var openConnect: OpenConnectDraft?
    /// The routes switched off for this profile.
    var leftOutRoutes: Set<IPPrefix> = []
    /// The routes added to what this profile's VPN reports.
    var addedRoutes: Set<IPPrefix> = []
    /// What is typed in the field for one more route, until it is added.
    var newRoute = ""
    /// The names added to what this profile's VPN reports.
    var addedNames: Set<DNSDomain> = []
    /// What is typed in the field for one more name, until it is added.
    var newName = ""
    /// The DNS servers used in place of the gateway's, in the user's order.
    var dnsServers: [IPAddressLiteral] = []
    /// What is typed in the field for one more server, until it is added.
    var newServer = ""
    /// Whether this VPN asks for the routes, and answers the names, that its
    /// gateway reports.
    var usesGatewayRoutes = true, usesGatewayNames = true

    init(displayName: String = "", backend: VPNBackend = .openConnect, endpoints: [Endpoint] = [Endpoint()]) {
        self.displayName = displayName
        self.backend = backend
        self.endpoints = endpoints
        openConnect = nil
    }

    init(_ profile: VPNProfile) {
        displayName = profile.displayName
        backend = profile.backend
        endpoints = profile.endpoints.map { Endpoint(host: $0.host, port: String($0.port)) }
        switch profile.backendExtension {
        case .openConnect(let settings)?: openConnect = OpenConnectDraft(settings)
        case nil: openConnect = nil
        }
        leftOutRoutes = Set(profile.networkPolicyExtension?.excludedRoutes ?? [])
        addedRoutes = Set(profile.networkPolicyExtension?.includedRoutes ?? [])
        addedNames = Set(profile.networkPolicyExtension?.extraDomains ?? [])
        dnsServers = profile.networkPolicyExtension?.dnsServers ?? []
        usesGatewayRoutes = profile.networkPolicyExtension?.usesGatewayRoutes ?? true
        usesGatewayNames = profile.networkPolicyExtension?.usesGatewayNames ?? true
    }
}

/// The form field an error belongs to.
enum ProfileField: Hashable, Sendable {
    case displayName
    /// Not part of the profile; the editor checks it.
    case menuBarLabel
    case endpointCount
    case host(Int)
    case port(Int)
    /// The row repeats an earlier row's normalized host and port.
    case duplicate(Int)
    case username
    case authGroup
    case gpEntry
    case serverPinCount
    case serverPin(Int)
    case clientIdentity
    case leftOutRoutes
    case newRoute
    case newName
    case newServer

    /// The server row this field belongs to, if any.
    var endpointRow: Int? {
        switch self {
        case .host(let row), .port(let row), .duplicate(let row): row
        default: nil
        }
    }

    var pinRow: Int? {
        if case .serverPin(let row) = self { return row }
        return nil
    }

    /// The same field after its server row moved; nil when the row is gone.
    func movingEndpointRow(_ newRow: (Int) -> Int?) -> ProfileField? {
        switch self {
        case .host(let row): newRow(row).map(ProfileField.host)
        case .port(let row): newRow(row).map(ProfileField.port)
        case .duplicate(let row): newRow(row).map(ProfileField.duplicate)
        default: self
        }
    }

    func movingPinRow(_ newRow: (Int) -> Int?) -> ProfileField? {
        guard case .serverPin(let row) = self else { return self }
        return newRow(row).map(ProfileField.serverPin)
    }
}

enum ProfileFieldError: Equatable, Sendable {
    case invalidDisplayName
    case invalidMenuBarLabel
    /// `name` is the other profile's, ready to show.
    case menuBarLabelInUse(name: String)
    case invalidEndpointCount
    case invalidHost
    case invalidPort
    case duplicateEndpoint
    case invalidUsername
    case invalidAuthGroup
    case gpEntryRequired
    case gpEntryNotAllowed
    case authGroupNotAllowed
    case clientIdentityNotAllowed
    case invalidServerPinCount
    case invalidServerPin
    case duplicateServerPin
    case tooManyLeftOutRoutes
    case tooManyAddedRoutes
    case invalidRoute
    /// The range around what was typed.
    case routeHasHostBits(IPPrefix)
    case unsupportedRoute
    case routeAlreadyAdded
    case routeIsOff
    /// Saving must not drop what is typed there in silence.
    case routeNotAdded
    case tooManyAddedNames
    case invalidName
    case unsupportedName
    case nameAlreadyAdded
    case nameNotAdded
    case tooManyServers
    case invalidServer
    case unsupportedServer
    case serverAlreadyAdded
    case serverNotAdded

    var text: String {
        switch self {
        case .invalidDisplayName:
            return "Enter a name of 1 to 80 characters (at most 256 bytes) without control characters or line breaks."
        case .invalidMenuBarLabel: return "Enter 1 or 2 letters or digits, or leave the field empty for the default."
        case .menuBarLabelInUse(let name): return "\(name) already has this menu bar letter. Choose another one."
        case .invalidEndpointCount:
            return "Add between 1 and 16 endpoints."
        case .invalidHost:
            return "Enter a hostname or an IP address, without a scheme, port, or path."
        case .invalidPort:
            return "Enter a port from 1 to 65535."
        case .duplicateEndpoint:
            return "This endpoint repeats an earlier one."
        case .invalidUsername:
            return "Enter a username of 1 to 128 UTF-8 bytes without control, format, or separator characters."
        case .invalidAuthGroup:
            return "Enter an authentication group of 1 to 64 printable ASCII bytes, without colon, quote, backslash, or surrounding spaces."
        case .gpEntryRequired: return "Choose a GlobalProtect portal or gateway."
        case .gpEntryNotAllowed: return "AnyConnect does not use a GlobalProtect entry."
        case .authGroupNotAllowed: return "GlobalProtect does not use an AnyConnect authentication group."
        case .clientIdentityNotAllowed: return "A client certificate is supported only for AnyConnect."
        case .invalidServerPinCount: return "Add between 1 and 4 server public-key pins."
        case .invalidServerPin:
            return "Enter a full pin-sha256: pin followed by the canonical base64 encoding of a 32-byte SHA-256 digest. Prefixes and truncated pins are refused."
        case .duplicateServerPin: return "This pin repeats an earlier one."
        case .tooManyLeftOutRoutes: return "Switch off at most \(NetworkPolicy.maximumExcludedRoutes) routes."
        case .tooManyAddedRoutes: return "Add at most \(NetworkPolicy.maximumIncludedRoutes) routes."
        case .invalidRoute: return "Enter an address or a range, such as 198.51.100.0/24."
        case .routeHasHostBits(let range): return "This is an address inside a range. The range is \(range.rawValue)."
        case .unsupportedRoute:
            return "Enter a smaller range: at least /8 for IPv4 or /16 for IPv6, and no link-local, multicast or broadcast addresses."
        case .routeAlreadyAdded: return "This route is already added."
        case .routeIsOff: return "This route is switched off above. Switch it on instead."
        case .routeNotAdded: return "Press Add to add this route, or clear the field."
        case .tooManyAddedNames: return "Add at most \(NetworkPolicy.maximumExtraDomains) names."
        case .invalidName: return "Enter a name, such as corp.example.com, without a scheme, port, or path."
        case .unsupportedName:
            return "A VPN cannot answer this name. Enter one with a dot in it, and none that belongs to this Mac or the local network, such as printer.local."
        case .nameAlreadyAdded: return "This name is already added."
        case .nameNotAdded: return "Press Add to add this name, or clear the field."
        case .tooManyServers: return "Add at most \(NetworkPolicy.maximumDNSServers) DNS servers."
        case .invalidServer: return "Enter an IPv4 address, such as 198.51.100.53."
        case .unsupportedServer: return "Zeo cannot use this address as a DNS server. Enter an ordinary IPv4 address, not one of this Mac."
        case .serverAlreadyAdded: return "This DNS server is already added."
        case .serverNotAdded: return "Press Add to add this DNS server, or clear the field."
        }
    }
}

struct ProfileDraftValidation: Equatable, Sendable {
    let errors: [ProfileField: ProfileFieldError]
    /// The normalized endpoints, when every row is valid.
    let endpoints: [VPNEndpoint]?
    var backendExtension: BackendExtension? = nil

    var isValid: Bool { errors.isEmpty }
}

/// Maps a draft to field-specific errors using the VPNCore validators, so the
/// form accepts exactly what ``VPNCore/VPNProfile`` accepts.
enum ProfileDraftValidator {
    static let maximumEndpoints = 16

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

        if !(1...maximumEndpoints).contains(draft.endpoints.count) {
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

        if draft.leftOutRoutes.count > NetworkPolicy.maximumExcludedRoutes { errors[.leftOutRoutes] = .tooManyLeftOutRoutes }
        if !draft.newRoute.allSatisfy(\.isWhitespace) { errors[.newRoute] = .routeNotAdded }
        if !draft.newName.allSatisfy(\.isWhitespace) { errors[.newName] = .nameNotAdded }
        if !draft.newServer.allSatisfy(\.isWhitespace) { errors[.newServer] = .serverNotAdded }

        var backendExtension: BackendExtension?
        if draft.backend == .openConnect, let settingsDraft = draft.openConnect {
            let result = settingsDraft.validate()
            errors.merge(result.errors) { _, new in new }
            if let settings = result.settings { backendExtension = .openConnect(settings) }
        }
        return ProfileDraftValidation(errors: errors, endpoints: rowsValid ? endpoints : nil,
                                      backendExtension: backendExtension)
    }
}

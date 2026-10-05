import VPNCore

enum OpenConnectEditorSlots {
    static let certificatePassphrase = CredentialSlotID(rawValue: "certificate-passphrase")!
}

/// Raw, secret-free settings. Validation never rewrites an entry.
struct OpenConnectDraft: Equatable, Sendable {
    var engineProtocol: OpenConnectProtocol = .anyConnect
    var gpEntry: GlobalProtectEntry?
    var authGroup = ""
    var username = ""
    var serverPins: [String] = [""]
    var clientIdentityID: ClientIdentityID?

    init() {}

    init(_ settings: OpenConnectSettings) {
        engineProtocol = settings.engineProtocol
        gpEntry = settings.gpEntry
        authGroup = settings.authGroup?.rawValue ?? ""
        username = settings.username?.rawValue ?? ""
        serverPins = settings.serverPins.map(\.rawValue)
        clientIdentityID = settings.clientIdentityID
    }

    func validate() -> (settings: OpenConnectSettings?, errors: [ProfileField: ProfileFieldError]) {
        var errors: [ProfileField: ProfileFieldError] = [:]
        let group = authGroup.isEmpty ? nil : OpenConnectAuthGroup(rawValue: authGroup)
        let user = username.isEmpty ? nil : VPNUsername(rawValue: username)
        if !authGroup.isEmpty, group == nil { errors[.authGroup] = .invalidAuthGroup }
        if !username.isEmpty, user == nil { errors[.username] = .invalidUsername }
        var pins: [ServerPin] = []
        for (index, raw) in serverPins.enumerated() {
            if let pin = ServerPin(rawValue: raw) { pins.append(pin) }
            else { errors[.serverPin(index)] = .invalidServerPin }
        }
        // Probes ask the core about independent settings errors while invalid
        // scalars have their own errors. They can never become a saved value.
        let probePin = ServerPin(rawValue: "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")!
        let checkedPins = serverPins.map { ServerPin(rawValue: $0) ?? probePin }
        do {
            _ = try OpenConnectSettings(
                engineProtocol: engineProtocol, gpEntry: gpEntry,
                authGroup: authGroup.isEmpty ? nil : group ?? OpenConnectAuthGroup(rawValue: "Group"),
                username: user, serverPins: checkedPins, clientIdentityID: clientIdentityID
            )
        } catch let error as OpenConnectSettingsError {
            switch error {
            case .gpEntryRequired: errors[.gpEntry] = .gpEntryRequired
            case .gpEntryNotAllowed: errors[.gpEntry] = .gpEntryNotAllowed
            case .authGroupNotAllowed: errors[.authGroup] = .authGroupNotAllowed
            case .clientIdentityNotAllowed: errors[.clientIdentity] = .clientIdentityNotAllowed
            case .invalidPinCount: errors[.serverPinCount] = .invalidServerPinCount
            case .duplicatePin:
                if pins.count == serverPins.count {
                    var seen: Set<ServerPin> = []
                    if let index = pins.firstIndex(where: { !seen.insert($0).inserted }) {
                        errors[.serverPin(index)] = .duplicateServerPin
                    }
                }
            }
        } catch { return (nil, errors) }
        guard errors.isEmpty else { return (nil, errors) }
        let settings = try? OpenConnectSettings(
            engineProtocol: engineProtocol, gpEntry: gpEntry, authGroup: group,
            username: user, serverPins: pins, clientIdentityID: clientIdentityID
        )
        return (settings, errors)
    }
}

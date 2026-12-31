import AppControl
import ProfileStore
import VPNCore

/// `zeovpn profile add` (PRD #14): creates a profile through the editor's
/// own validation and Save, so the tool cannot create anything the window
/// cannot. The spec carries no secret.
extension AppModel {
    func controlCreateProfile(_ spec: ControlProfileSpec, stillWanted: () -> Bool = { true }) async -> ControlAnswer {
        guard stillWanted() else { return .refusal(ControlError(.timedOut)) }
        if storeStatus == .loading { return .refusal(ControlError(.notReady)) }
        if let block = profileEditingBlock {
            return .refusal(ControlError(.profileCreationRefused, message: block.text))
        }

        var fieldErrors: [ControlFieldError] = []
        let engineProtocol = OpenConnectProtocol(rawValue: spec.engineProtocol)
        if engineProtocol == nil {
            fieldErrors.append(ControlFieldError(field: "protocol", message: "Choose AnyConnect or GlobalProtect."))
        }
        var gpEntry: GlobalProtectEntry?
        if let token = spec.gpEntry {
            gpEntry = GlobalProtectEntry(rawValue: token)
            if gpEntry == nil {
                fieldErrors.append(ControlFieldError(field: "gpEntry", message: "Choose a GlobalProtect portal or gateway."))
            }
        }
        var draft = ProfileDraft(
            displayName: spec.name,
            backend: .openConnect,
            endpoints: spec.endpoints.map { ProfileDraft.Endpoint(host: $0.host, port: $0.port) }
        )
        var openConnect = OpenConnectDraft()
        openConnect.engineProtocol = engineProtocol ?? .anyConnect
        openConnect.gpEntry = gpEntry
        openConnect.authGroup = spec.authGroup ?? ""
        openConnect.username = spec.username ?? ""
        openConnect.serverPins = spec.serverPins
        draft.openConnect = openConnect

        let validation = ProfileDraftValidator.validate(draft)
        fieldErrors += validation.errors.map(Self.controlFieldError)
        guard fieldErrors.isEmpty else {
            let sorted = fieldErrors.sorted { ($0.field, $0.index ?? -1) < ($1.field, $1.index ?? -1) }
            return .refusal(ControlError(.invalidProfile, fieldErrors: sorted))
        }

        switch await save(draft, mode: .create) {
        case .saved(let id):
            guard let saved = profiles.first(where: { $0.id == id }) else {
                return .refusal(ControlError(.profileSaveFailed, message: UIMessage.unexpected.text))
            }
            let shared = profiles.contains { $0.id != id && $0.displayName == saved.displayName }
            return ControlAnswer(frames: [.profileCreated(ControlProfileCreated(
                id: id.rawValue, name: saved.displayName, nameShared: shared
            ))])
        case .failed(let message):
            if Self.nothingWritten(message) {
                return .refusal(ControlError(.profileCreationRefused, message: message.text))
            }
            return .refusal(ControlError(.profileSaveFailed, message: message.text))
        case .invalid:
            // The draft validated above, so this is a failure inside Save
            // after it may have started writing.
            return .refusal(ControlError(.profileSaveFailed, message: UIMessage.unexpected.text))
        }
    }

    /// Failures Save reports before anything reaches the store.
    private static func nothingWritten(_ message: UIMessage) -> Bool {
        switch message {
        case .profileEditingBlocked: return true
        case .profileStore(.profileLimitExceeded), .profileStore(.notLoaded), .profileStore(.recoveryRequired): return true
        default: return false
        }
    }

    private static func controlFieldError(_ entry: (key: ProfileField, value: ProfileFieldError)) -> ControlFieldError {
        let message = entry.value.text
        switch entry.key {
        case .displayName: return ControlFieldError(field: "name", message: message)
        case .menuBarLabel: return ControlFieldError(field: "menuBarLabel", message: message)
        case .endpointCount: return ControlFieldError(field: "endpoints", message: message)
        case .host(let index): return ControlFieldError(field: "host", index: index, message: message)
        case .port(let index): return ControlFieldError(field: "port", index: index, message: message)
        case .duplicate(let index): return ControlFieldError(field: "duplicateEndpoint", index: index, message: message)
        case .username: return ControlFieldError(field: "username", message: message)
        case .authGroup: return ControlFieldError(field: "authGroup", message: message)
        case .gpEntry: return ControlFieldError(field: "gpEntry", message: message)
        case .serverPinCount: return ControlFieldError(field: "serverPins", message: message)
        case .serverPin(let index): return ControlFieldError(field: "serverPin", index: index, message: message)
        case .clientIdentity: return ControlFieldError(field: "clientIdentity", message: message)
        case .leftOutRoutes: return ControlFieldError(field: "leftOutRoutes", message: message)
        case .newRoute: return ControlFieldError(field: "newRoute", message: message)
        case .newName: return ControlFieldError(field: "newName", message: message)
        case .newServer: return ControlFieldError(field: "newServer", message: message)
        }
    }
}

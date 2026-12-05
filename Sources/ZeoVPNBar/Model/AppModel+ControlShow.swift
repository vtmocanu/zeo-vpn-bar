import AppControl
import VPNCore

/// `zeovpn profile show` (PRD #19): a profile's settings that are not
/// secret, read from the same draft the editor opens, in `profile add`'s
/// shape. Nothing here reads the credential store, so the answer cannot say
/// whether a password is saved.
extension AppModel {
    func controlShowProfile(_ selector: String) -> ControlAnswer {
        switch resolveControlProfile(selector) {
        case .refused(let error): return .refusal(error)
        case .found(let profile): return ControlAnswer(frames: [.profileSettings(Self.controlSettings(of: profile))])
        }
    }

    static func controlSettings(of profile: VPNProfile) -> ControlProfileSettings {
        let draft = ProfileDraft(profile)
        let openConnect = draft.openConnect
        return ControlProfileSettings(
            id: profile.id.rawValue,
            name: DisplayText.sanitize(profile.displayName),
            engineProtocol: openConnect?.engineProtocol.rawValue,
            gpEntry: openConnect?.gpEntry?.rawValue,
            authGroup: openConnect.flatMap { $0.authGroup.isEmpty ? nil : $0.authGroup },
            username: openConnect.flatMap { $0.username.isEmpty ? nil : $0.username },
            endpoints: draft.endpoints.map { ControlProfileSpec.Endpoint(host: $0.host, port: $0.port) },
            serverPins: openConnect?.serverPins ?? []
        )
    }
}

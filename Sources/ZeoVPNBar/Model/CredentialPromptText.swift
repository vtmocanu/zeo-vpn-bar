import VPNCore
import VPNRuntime

/// What the credential question says above a field.
enum CredentialPromptText {
    static func explanation(_ context: CredentialPromptContext, _ slot: CredentialSlotDescriptor) -> String {
        let servers = context.endpoints.map(server).joined(separator: ", ")
        // Only the sign-in password goes to a server.
        let use = switch slot.kind {
        case .password: "You sign in at: \(servers)."
        case .passphrase: "It unlocks the certificate for \(servers)."
        }
        let noun = switch slot.kind {
        case .password: "password"
        case .passphrase: "passphrase"
        }
        switch context.reasons[slot.id] {
        case .savedForOtherServer? where context.backend == .openVPN:
            return "The username or the file of this VPN changed after this \(noun) was saved. "
                + "If you did not change it, cancel. " + use
        case .savedForOtherServer?:
            return "The server of this VPN, or its pin, changed after this \(noun) was saved. "
                + "If you did not change it, cancel. " + use
        case .savedWithoutServer?:
            return "This \(noun) was saved without its server, so please enter it once more "
                + "and tick Remember to save it again. " + use
        case nil:
            return use
        }
    }

    private static func server(_ endpoint: VPNEndpoint) -> String {
        let host = endpoint.host.contains(":") ? "[\(endpoint.host)]" : endpoint.host
        return DisplayText.sanitize("\(host):\(endpoint.port)")
    }
}

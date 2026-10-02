import COpenConnect
import Darwin
import EngineRunnerProtocol
import VPNCore

/// All library calls and callbacks execute on the caller's dedicated thread.
/// This initial slice handles a fully autofilled AnyConnect password form.
/// Interactive forms, other authentication modes and failover remain refused.
enum AnyConnectAuthentication {
    static func authenticate(_ request: consuming AuthStartRequest) throws -> AuthRunnerEvent {
        let context = AuthLibraryContext(request)
        guard context.secrets.request.engineProtocol == .anyConnect,
              context.secrets.request.clientCertificatePath == nil,
              context.secrets.request.authGroup == nil,
              context.secrets.request.endpoints.count == 1
        else { return .failed(.engineExited) }

        let opaque = Unmanaged.passUnretained(context).toOpaque()
        guard let vpn = copenconnect_new("ZeoVPNBar", validateCertificate, processForm, opaque) else {
            return .failed(.engineExited)
        }
        context.vpn = vpn
        defer {
            // The aggregate cookie has a public wipe API. The library's other
            // internal secret copies are the residual accepted in brief A1.
            openconnect_clear_cookie(vpn)
            openconnect_vpninfo_free(vpn)
            context.vpn = nil
        }
        openconnect_set_system_trust(vpn, 0)
        guard openconnect_set_protocol(vpn, "anyconnect") == 0 else { return .failed(.engineExited) }
        let endpoint = context.secrets.request.endpoints[0]
        let authority = endpoint.host.contains(":") ? "[\(endpoint.host)]" : endpoint.host
        let initialURL = "https://\(authority):\(endpoint.port)/"
        guard initialURL.withCString({ openconnect_parse_url(vpn, $0) }) == 0,
              openconnect_setup_cmd_pipe(vpn) >= 0
        else { return .failed(.engineExited) }
        openconnect_set_xmlpost(vpn, 1)
        let result = openconnect_obtain_cookie(vpn)
        if let failure = context.failure { return .failed(failure) }
        guard result == 0 else { return .failed(.engineExited) }
        guard let matchedPin = context.matchedPin,
              let urlPointer = openconnect_get_connect_url(vpn),
              let hostPointer = openconnect_get_hostname(vpn),
              let cookiePointer = openconnect_get_cookie(vpn)
        else { return .failed(.engineExited) }

        // URL and host are non-secret library results. Refuse invalid or
        // overlong values before constructing their validated value types.
        guard let urlText = boundedPublicCString(urlPointer, maximum: 1_024),
              let connectURL = EngineConnectURL(rawValue: urlText),
              let hostText = boundedPublicCString(hostPointer, maximum: 47)
        else { return .failed(.engineExited) }
        let literal = hostText.hasPrefix("[") && hostText.hasSuffix("]")
            ? String(hostText.dropFirst().dropLast()) : hostText
        guard let gatewayAddress = IPAddressLiteral(rawValue: literal) else { return .failed(.engineExited) }
        let cookieCount = strnlen(cookiePointer, 4_097)
        guard (1...4_096).contains(cookieCount) else { return .failed(.engineExited) }
        var cookie = try SecretBytesBuilder(capacity: cookieCount)
        try cookie.append(contentsOf: UnsafeRawBufferPointer(start: cookiePointer, count: cookieCount))
        let success = try AuthSuccess(
            connectURL: connectURL, gatewayAddress: gatewayAddress,
            matchedPin: matchedPin, cookie: cookie.finish()
        )
        return .succeeded(success)
    }

    private static let validateCertificate: openconnect_validate_peer_cert_vfn = { opaque, _ in
        guard let opaque else { return -1 }
        let context = Unmanaged<AuthLibraryContext>.fromOpaque(opaque).takeUnretainedValue()
        guard let vpn = context.vpn else { return -1 }
        for pin in context.secrets.request.serverPins {
            // The exact string handed to the prefix-matching library is
            // validated again here, immediately before that call.
            guard let checked = ServerPin(rawValue: pin.rawValue) else { continue }
            if checked.rawValue.withCString({ openconnect_check_peer_cert_hash(vpn, $0) }) == 0 {
                context.matchedPin = checked
                return 0
            }
        }
        context.failure = .pinMismatch
        return -1
    }

    private static let processForm: openconnect_process_auth_form_vfn = { opaque, pointer in
        guard let opaque, let pointer else { return OC_FORM_RESULT_ERR }
        let context = Unmanaged<AuthLibraryContext>.fromOpaque(opaque).takeUnretainedValue()
        return context.fill(pointer)
    }

    private static func boundedPublicCString(_ pointer: UnsafePointer<CChar>, maximum: Int) -> String? {
        let count = strnlen(pointer, maximum + 1)
        guard (1...maximum).contains(count) else { return nil }
        return String(validatingCString: pointer)
    }
}

private final class AuthLibraryContext {
    let secrets: RunnerSecretHandoff
    var vpn: OpaquePointer?
    var matchedPin: ServerPin?
    var failure: AuthFailureCode?
    var rounds = 0
    var passwordUsed = false
    var usernameUsed = false

    init(_ request: consuming AuthStartRequest) {
        secrets = RunnerSecretHandoff(request)
    }

    func fill(_ form: UnsafeMutablePointer<oc_auth_form>) -> Int32 {
        rounds += 1
        guard rounds <= EngineRunnerProtocolContract.maximumFormRoundsPerAttempt else {
            return refuse(.unsupportedForm)
        }
        guard let identifier = form.pointee.auth_id,
              strcmp(identifier, "main") == 0
        else { return refuse(.unsupportedForm) }

        var fields: [UnsafeMutablePointer<oc_form_opt>] = []
        var current = form.pointee.opts
        var hasUsername = false
        var hasPassword = false
        while let field = current {
            guard fields.count < GatewayAuthForm.maximumFields else { return refuse(.unsupportedForm) }
            fields.append(field)
            current = field.pointee.next
            if field.pointee.type == OC_FORM_OPT_SSO_TOKEN || field.pointee.type == OC_FORM_OPT_SSO_USER {
                return refuse(.samlRequired)
            }
            if field.pointee.type == OC_FORM_OPT_HIDDEN { continue }
            guard let name = field.pointee.name, field.pointee.flags == 0 else { return refuse(.unsupportedForm) }
            if field.pointee.type == OC_FORM_OPT_TEXT && strcmp(name, "username") == 0 && !hasUsername {
                hasUsername = true
            } else if field.pointee.type == OC_FORM_OPT_PASSWORD && strcmp(name, "password") == 0 && !hasPassword {
                hasPassword = true
            } else { return refuse(.unsupportedForm) }
        }
        guard hasUsername || hasPassword else { return refuse(.unsupportedForm) }
        if (hasPassword && passwordUsed) || (hasUsername && usernameUsed) { return refuse(.authenticationRejected) }
        guard !hasUsername || secrets.request.username != nil else { return refuse(.unsupportedForm) }

        do {
            for field in fields {
                switch field.pointee.type {
                case OC_FORM_OPT_TEXT:
                    guard let username = secrets.request.username,
                          username.rawValue.withCString({ openconnect_set_option_value(field, $0) }) == 0
                    else { return refuse(.engineExited) }
                    usernameUsed = true
                case OC_FORM_OPT_PASSWORD:
                    let cell = try secrets.request.withLoginPasswordBytes { try RunnerSecretCell(copying: $0) }
                    guard cell.bytes.withCStringBytes({ openconnect_set_option_value(field, $0) }) == 0 else {
                        return refuse(.unsupportedForm)
                    }
                    passwordUsed = true
                default: break // Hidden server values are preserved.
                }
            }
        } catch { return refuse(.engineExited) }
        return OC_FORM_RESULT_OK
    }

    private func refuse(_ code: AuthFailureCode) -> Int32 {
        failure = code
        return OC_FORM_RESULT_ERR
    }
}

import COpenConnect
import Darwin
import EngineRunnerProtocol
import VPNCore

/// All library calls and callbacks execute on the caller's dedicated thread.
/// AnyConnect authentication, bounded interactive forms and cancellation.
/// Other protocols and endpoint failover remain refused until their slice.
enum AnyConnectAuthentication {
    static func authenticate(
        _ request: consuming AuthStartRequest, descriptor: Int32, budget: RunnerStreamBudget
    ) throws -> AuthRunnerEvent {
        let secrets = RunnerSecretHandoff(request)
        let control = try AuthControl(descriptor: descriptor, secrets: secrets)
        let context = AuthLibraryContext(secrets: secrets, control: control)
        guard context.secrets.request.engineProtocol == .anyConnect,
              context.secrets.request.authGroup == nil,
              context.secrets.request.endpoints.count == 1
        else { return .failed(.engineExited) }

        let opaque = Unmanaged.passUnretained(context).toOpaque()
        guard let vpn = copenconnect_new("ZeoVPNBar", validateCertificate, processForm, opaque) else {
            return .failed(.engineExited)
        }
        context.vpn = vpn
        defer {
            control.finish()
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
        let pipe = openconnect_setup_cmd_pipe(vpn)
        guard initialURL.withCString({ openconnect_parse_url(vpn, $0) }) == 0, pipe >= 0
        else { return .failed(.engineExited) }
        try secrets.request.withLoginPasswordBytes { try secrets.retainForRedaction($0) }
        try secrets.request.withCertificatePassphraseBytes { try secrets.retainForRedaction($0) }
        if let username = secrets.request.username {
            try username.rawValue.withCString {
                try secrets.retainForRedaction(UnsafeRawBufferPointer(start: $0, count: strlen($0)))
            }
        }
        if let certificate = secrets.request.clientCertificatePath {
            guard certificate.rawValue.withCString({ openconnect_set_client_cert(vpn, $0, $0) }) == 0 else {
                return .failed(.engineExited)
            }
            let configured = try secrets.request.withCertificatePassphraseBytes { bytes -> Bool in
                let cell = try RunnerSecretCell(copying: bytes)
                return cell.bytes.withCStringBytes({ openconnect_set_key_password(vpn, $0) }) == 0
            }
            guard configured == true else { return .failed(.engineExited) }
        }
        control.start(commandPipe: pipe, budget: budget)
        openconnect_set_xmlpost(vpn, 1)
        let result = openconnect_obtain_cookie(vpn)
        // Join before deciding the terminal event, including cancellation
        // already admitted while the library was completing authentication.
        control.finish()
        if control.protocolViolated { throw RunnerProtocolError.invalidBody }
        if control.isCancelled { return .failed(.cancelled) }
        if let failure = context.failure { return .failed(failure) }
        guard result == 0 else { return .failed(.engineExited) }
        guard let matchedPin = context.matchedPin,
              let urlPointer = openconnect_get_connect_url(vpn),
              let hostPointer = openconnect_get_hostname(vpn),
              let cookiePointer = openconnect_get_cookie(vpn)
        else { return .failed(.engineExited) }

        // URL and host are non-secret library results. Refuse invalid or
        // overlong values before constructing their validated value types.
        guard let connectURL = Self.connectURL(from: urlPointer),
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

    static func connectURL(from pointer: UnsafePointer<CChar>) -> EngineConnectURL? {
        guard let text = boundedPublicCString(pointer, maximum: EngineConnectURL.maximumBytes) else { return nil }
        return EngineConnectURL(rawValue: text)
    }
}

private final class AuthLibraryContext {
    let secrets: RunnerSecretHandoff
    let control: AuthControl
    var vpn: OpaquePointer?
    var matchedPin: ServerPin?
    var failure: AuthFailureCode?
    var rounds = 0
    var nextPrompt: UInt32 = 1
    var passwordUsed = false
    var usernameUsed = false

    init(secrets: RunnerSecretHandoff, control: AuthControl) {
        self.secrets = secrets
        self.control = control
    }

    func fill(_ form: UnsafeMutablePointer<oc_auth_form>) -> Int32 {
        rounds += 1
        guard rounds <= EngineRunnerProtocolContract.maximumFormRoundsPerAttempt else {
            return refuse(.unsupportedForm)
        }
        if let identifier = form.pointee.auth_id,
           strcmp(identifier, "openconnect_pkcs12") == 0 || strcmp(identifier, "openconnect_pem") == 0 {
            // Library-local key unlock forms are not gateway challenges. The
            // certificate slot reaches the library only through its setter.
            return refuse(.authenticationRejected)
        }
        do {
            return try fillForm(form)
        } catch { return refuse(.unsupportedForm) }
    }

    private func fillForm(_ form: UnsafeMutablePointer<oc_auth_form>) throws -> Int32 {
        guard !control.isCancelled else { return OC_FORM_RESULT_CANCELLED }
        let identifier = try publicToken(form.pointee.auth_id, maximum: GatewayFormID.maximumBytes, known: ["main", "_challenge"])
        guard let formID = GatewayFormID(rawValue: identifier) else { return refuse(.unsupportedForm) }
        var fields: [(UnsafeMutablePointer<oc_form_opt>, GatewayAuthFieldName)] = []
        var current = form.pointee.opts
        var names = Set<GatewayAuthFieldName>()
        var fieldCount = 0
        while let field = current {
            fieldCount += 1
            guard fieldCount <= GatewayAuthForm.maximumFields else { return refuse(.unsupportedForm) }
            current = field.pointee.next
            if field.pointee.type == OC_FORM_OPT_SSO_TOKEN || field.pointee.type == OC_FORM_OPT_SSO_USER {
                return refuse(.samlRequired)
            }
            if field.pointee.type == OC_FORM_OPT_HIDDEN {
                if let value = field.pointee._value {
                    // A longer whole value cannot occur in any bounded form
                    // text. It stays library-owned and is never exposed.
                    let length = strnlen(value, GatewayAuthForm.maximumTextBytes + 1)
                    if length <= GatewayAuthForm.maximumTextBytes {
                        try secrets.retainForRedaction(UnsafeRawBufferPointer(start: value, count: length))
                    }
                }
                continue
            }
            if field.pointee.flags & UInt32(OC_FORM_OPT_IGNORE) != 0 { continue }
            let nameText = try publicToken(field.pointee.name, maximum: GatewayAuthFieldName.maximumBytes, known: ["username", "password"])
            guard let name = GatewayAuthFieldName(rawValue: nameText), names.insert(name).inserted else {
                return refuse(.unsupportedForm)
            }
            fields.append((field, name))
        }
        let message = try optionalPublicText(form.pointee.message, maximum: GatewayAuthForm.maximumTextBytes)
        let banner = try optionalPublicText(form.pointee.banner, maximum: GatewayAuthForm.maximumTextBytes)
        let errorText = try optionalPublicText(form.pointee.error, maximum: GatewayAuthForm.maximumTextBytes)
        var shown: [GatewayAuthForm.Field] = []
        var awaiting: [(UnsafeMutablePointer<oc_form_opt>, GatewayAuthFieldName)] = []
        for (field, name) in fields {
            if field.pointee.type == OC_FORM_OPT_HIDDEN || field.pointee.flags & UInt32(OC_FORM_OPT_IGNORE) != 0 { continue }
            let kind = try mapKind(field)
            let label = try publicText(field.pointee.label, maximum: GatewayAuthForm.maximumLabelBytes)
            // Only these exact table rows autofill, and never _challenge.
            if formID.rawValue == "main", name.rawValue == "username",
               field.pointee.type == OC_FORM_OPT_TEXT, let username = secrets.request.username {
                if usernameUsed { return refuse(.authenticationRejected) }
                guard username.rawValue.withCString({ openconnect_set_option_value(field, $0) }) == 0 else {
                    return refuse(.engineExited)
                }
                usernameUsed = true
            } else if formID.rawValue == "main", name.rawValue == "password", field.pointee.type == OC_FORM_OPT_PASSWORD {
                if passwordUsed { return refuse(.authenticationRejected) }
                let cell = try secrets.request.withLoginPasswordBytes { try RunnerSecretCell(copying: $0) }
                guard cell.bytes.withCStringBytes({ openconnect_set_option_value(field, $0) }) == 0 else {
                    return refuse(.unsupportedForm)
                }
                passwordUsed = true
            } else {
                shown.append(try GatewayAuthForm.Field(name: name, label: label, kind: kind))
                awaiting.append((field, name))
            }
        }
        if shown.isEmpty {
            if control.isCancelled { return OC_FORM_RESULT_CANCELLED }
            return formID.rawValue == GatewayAuthForm.challengeFormID ? refuse(.unsupportedForm) : OC_FORM_RESULT_OK
        }
        guard let promptID = ChallengePromptID(rawValue: nextPrompt) else { return refuse(.unsupportedForm) }
        nextPrompt += 1
        let mapped = try GatewayAuthForm(
            promptID: promptID, formID: formID,
            message: message, banner: banner, errorText: errorText, fields: shown
        )
        guard let response = try control.prompt(mapped), !control.isCancelled else { return OC_FORM_RESULT_CANCELLED }
        guard response.answeredFields == shown.map(\.name).sorted() else {
            return refuse(.unsupportedForm)
        }
        for (field, name) in awaiting {
            if field.pointee.type == OC_FORM_OPT_SELECT {
                guard let selected = response.selection(for: name) else { return refuse(.unsupportedForm) }
                let select = UnsafeMutableRawPointer(field).assumingMemoryBound(to: oc_form_opt_select.self)
                guard Int(selected) < Int(select.pointee.nr_choices),
                      let choice = select.pointee.choices?[Int(selected)], let value = choice.pointee.name,
                      openconnect_set_option_value(field, value) == 0
                else { return refuse(.unsupportedForm) }
            } else {
                let applied = try response.withText(for: name) { bytes -> Bool in
                    try secrets.retainForRedaction(bytes)
                    let cell = try RunnerSecretCell(copying: bytes)
                    return cell.bytes.withCStringBytes({ openconnect_set_option_value(field, $0) }) == 0
                }
                guard applied == true else { return refuse(.unsupportedForm) }
            }
        }
        if control.isCancelled { return OC_FORM_RESULT_CANCELLED }
        return OC_FORM_RESULT_OK
    }

    private func mapKind(_ field: UnsafeMutablePointer<oc_form_opt>) throws -> GatewayAuthForm.Kind {
        switch field.pointee.type {
        case OC_FORM_OPT_TEXT: return .text
        case OC_FORM_OPT_PASSWORD, OC_FORM_OPT_TOKEN: return .password
        case OC_FORM_OPT_SELECT:
            let select = UnsafeMutableRawPointer(field).assumingMemoryBound(to: oc_form_opt_select.self)
            guard (1...GatewayAuthForm.maximumOptionsPerField).contains(Int(select.pointee.nr_choices)),
                  let choices = select.pointee.choices else { throw RunnerProtocolError.invalidBody }
            let options = try (0..<Int(select.pointee.nr_choices)).map { index in
                guard let choice = choices[index] else { throw RunnerProtocolError.invalidBody }
                return try GatewayAuthForm.Option(index: UInt8(index), label: publicText(choice.pointee.label, maximum: GatewayAuthForm.maximumOptionLabelBytes))
            }
            return .select(options)
        default: throw RunnerProtocolError.invalidBody
        }
    }

    /// Bound and redact raw bytes before constructing any copyable text.
    private func publicText(_ pointer: UnsafePointer<CChar>?, maximum: Int, token: Bool = false) throws -> String {
        guard let pointer else { return "" }
        let count = strnlen(pointer, maximum + 1)
        guard count <= maximum else { throw RunnerProtocolError.invalidBody }
        let input = UnsafeRawBufferPointer(start: pointer, count: count)
        var output = try SecretBytesBuilder(capacity: maximum)
        var offset = 0
        while offset < count {
            let length = secrets.secretLength(at: offset, in: input)
            if length > 0 {
                if token { throw RunnerProtocolError.invalidBody }
                for byte in "<redacted>".utf8 { try output.append(byte) }
                offset += length
            } else {
                let byte = input[offset]
                try output.append(byte < 0x20 || byte == 0x7f ? UInt8(ascii: " ") : byte)
                offset += 1
            }
        }
        let text = output.finish()
        return try text.withUnsafeBytes { bytes in
            guard let value = String(bytes: bytes, encoding: .utf8) else { throw RunnerProtocolError.invalidBody }
            let safe = value.unicodeScalars.filter {
                switch $0.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator: false
                default: true
                }
            }
            return String(String.UnicodeScalarView(safe))
        }
    }

    private func optionalPublicText(_ pointer: UnsafePointer<CChar>?, maximum: Int) throws -> String? {
        guard let pointer else { return nil }
        return try publicText(pointer, maximum: maximum)
    }

    private func publicToken(_ pointer: UnsafePointer<CChar>?, maximum: Int, known: [String]) throws -> String {
        guard let pointer else { return "" }
        // Known protocol identifiers come from constants, never from secret
        // bytes. A credential equal to a schema token must not disable auth.
        for token in known where token.withCString({ strcmp(pointer, $0) }) == 0 { return token }
        return try publicText(pointer, maximum: maximum, token: true)
    }

    private func refuse(_ code: AuthFailureCode) -> Int32 {
        failure = code
        return OC_FORM_RESULT_ERR
    }
}

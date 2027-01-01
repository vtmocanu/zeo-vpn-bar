import VPNCore

public enum OpenVPNConfigurationError: Error, Equatable {
    case serverAddress, certificate, key, serverName, fingerprint, cipherNotAllowed, timing, packetSize, route, signIn, tooLarge
}

/// Writes the library's configuration from typed settings. Each option has one
/// place here, and a value that could end its line or its block is refused, so
/// no value can add an option.
enum ConfigurationWriter {
    static func write(_ start: borrowing OpenVPNStart) throws -> SecretBytes {
        var output = try SecretBytesBuilder(capacity: SecretBytesBuilder.maximumCapacity)
        for line in try publicLines(start) { try append(line, to: &output) }

        if let certificate = start.clientCertificate {
            guard start.clientKey != nil else { throw OpenVPNConfigurationError.key }
            try append("<cert>\n\(pem(certificate, labels: PEMText.certificateLabels))</cert>", to: &output)
        }
        if let key = start.clientKey.borrowedCheck({ PEMText.isWhole($0, labels: PEMText.privateKeyLabels) }) {
            guard key, start.clientCertificate != nil else { throw OpenVPNConfigurationError.key }
            try appendBlock("key", start.clientKey, to: &output)
        }
        switch start.controlKeyKind {
        case nil:
            guard start.controlKey == nil else { throw OpenVPNConfigurationError.key }
        case .tlsAuth(let direction):
            try appendControlKey("tls-auth", labels: PEMText.staticKeyLabels, start, to: &output)
            if let direction {
                guard direction <= 1 else { throw OpenVPNConfigurationError.key }
                try append("key-direction \(direction)", to: &output)
            }
        case .tlsCrypt:
            try appendControlKey("tls-crypt", labels: PEMText.staticKeyLabels, start, to: &output)
        case .tlsCryptV2:
            try appendControlKey("tls-crypt-v2", labels: PEMText.cryptV2Labels, start, to: &output)
        }
        return output.finish()
    }

    // MARK: Options without a secret

    static func publicLines(_ start: borrowing OpenVPNStart) throws -> [String] {
        guard start.address.family == .ipv4, start.port != 0 else { throw OpenVPNConfigurationError.serverAddress }
        guard start.allowsCBC || start.cipher?.isCBC != true else { throw OpenVPNConfigurationError.cipherNotAllowed }
        // The library sends a code only once if it had a password to forget.
        // For the answer to a question, the C part gives it one.
        let sizes = (
            password: start.password.withOptionalBytes(\.count), code: start.code.withOptionalBytes(\.count),
            question: start.question.withOptionalBytes(\.count))
        guard sizes.code == 0 || (start.username != nil && (sizes.password > 0) != (sizes.question > 0)),
              sizes.question == 0 || sizes.code > 0 else { throw OpenVPNConfigurationError.signIn }
        var lines = [
            "client", "dev tun", "nobind",
            "remote \(start.address.rawValue) \(start.port) \(start.transport.rawValue)",
            "auth \(start.digest.rawValue)",
            "tls-version-min \(start.requiresTLS13 ? "1.3" : "1.2")",
        ]
        // Without this line the library expects BF-CBC from a server that names
        // no cipher. That is refused before the tunnel is up. With a guess the
        // connection would look fine, and no packet would get through.
        if let cipher = start.cipher { lines.append("cipher \(cipher.rawValue)") }
        lines += try trustLines(start.trust)
        if start.username != nil { lines.append("auth-user-pass") }
        // The library keeps a code until the server gives a token, and would
        // send it again at a retry, a reconnect and a renewal of the keys. This
        // makes it drop the password after the first time, and without one it
        // ends before it writes anything.
        if start.forgetsPassword || start.code != nil { lines.append("auth-nocache") }
        if let compression = start.compression { lines.append(compression.rawValue) }
        lines += try timingLines(start.timing)
        if let mtu = start.tunnelMTU {
            guard EngineNetworkMetadata.mtuRange.contains(mtu) else { throw OpenVPNConfigurationError.packetSize }
            lines.append("tun-mtu \(mtu)")
        }
        if let mssfix = start.mssfix {
            lines.append("mssfix \(mssfix.size)" + (mssfix.measure == .packet ? "" : " \(mssfix.measure.rawValue)"))
        }
        guard (start.routes + start.excludedRoutes).allSatisfy(OpenVPNSettings.isAllowedRoute) else {
            throw OpenVPNConfigurationError.route
        }
        lines += start.routes.map { routeLine($0, target: "vpn_gateway") }
        lines += start.excludedRoutes.map { routeLine($0, target: "net_gateway") }
        lines += start.dnsServers.map { "dhcp-option \($0.family == .ipv4 ? "DNS" : "DNS6") \($0.rawValue)" }
        lines += start.dnsDomains.map { "dhcp-option DOMAIN-SEARCH \($0.rawValue)" }
        return lines + pushLimits(allowsCBC: start.allowsCBC, allowsCompression: start.compression?.needsConsent == true)
    }

    /// What the server may push. The first rule that fits decides, and the last
    /// word of a rule also fits longer words. The library takes over a pushed
    /// cipher, digest and compression before it reports anything, so this is
    /// the only place that can refuse them in time.
    static func pushLimits(allowsCBC: Bool, allowsCompression: Bool) -> [String] {
        var lines = OpenVPN.Cipher.allCases
            .filter { allowsCBC || !$0.isCBC }
            .map { "pull-filter accept \"cipher \($0.rawValue)\"" }
        lines.append("pull-filter reject \"cipher\"")
        lines += OpenVPN.Digest.allCases.map { "pull-filter accept \"auth \($0.rawValue)\"" }
        // Other options with the same beginning, not digests.
        lines += [
            "pull-filter accept \"auth-token\"", "pull-filter accept \"auth-nocache\"", "pull-filter reject \"auth\"",
        ]
        if !allowsCompression {
            lines += [
                "pull-filter accept \"compress stub-v2\"",
                "pull-filter reject \"compress\"",
                "pull-filter reject \"comp-lzo\"",
            ]
        }
        return lines
    }

    private static func trustLines(_ trust: OpenVPN.ServerTrust) throws -> [String] {
        switch trust {
        case .authority(let authority, let mark, let name):
            var lines = ["<ca>\n\(try pem(authority, labels: PEMText.certificateLabels))</ca>", mark.rawValue]
            switch name {
            case nil: break
            case .subject(let value): lines.append("verify-x509-name \"\(try quoted(value))\" subject")
            case .name(let value): lines.append("verify-x509-name \"\(try quoted(value))\" name")
            case .namePrefix(let value): lines.append("verify-x509-name \"\(try quoted(value))\" name-prefix")
            }
            return lines
        case .fingerprints(let values, let mark):
            guard (1...8).contains(values.count) else { throw OpenVPNConfigurationError.fingerprint }
            return try values.map { value in
                let pairs = value.split(separator: ":", omittingEmptySubsequences: false)
                guard pairs.count == 32, pairs.allSatisfy({ $0.utf8.count == 2 && $0.utf8.allSatisfy(PEMText.isHexDigit) }) else {
                    throw OpenVPNConfigurationError.fingerprint
                }
                return "peer-fingerprint \(value)"
            } + (mark.map { [$0.rawValue] } ?? [])
        }
    }

    private static func timingLines(_ timing: OpenVPN.Timing) throws -> [String] {
        // The library's own 40 seconds would end a tunnel that nobody uses
        // again and again when neither the file nor the server asks for pings.
        // 0 leaves that case to the runner's watch.
        try [
            ("ping", timing.ping, OpenVPN.Timing.pingRange), ("ping-restart", timing.pingRestart ?? 0, OpenVPN.Timing.pingRestartRange),
            ("reneg-sec", timing.renegotiate, OpenVPN.Timing.renegotiateRange),
        ]
            .compactMap { name, value, range in
                guard let value else { return nil }
                guard range.contains(value) else { throw OpenVPNConfigurationError.timing }
                return "\(name) \(value)"
            }
    }

    private static func routeLine(_ prefix: IPPrefix, target: String) -> String {
        switch prefix.address.family {
        case .ipv4: "route \(prefix.address.rawValue) \(ipv4Netmask(prefix.length)) \(target)"
        case .ipv6: "route-ipv6 \(prefix.rawValue) \(target)"
        }
    }

    static func ipv4Netmask(_ length: UInt8) -> String {
        let mask = length == 0 ? UInt32(0) : ~UInt32(0) << (32 - UInt32(length))
        return [24, 16, 8, 0].map { String((mask >> $0) & 0xFF) }.joined(separator: ".")
    }

    private static func quoted(_ value: String) throws -> String {
        guard OpenVPN.NameCheck.isAllowed(value) else { throw OpenVPNConfigurationError.serverName }
        return value
    }

    // MARK: Certificates and keys

    private static func pem(_ text: String, labels: [String]) throws -> String {
        var text = text
        guard text.withUTF8({ PEMText.isWhole(UnsafeRawBufferPointer($0), labels: labels) }) else {
            throw OpenVPNConfigurationError.certificate
        }
        return text
    }

    // MARK: Output

    private static func appendControlKey(
        _ name: String, labels: [String], _ start: borrowing OpenVPNStart, to output: inout SecretBytesBuilder
    ) throws {
        guard start.controlKey.borrowedCheck({ PEMText.isWhole($0, labels: labels) }) == true else {
            throw OpenVPNConfigurationError.key
        }
        try appendBlock(name, start.controlKey, to: &output)
    }

    private static func appendBlock(
        _ name: String, _ secret: borrowing SecretBytes?, to output: inout SecretBytesBuilder
    ) throws {
        try append("<\(name)>", to: &output)
        switch secret {
        case .none: throw OpenVPNConfigurationError.key
        case .some(let bytes):
            do { try bytes.withUnsafeBytes { try output.append(contentsOf: $0) } }
            catch { throw OpenVPNConfigurationError.tooLarge }
        }
        try append("</\(name)>", to: &output)
    }

    private static func append(_ line: String, to output: inout SecretBytesBuilder) throws {
        var line = line + "\n"
        do { try line.withUTF8 { try output.append(contentsOf: UnsafeRawBufferPointer($0)) } }
        catch { throw OpenVPNConfigurationError.tooLarge }
    }
}

extension Optional where Wrapped == SecretBytes {
    /// Nil when there is no secret.
    borrowing func borrowedCheck(_ check: (UnsafeRawBufferPointer) -> Bool) -> Bool? {
        switch self {
        case .none: nil
        case .some(let bytes): bytes.withUnsafeBytes(check)
        }
    }
}

import VPNCore

public enum OpenVPNConfigurationError: Error, Equatable {
    case serverAddress, certificate, key, serverName, fingerprint, cipherNotAllowed, timing, packetSize, tooLarge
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
            try append("<cert>\n\(pem(certificate, labels: certificateLabels))</cert>", to: &output)
        }
        if let key = start.clientKey.borrowedCheck({ isPEM($0, labels: privateKeyLabels) }) {
            guard key, start.clientCertificate != nil else { throw OpenVPNConfigurationError.key }
            try appendBlock("key", start.clientKey, to: &output)
        }
        switch start.controlKeyKind {
        case nil:
            guard start.controlKey == nil else { throw OpenVPNConfigurationError.key }
        case .tlsAuth(let direction):
            try appendControlKey("tls-auth", labels: staticKeyLabels, start, to: &output)
            if let direction {
                guard direction <= 1 else { throw OpenVPNConfigurationError.key }
                try append("key-direction \(direction)", to: &output)
            }
        case .tlsCrypt:
            try appendControlKey("tls-crypt", labels: staticKeyLabels, start, to: &output)
        case .tlsCryptV2:
            try appendControlKey("tls-crypt-v2", labels: cryptV2Labels, start, to: &output)
        }
        return output.finish()
    }

    // MARK: Options without a secret

    static func publicLines(_ start: borrowing OpenVPNStart) throws -> [String] {
        guard start.address.family == .ipv4, start.port != 0 else { throw OpenVPNConfigurationError.serverAddress }
        guard start.allowsCBC || !start.cipher.isCBC else { throw OpenVPNConfigurationError.cipherNotAllowed }
        var lines = [
            "client", "dev tun", "nobind",
            "remote \(start.address.rawValue) \(start.port) \(start.transport.rawValue)",
            "cipher \(start.cipher.rawValue)",
            "auth \(start.digest.rawValue)",
            "tls-version-min 1.2",
        ]
        lines += try trustLines(start.trust)
        if start.username != nil { lines.append("auth-user-pass") }
        if start.forgetsPassword { lines.append("auth-nocache") }
        if let compression = start.compression { lines.append(compression.rawValue) }
        lines += try timingLines(start.timing)
        if let mtu = start.tunnelMTU {
            guard EngineNetworkMetadata.mtuRange.contains(mtu) else { throw OpenVPNConfigurationError.packetSize }
            lines.append("tun-mtu \(mtu)")
        }
        if let mssfix = start.mssfix {
            guard mssfix == 0 || (576...9_000).contains(mssfix) else { throw OpenVPNConfigurationError.packetSize }
            lines.append("mssfix \(mssfix)")
        }
        lines += start.routes.map { routeLine($0, target: "vpn_gateway") }
        lines += start.excludedRoutes.map { routeLine($0, target: "net_gateway") }
        lines += start.dnsServers.map { "dhcp-option \($0.family == .ipv4 ? "DNS" : "DNS6") \($0.rawValue)" }
        lines += start.dnsDomains.map { "dhcp-option DOMAIN-SEARCH \($0.rawValue)" }
        return lines + pushLimits(allowsCBC: start.allowsCBC, allowsCompression: start.compression != nil)
    }

    /// What the server may push. The first rule that fits decides, and the last
    /// word of a rule also fits longer words. The library takes over a pushed
    /// cipher, digest and compression before it reports anything, so this is
    /// the only place that can refuse them in time.
    static func pushLimits(allowsCBC: Bool, allowsCompression: Bool) -> [String] {
        var lines = OpenVPNStart.Cipher.allCases
            .filter { allowsCBC || !$0.isCBC }
            .map { "pull-filter accept \"cipher \($0.rawValue)\"" }
        lines.append("pull-filter reject \"cipher\"")
        lines += OpenVPNStart.Digest.allCases.map { "pull-filter accept \"auth \($0.rawValue)\"" }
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

    private static func trustLines(_ trust: OpenVPNStart.ServerTrust) throws -> [String] {
        switch trust {
        case .authority(let authority, let mark, let name):
            var lines = ["<ca>\n\(try pem(authority, labels: certificateLabels))</ca>", mark.rawValue]
            switch name {
            case nil: break
            case .subject(let value): lines.append("verify-x509-name \"\(try quoted(value))\" subject")
            case .name(let value): lines.append("verify-x509-name \"\(try quoted(value))\" name")
            case .namePrefix(let value): lines.append("verify-x509-name \"\(try quoted(value))\" name-prefix")
            }
            return lines
        case .fingerprints(let values):
            guard (1...8).contains(values.count) else { throw OpenVPNConfigurationError.fingerprint }
            return try values.map { value in
                let pairs = value.split(separator: ":", omittingEmptySubsequences: false)
                guard pairs.count == 32, pairs.allSatisfy({ $0.utf8.count == 2 && $0.utf8.allSatisfy(isHex) }) else {
                    throw OpenVPNConfigurationError.fingerprint
                }
                return "peer-fingerprint \(value)"
            }
        }
    }

    private static func timingLines(_ timing: OpenVPNStart.Timing) throws -> [String] {
        try [("ping", timing.ping), ("ping-restart", timing.pingRestart), ("reneg-sec", timing.renegotiate)]
            .compactMap { name, value in
                guard let value else { return nil }
                guard value <= 604_800 else { throw OpenVPNConfigurationError.timing }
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
        guard (1...256).contains(value.utf8.count),
              !value.unicodeScalars.contains(where: {
                  $0 == "\"" || $0 == "\\" || $0.value < 0x20 || (0x7F...0x9F).contains($0.value)
                      || $0.value == 0x2028 || $0.value == 0x2029
              })
        else { throw OpenVPNConfigurationError.serverName }
        return value
    }

    // MARK: Certificates and keys

    private static let certificateLabels = ["CERTIFICATE"]
    private static let privateKeyLabels = ["PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"]
    private static let staticKeyLabels = ["OpenVPN Static key V1"]
    private static let cryptV2Labels = ["OpenVPN tls-crypt-v2 client key"]

    private static func pem(_ text: String, labels: [String]) throws -> String {
        var text = text
        guard text.withUTF8({ isPEM(UnsafeRawBufferPointer($0), labels: labels) }) else {
            throw OpenVPNConfigurationError.certificate
        }
        return text
    }

    /// One or more blocks with one of these labels and nothing beside them:
    /// lines of base64 or hex digits, each ended by a newline. A block with
    /// header lines, as old encrypted keys have, is refused; the import turns
    /// such a key into the current form.
    static func isPEM(_ bytes: UnsafeRawBufferPointer, labels: [String]) -> Bool {
        guard bytes.last == UInt8(ascii: "\n") else { return false }
        var open: String?
        var bodyLines = 0
        var blocks = 0
        var start = bytes.startIndex
        while start < bytes.endIndex {
            let end = bytes[start...].firstIndex(of: UInt8(ascii: "\n")) ?? bytes.endIndex
            let line = bytes[start..<end]
            start = end + 1
            guard !line.isEmpty, line.count <= 76 else { return false }
            if let label = open {
                if line.elementsEqual("-----END \(label)-----".utf8) {
                    guard bodyLines > 0 else { return false }
                    open = nil
                    blocks += 1
                } else {
                    guard line.allSatisfy(isBase64) else { return false }
                    bodyLines += 1
                }
            } else {
                guard let label = labels.first(where: { line.elementsEqual("-----BEGIN \($0)-----".utf8) }) else { return false }
                open = label
                bodyLines = 0
            }
        }
        return open == nil && blocks > 0
    }

    private static func isBase64(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "+"), UInt8(ascii: "/"), UInt8(ascii: "="): true
        default: false
        }
    }

    private static func isHex(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "a")...UInt8(ascii: "f"),
             UInt8(ascii: "A")...UInt8(ascii: "F"): true
        default: false
        }
    }

    // MARK: Output

    private static func appendControlKey(
        _ name: String, labels: [String], _ start: borrowing OpenVPNStart, to output: inout SecretBytesBuilder
    ) throws {
        guard start.controlKey.borrowedCheck({ isPEM($0, labels: labels) }) == true else {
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

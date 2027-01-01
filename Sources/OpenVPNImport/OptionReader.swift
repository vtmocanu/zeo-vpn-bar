import VPNCore

/// Turns the options of a file into settings. Every option has one case here,
/// matched by its exact name; anything else refuses the file.
struct OptionReader {
    /// The parts that a file can hold itself or name as another file.
    enum Part: String, CaseIterable {
        case ca, cert, key, pkcs12, tlsAuth = "tls-auth", tlsCrypt = "tls-crypt", tlsCryptV2 = "tls-crypt-v2"
    }

    struct PartSource {
        let line: Int
        /// The place inside the file, or nil when it names another file.
        let block: Range<Int>?
        /// Untrusted: the last part of the path that the file names.
        let fileName: String?
    }

    /// Can start programs, open paths or change the Mac, or needs something
    /// that Zeo does not have. Also refused behind "setenv opt".
    static let neverAllowed: Set = [
        "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "auth-user-pass-verify", "client-connect",
        "client-disconnect", "learn-address", "script-security", "plugin", "setenv", "setenv-safe", "config", "cd", "chroot",
        "daemon", "log", "log-append", "status", "writepid", "management", "management-client",
        "management-client-auth", "management-client-group", "management-client-user", "management-external-cert",
        "management-external-key", "management-forget-disconnect", "management-hold", "management-log-cache",
        "management-query-passwords", "management-query-proxy", "management-query-remote", "management-signal",
        "management-up-down", "dev-node", "engine", "providers", "iproute",
        "http-proxy", "http-proxy-option", "http-proxy-override", "http-proxy-retry", "http-proxy-timeout",
        "http-proxy-user-pass", "socks-proxy", "secret", "fragment", "tls-export-cert", "tmp-dir", "askpass", "capath",
    ]
    static let notNeeded: Set = [
        "nobind", "persist-key", "persist-tun", "resolv-retry", "verb", "mute", "disable-dco", "explicit-exit-notify", "user",
        "group", "connect-retry", "connect-timeout", "replay-window", "float",
    ]
    static let strictChecks: Set = [
        "crl-verify", "verify-hash", "tls-cert-profile", "tls-cipher", "tls-ciphersuites", "tls-groups", "ecdh-curve",
        "remote-cert-ku", "tls-remote",
    ]
    static let notApplied: Set = ["redirect-gateway", "block-outside-dns", "register-dns"]
    /// May be there more than once with different values.
    private static let repeatable: Set = ["remote", "route", "route-ipv6", "dhcp-option", "peer-fingerprint", "setenv"]
    static let defaultPort = 1_194

    private struct ServerLine {
        let line: Int
        let connection: Int?
        let host: String
        let port: Int?
        let transport: OpenVPN.Transport?
    }

    private(set) var parts: [Part: PartSource] = [:]
    private(set) var refusals: [OpenVPNRefusal] = []
    private(set) var notes: [OpenVPNSettings.Note] = []
    private var seen: [String: [String]] = [:]

    private var serverLines: [ServerLine] = []
    private var ports: [Int?: Int] = [:]
    private var transports: [Int?: OpenVPN.Transport] = [:]
    private var isClient = false, isTLSClient = false, pulls = false, hasDevice = false
    private var mark: OpenVPN.ServerMark?
    private var nameCheck: OpenVPN.NameCheck?
    private var fingerprints: [String] = []
    private var firstFingerprintLine: Int?
    private var cipher: OpenVPN.Cipher?
    private var cipherList: [OpenVPN.Cipher]?
    private var fallbackCipher: OpenVPN.Cipher?
    private var tlsAuthDirection: UInt8?, keyDirection: UInt8?
    /// Filled in as the options are read; servers and trust come at the end.
    private var draft = OpenVPNSettings(servers: [], trust: .fingerprints([], mark: nil))

    init(_ lines: ConfigurationLines, in bytes: UnsafeRawBufferPointer) {
        refusals = lines.refusals
        for item in lines.items {
            do { try read(item, in: bytes) } catch {
                refusals.append(OpenVPNRefusal(error, option: item.name, line: item.line))
            }
        }
        for index in 0..<lines.connections where !serverLines.contains(where: { $0.connection == index }) {
            refusals.append(OpenVPNRefusal(.missing, option: "remote"))
        }
    }

    // MARK: One option

    private mutating func read(_ item: ConfigurationItem, in bytes: UnsafeRawBufferPointer) throws(OpenVPNRefusal.Reason) {
        let name = item.name
        let arguments = Array(item.arguments)
        if let block = item.block { return try readBlock(item, block, in: bytes) }

        if item.connection != nil, !["remote", "port", "proto"].contains(name), !Self.notNeeded.contains(name) {
            throw .notInsideConnection
        }
        if !Self.repeatable.contains(name), !Self.notNeeded.contains(name), !Self.neverAllowed.contains(name) {
            let key = "\(item.connection.map(String.init) ?? "") \(name)"
            if let earlier = seen[key] {
                guard earlier == arguments else { throw .repeated }
                return
            }
            seen[key] = arguments
        }

        if name == "setenv", arguments.first == "opt", arguments.count >= 2 {
            let inner = ConfigurationItem(line: item.line, words: Array(arguments.dropFirst()), connection: item.connection)
            do { try read(inner, in: bytes) } catch .unknownOption { note(.unknownLeftOut(line: item.line)) }
            return
        }
        if Self.neverAllowed.contains(name) || name.hasPrefix("management-") || name.hasPrefix("http-proxy-") { throw .notAllowed }
        if Self.strictChecks.contains(name) { throw .checkNotSupported }
        if Self.notNeeded.contains(name) { return note(.notNeeded(name)) }
        if Self.notApplied.contains(name) { return note(.notApplied(name)) }
        try readUsed(name, arguments, item)
    }

    private mutating func readUsed(
        _ name: String, _ arguments: [String], _ item: ConfigurationItem
    ) throws(OpenVPNRefusal.Reason) {
        func count(_ allowed: ClosedRange<Int>) throws(OpenVPNRefusal.Reason) {
            guard allowed.contains(arguments.count) else { throw .wrongArguments }
        }
        func number<Value: FixedWidthInteger>(_ index: Int, _ range: ClosedRange<Value>) throws(OpenVPNRefusal.Reason) -> Value {
            guard let value = Value(arguments[index]), range.contains(value) else { throw .unsupportedValue }
            return value
        }
        switch name {
        case "client": try count(0...0); isClient = true
        case "tls-client": try count(0...0); isTLSClient = true
        case "pull": try count(0...0); pulls = true
        case "dev":
            try count(1...1)
            guard arguments[0].hasPrefix("tun"), arguments[0].dropFirst(3).utf8.allSatisfy({ (48...57).contains($0) }) else {
                throw .unsupportedValue
            }
            hasDevice = true

        // Servers
        case "remote":
            try count(1...3)
            guard !arguments[0].contains(":") else { throw .ipv6Server }
            serverLines.append(ServerLine(
                line: item.line, connection: item.connection, host: arguments[0],
                port: arguments.count > 1 ? try number(1, 1...65_535) : nil,
                transport: arguments.count > 2 ? try Self.transport(arguments[2]) : nil))
        case "port": try count(1...1); ports[item.connection] = try number(0, 1...65_535)
        case "proto": try count(1...1); transports[item.connection] = try Self.transport(arguments[0])
        case "remote-random": try count(0...0); draft.shufflesServers = true

        // Encryption
        case "cipher": try count(1...1); cipher = try Self.cipher(arguments[0])
        case "data-ciphers", "ncp-ciphers":
            try count(1...1)
            guard cipherList == nil else { throw .repeated }
            let list = try Self.cipherList(arguments[0])
            cipherList = list.found
            if list.leavesOut { note(.notApplied("data-ciphers")) }
        case "data-ciphers-fallback": try count(1...1); fallbackCipher = try Self.cipher(arguments[0])
        case "auth":
            try count(1...1)
            guard let digest = OpenVPN.Digest(rawValue: arguments[0].uppercased()) else { throw .weakDigest }
            draft.digest = digest
        case "tls-version-min":
            try count(1...2)
            guard ["1.0", "1.1", "1.2", "1.3"].contains(arguments[0]), arguments.count == 1 || arguments[1] == "or-highest" else {
                throw .unsupportedValue
            }
            draft.requiresTLS13 = arguments[0] == "1.3"
            // Zeo's own minimum is 1.2.
            if ["1.0", "1.1"].contains(arguments[0]) { note(.notApplied(name)) }
        case "key-direction": try count(1...1); keyDirection = try number(0, 0...1)
        case "comp-lzo":
            try count(0...1)
            draft.compression = switch arguments.first {
            case nil, "yes", "adaptive": .lzo
            case "no": .lzoFrameOnly
            default: throw .unsupportedValue
            }
        case "compress":
            try count(0...1)
            draft.compression = switch arguments.first {
            case nil, "stub": .frameOnly
            case "stub-v2": .stubV2
            case "lzo": .newLZO
            case "lz4": .lz4
            case "lz4-v2": .lz4v2
            default: throw .unsupportedValue
            }

        // Who the server is
        case "remote-cert-tls", "ns-cert-type":
            try count(1...1)
            guard arguments[0] == "server" else { throw .unsupportedValue }
            demand(name == "remote-cert-tls" ? .extendedKeyUsage : .netscape)
        case "remote-cert-eku":
            try count(1...1)
            guard ["TLS Web Server Authentication", "serverAuth", "1.3.6.1.5.5.7.3.1"].contains(arguments[0]) else {
                throw .unsupportedValue
            }
            demand(.extendedKeyUsage)
        case "verify-x509-name":
            try count(1...2)
            guard OpenVPN.NameCheck.isAllowed(arguments[0]) else { throw .unsupportedValue }
            nameCheck = switch arguments.count == 2 ? arguments[1] : "subject" {
            case "subject": .subject(arguments[0])
            case "name": .name(arguments[0])
            case "name-prefix": .namePrefix(arguments[0])
            default: throw .unsupportedValue
            }
        case "peer-fingerprint":
            try count(1...1)
            try addFingerprint(arguments[0], line: item.line)

        // Sign-in
        case "auth-user-pass":
            try count(0...1)
            draft.asksForPassword = true
            if !arguments.isEmpty { note(.passwordFileIgnored) }
        case "auth-nocache": try count(0...0); draft.forgetsPassword = true
        case "static-challenge":
            try count(2...3)
            guard ["0", "1"].contains(arguments[1]), arguments.count == 2 || arguments[2] == "scrv1",
                  (1...OpenVPNSettings.Challenge.maximumBytes).contains(arguments[0].utf8.count) else { throw .unsupportedValue }
            draft.challenge = .init(question: arguments[0], showsAnswer: arguments[1] == "1")

        // Times and sizes
        case "keepalive":
            try count(2...2)
            draft.timing.ping = try number(0, OpenVPN.Timing.pingRange)
            draft.timing.pingRestart = try number(1, 1...86_400)
        case "ping": try count(1...1); draft.timing.ping = try number(0, OpenVPN.Timing.pingRange)
        case "ping-restart": try count(1...1); draft.timing.pingRestart = try number(0, OpenVPN.Timing.pingRestartRange)
        case "reneg-sec": try count(1...1); draft.timing.renegotiate = try number(0, OpenVPN.Timing.renegotiateRange)
        case "tun-mtu": try count(1...1); draft.tunnelMTU = try number(0, EngineNetworkMetadata.mtuRange)
        case "mssfix":
            try count(0...2)
            guard !arguments.isEmpty else { return }
            let measure = arguments.count == 2 ? OpenVPN.SegmentLimit.Measure(rawValue: arguments[1]) : .packet
            guard let measure, let limit = OpenVPN.SegmentLimit(size: try number(0, 0...9_000), measure: measure) else {
                throw .unsupportedValue
            }
            draft.mssfix = limit

        // Networks
        case "route": try readRoute(arguments)
        case "route-ipv6":
            try count(1...3)
            guard let prefix = IPPrefix(rawValue: arguments[0]), prefix.address.family == .ipv6 else { throw .unsupportedValue }
            try addRoute(prefix, gateway: arguments.count > 1 ? arguments[1] : nil)
        case "dhcp-option": try readDHCPOption(arguments)

        default:
            guard let part = Part(rawValue: name) else { throw .unknownOption }
            try count(part == .tlsAuth ? 1...2 : 1...1)
            if arguments.count == 2 { tlsAuthDirection = try number(1, 0...1) }
            try add(part, PartSource(line: item.line, block: nil, fileName: Self.fileName(arguments[0])))
        }
    }

    // MARK: Embedded blocks

    private mutating func readBlock(
        _ item: ConfigurationItem, _ block: Range<Int>, in bytes: UnsafeRawBufferPointer
    ) throws(OpenVPNRefusal.Reason) {
        guard item.connection == nil else { throw .notInsideConnection }
        switch item.name {
        case "auth-user-pass":
            // Its content is not read, so nothing of it can be shown or kept.
            draft.asksForPassword = true
            note(.passwordFileIgnored)
        case "peer-fingerprint":
            guard block.count <= 2_048 else { throw .unsupportedValue }
            for line in bytes[block].split(whereSeparator: { [0x0A, 0x0D, 0x20, 0x09].contains($0) }) {
                try addFingerprint(String(decoding: line, as: UTF8.self), line: item.line)
            }
        case "pkcs12": throw .onlyAsFile
        default:
            guard let part = Part(rawValue: item.name) else {
                throw Self.neverAllowed.contains(item.name) ? .notAllowed : .unknownOption
            }
            try add(part, PartSource(line: item.line, block: block, fileName: nil))
        }
    }

    private mutating func add(_ part: Part, _ source: PartSource) throws(OpenVPNRefusal.Reason) {
        guard parts[part] == nil else { throw .repeated }
        parts[part] = source
    }

    private mutating func addFingerprint(_ text: String, line: Int) throws(OpenVPNRefusal.Reason) {
        let pairs = text.split(separator: ":", omittingEmptySubsequences: false)
        guard pairs.count == 32, pairs.allSatisfy({ $0.utf8.count == 2 && $0.utf8.allSatisfy(PEMText.isHexDigit) }) else {
            throw .unsupportedValue
        }
        let value = text.uppercased()
        guard !fingerprints.contains(value) else { return }
        guard fingerprints.count < 8 else { throw .tooManyCertificates }
        fingerprints.append(value)
        firstFingerprintLine = firstFingerprintLine ?? line
    }

    // MARK: Networks

    /// route network [mask] [gateway] [metric]
    private mutating func readRoute(_ arguments: [String]) throws(OpenVPNRefusal.Reason) {
        guard (1...4).contains(arguments.count) else { throw .wrongArguments }
        let mask = arguments.count > 1 && arguments[1] != "default" ? arguments[1] : "255.255.255.255"
        guard let network = IPAddressLiteral(rawValue: arguments[0]), network.family == .ipv4,
              let length = Self.maskLength(mask) else { throw .unsupportedValue }
        guard let prefix = IPPrefix(rawValue: "\(arguments[0])/\(length)") else { throw .unsupportedValue }
        try addRoute(prefix, gateway: arguments.count > 2 ? arguments[2] : nil)
    }

    private mutating func addRoute(_ prefix: IPPrefix, gateway: String?) throws(OpenVPNRefusal.Reason) {
        let isExcluded: Bool
        switch gateway {
        case nil, "default", "vpn_gateway": isExcluded = false
        case "net_gateway": isExcluded = true
        default: throw .unsupportedValue
        }
        // As in the runner: a route to most of the internet is the wish for all
        // traffic, and the helper takes none that wide.
        guard OpenVPNSettings.isAllowedRoute(prefix) else {
            return note(.notApplied(isExcluded ? "net_gateway" : "route"))
        }
        let known = isExcluded ? draft.excludedRoutes : draft.routes
        guard !known.contains(prefix) else { return }
        guard draft.routes.count + draft.excludedRoutes.count < OpenVPNSettings.maximumRoutes else { throw .tooManyRoutes }
        if isExcluded { draft.excludedRoutes.append(prefix) } else { draft.routes.append(prefix) }
    }

    private mutating func readDHCPOption(_ arguments: [String]) throws(OpenVPNRefusal.Reason) {
        guard arguments.count == 2 else { throw .wrongArguments }
        switch arguments[0] {
        case "DNS":
            guard let server = IPAddressLiteral(rawValue: arguments[1]) else { throw .unsupportedValue }
            guard !draft.dnsServers.contains(server) else { return }
            guard draft.dnsServers.count < EngineNetworkMetadata.maximumDNSServers else { throw .unsupportedValue }
            draft.dnsServers.append(server)
        case "DOMAIN", "DOMAIN-SEARCH":
            guard let domain = DNSDomain(rawValue: arguments[1].lowercased()) else { throw .unsupportedValue }
            guard !draft.dnsDomains.contains(domain) else { return }
            guard draft.dnsDomains.count < EngineNetworkMetadata.maximumSplitDNSDomains else { throw .unsupportedValue }
            draft.dnsDomains.append(domain)
        default: throw .unsupportedValue
        }
    }

    // MARK: Values

    private static func transport(_ text: String) throws(OpenVPNRefusal.Reason) -> OpenVPN.Transport {
        switch text {
        case "udp", "udp4": return .udp
        case "tcp", "tcp4", "tcp-client", "tcp4-client": return .tcp
        case "udp6", "tcp6", "tcp6-client": throw .ipv6Server
        default: throw .unsupportedValue
        }
    }

    private static func cipher(_ text: String) throws(OpenVPNRefusal.Reason) -> OpenVPN.Cipher {
        guard let cipher = OpenVPN.Cipher(rawValue: text.uppercased()) else { throw .weakCipher }
        return cipher
    }

    /// Ciphers that Zeo does not use are left out of a list: the server picks
    /// one, and a list needs only one that both sides know. `leavesOut` says so,
    /// but not for a cipher with "?", which the file itself makes optional.
    private static func cipherList(_ text: String) throws(OpenVPNRefusal.Reason) -> (found: [OpenVPN.Cipher], leavesOut: Bool) {
        var found: [OpenVPN.Cipher] = [], leavesOut = false
        for name in text.uppercased().split(separator: ":") {
            if name == "DEFAULT" {
                found += [.aes256GCM, .aes128GCM, .chaCha20Poly1305]
            } else if let cipher = OpenVPN.Cipher(rawValue: String(name.first == "?" ? name.dropFirst() : name)) {
                found.append(cipher)
            } else if name.first != "?" {
                leavesOut = true
            }
        }
        guard !found.isEmpty else { throw .weakCipher }
        return (found, leavesOut)
    }

    static func maskLength(_ mask: String) -> UInt8? {
        guard let address = IPAddressLiteral(rawValue: mask), address.family == .ipv4 else { return nil }
        let bits = address.bytes.reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let length = (~bits).leadingZeroBitCount
        return bits == (length == 0 ? 0 : ~UInt32(0) << (32 - UInt32(length))) ? UInt8(length) : nil
    }

    private static func fileName(_ path: String) -> String {
        String(path.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last?.prefix(80) ?? "")
    }

    /// A file with both marks gets both checks.
    private mutating func demand(_ new: OpenVPN.ServerMark) {
        mark = mark == nil || mark == new ? new : .both
    }

    private mutating func note(_ note: OpenVPNSettings.Note) {
        if !notes.contains(note) { notes.append(note) }
    }

    // MARK: What belongs together

    /// The settings without the certificates, which are added later. Collects
    /// every fault instead of stopping at the first.
    mutating func finish() -> OpenVPNSettings {
        func refuse(_ reason: OpenVPNRefusal.Reason, _ option: String? = nil, _ line: Int? = nil) {
            refusals.append(OpenVPNRefusal(reason, option: option, line: line))
        }
        if !isClient, !(isTLSClient && pulls) { refuse(.missing, "client") }
        if !hasDevice { refuse(.missing, "dev") }

        draft.servers = servers()
        if draft.servers.isEmpty, serverLines.isEmpty { refuse(.missing, "remote") }

        if fingerprints.isEmpty {
            // The authority can be in the PKCS#12 file.
            if parts[.ca] == nil, parts[.pkcs12] == nil { refuse(.missing, "ca") }
            if mark == nil { note(.serverMarkDemanded) }
            draft.trust = .authority("", mark: mark ?? .extendedKeyUsage, name: nameCheck)
        } else {
            if let ca = parts[.ca] { refuse(.authorityAndFingerprint, "ca", ca.line) }
            // The library checks the fingerprint instead of the name.
            if nameCheck != nil { refuse(.authorityAndFingerprint, "verify-x509-name") }
            draft.trust = .fingerprints(fingerprints, mark: mark)
        }

        if let key = parts[.key], parts[.cert] == nil { refuse(.missing, "cert", key.line) }
        if let certificate = parts[.cert], parts[.key] == nil { refuse(.missing, "key", certificate.line) }
        if let both = parts[.pkcs12], parts[.cert] != nil || parts[.key] != nil { refuse(.certificateTwice, "pkcs12", both.line) }
        if parts[.cert] == nil, parts[.key] == nil, parts[.pkcs12] == nil, !draft.asksForPassword { refuse(.noSignIn) }
        if draft.challenge != nil, !draft.asksForPassword { refuse(.missing, "auth-user-pass") }

        let control = [Part.tlsAuth, .tlsCrypt, .tlsCryptV2].filter { parts[$0] != nil }
        if control.count > 1, let second = parts[control[1]] { refuse(.repeated, control[1].rawValue, second.line) }
        switch control.first {
        case .tlsAuth: draft.controlKeyKind = .tlsAuth(direction: tlsAuthDirection ?? keyDirection)
        case .tlsCrypt: draft.controlKeyKind = .tlsCrypt
        case .tlsCryptV2: draft.controlKeyKind = .tlsCryptV2
        default: break
        }

        chooseCipher()
        draft.notes = notes
        return draft
    }

    private mutating func servers() -> [OpenVPNSettings.Server] {
        let hasConnections = serverLines.contains { $0.connection != nil }
        var servers: [OpenVPNSettings.Server] = []
        for line in serverLines {
            if hasConnections, line.connection == nil {
                refusals.append(OpenVPNRefusal(.serversTwice, option: "remote", line: line.line))
                continue
            }
            let port = line.port ?? ports[line.connection] ?? ports[nil] ?? Self.defaultPort
            let transport = line.transport ?? transports[line.connection] ?? transports[nil] ?? .udp
            guard let endpoint = try? VPNEndpoint(host: line.host, port: port) else {
                refusals.append(OpenVPNRefusal(.unsupportedValue, option: "remote", line: line.line))
                continue
            }
            let server = OpenVPNSettings.Server(endpoint: endpoint, transport: transport)
            if !servers.contains(server) { servers.append(server) }
        }
        if servers.count > OpenVPNSettings.maximumServers { refusals.append(OpenVPNRefusal(.tooManyServers, option: "remote")) }
        return servers
    }

    /// The library offers its own newer ciphers. The setting matters for a
    /// server that does not negotiate, and AES-CBC only if the file needs it.
    private mutating func chooseCipher() {
        let list = cipherList ?? cipher.map { [$0] } ?? []
        let newer = list.first { !$0.isCBC }
        if let fallbackCipher {
            draft.cipher = fallbackCipher
            draft.cbc = !fallbackCipher.isCBC ? .never : newer != nil || list.isEmpty ? .fallback : .required
        } else if let newer {
            // Clients that negotiate still use an old `cipher` with a server
            // that does not. A list alone says nothing about such a server.
            if let cipher, cipher.isCBC { (draft.cipher, draft.cbc) = (cipher, .fallback) } else if cipher != nil { draft.cipher = newer }
        } else if let old = list.first {
            draft.cipher = old
            draft.cbc = .required
        }
    }
}

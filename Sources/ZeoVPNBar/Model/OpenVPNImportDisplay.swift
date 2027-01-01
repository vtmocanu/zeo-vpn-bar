import Foundation
import OpenVPNImport
import ProfileStore
import VPNCore

/// What the import window says about a file that can be saved.
struct OpenVPNImportDisplay: Equatable, Sendable {
    let servers: [String]
    let signIn: [String]
    /// Nil without a certificate of the user.
    let certificate: String?
    let certificateWarns: Bool
    /// Before the user saves: this is what they accept with it.
    let warnings: [String]
    let dnsServers: [String]
    /// Networks and names that the file sends through the VPN. The server can
    /// name more when it is connected.
    let throughVPN: [String]
    let notApplied: [String]
    let notNeeded: [String]

    init(_ settings: OpenVPNSettings, certificate details: ClientIdentityDetails?, needsPassphrase: Bool, now: Date, calendar: Calendar) {
        servers = Self.servers(settings)
        var signIn: [String] = []
        if settings.asksForPassword { signIn.append("Username and password") }
        if let challenge = settings.challenge { signIn.append("A code: " + Self.fromFile(challenge.question)) }
        if settings.clientCertificate != nil {
            signIn.append(needsPassphrase ? "Client certificate, with a passphrase for its key" : "Client certificate")
        }
        self.signIn = signIn

        if settings.clientCertificate == nil {
            (certificate, certificateWarns) = (nil, false)
        } else {
            let expiry = ClientIdentityExpiry(details, now: now, calendar: calendar)
            let name = details?.name.map(Self.fromFile) ?? "Client certificate"
            certificate = name + ". " + (expiry.text(in: calendar.timeZone) ?? CertificateCardDisplay.noExpiry) + "."
            certificateWarns = expiry.warns
        }

        throughVPN = settings.routes.map { "Network " + $0.rawValue }
            + settings.excludedRoutes.map { "Except network " + $0.rawValue }
            + settings.dnsDomains.map { "Names under " + $0.rawValue }
        dnsServers = settings.dnsServers.map(\.rawValue)

        var warnings = Self.oldSettings(settings).map { [$0] } ?? []
        if settings.notes.contains(.serverMarkDemanded) {
            warnings.append("The file does not say how to tell the server from another client. Zeo accepts only a certificate that is marked as a server's.")
        }
        for case .authorityFromPKCS12(let names) in settings.notes {
            warnings.append("The OpenVPN file does not say which authority vouches for the server. Zeo then accepts servers with a certificate from these, found in your PKCS#12 file: "
                + names.map(Self.fromFile).joined(separator: ", ") + ".")
        }
        self.warnings = warnings

        var notApplied: [String] = []
        var notNeeded: [String] = []
        for note in settings.notes {
            switch note {
            case .notNeeded(let option): notNeeded.append(option)
            case .notApplied("redirect-gateway"), .notApplied("route"):
                notApplied.append("All traffic through the VPN. Zeo sends only the VPN's own networks through it.")
            case .notApplied("net_gateway"):
                notApplied.append("A very large network that should stay outside the VPN. Zeo sends only the VPN's own networks through it.")
            case .notApplied("data-ciphers"):
                notApplied.append("Some of the file's ciphers, which Zeo does not support. For modern ciphers, Zeo offers the server its own list.")
            case .notApplied("tls-version-min"):
                notApplied.append("The file's lowest TLS version, which is older than 1.2. Zeo connects only with TLS 1.2 or newer.")
            case .notApplied(let option): notApplied.append(option)
            case .unknownLeftOut(let line): notApplied.append("Line \(line): an optional setting that Zeo does not know")
            case .passwordFileIgnored: notApplied.append("The username and password in the file. Zeo asks for them.")
            case .serverMarkDemanded, .authorityFromPKCS12: break
            }
        }
        self.notApplied = notApplied.reduce(into: []) { if !$0.contains($1) { $0.append($1) } }
        self.notNeeded = notNeeded
    }

    /// Text that the file or a certificate chose, safe to show and not too long.
    static func fromFile(_ text: String) -> String { GatewayDisplayText(text, maximumCharacters: 160).value }

    static func servers(_ settings: OpenVPNSettings) -> [String] {
        settings.servers.map { "\($0.endpoint.host), port \($0.endpoint.port), \($0.transport == .udp ? "UDP" : "TCP")" }
    }

    /// Nil when nothing in the profile is old.
    static func oldSettings(_ settings: OpenVPNSettings) -> String? {
        var old: [String] = []
        switch settings.cbc {
        case .never: break
        case .fallback: old.append("AES-CBC if the server cannot negotiate")
        // Otherwise it is used only when the server chooses it.
        case .required: old.append(settings.cipher?.isCBC == true ? "AES-CBC without negotiation" : "AES-CBC")
        }
        if settings.compression?.needsConsent == true { old.append("compression") }
        guard !old.isEmpty else { return nil }
        return "This server uses old settings: " + old.joined(separator: ", ") + ". Ask its administrator to update it."
    }

    // MARK: Refusals

    static func text(_ refusal: OpenVPNRefusal) -> String {
        let place = switch (refusal.line, refusal.option) {
        case (let line?, let option?): "Line \(line), \(option): "
        case (let line?, nil): "Line \(line): "
        case (nil, let option?): "\(option): "
        case (nil, nil): ""
        }
        let reason = text(refusal.reason)
        return place.isEmpty ? reason.prefix(1).uppercased() + reason.dropFirst() : place + reason
    }

    static func text(_ reason: OpenVPNRefusal.Reason) -> String {
        switch reason {
        case .fileTooLarge: "the file is larger than 64 KB."
        case .tooManyLines: "the file has more than 2,000 lines."
        case .lineTooLong: "the line is too long."
        case .notText: "this is not a text that Zeo can read."
        case .tooManyServers: "more than 16 servers."
        case .tooManyRoutes: "more than 64 networks."
        case .tooManyCertificates: "too many certificates."
        case .certificatesTooLarge: "the certificates and keys are too large."
        case .notAllowed: "Zeo does not allow this option, because it could start a program or change this Mac."
        case .unknownOption: "Zeo does not know this setting."
        case .checkNotSupported: "Zeo cannot make this security check, so it does not connect without it."
        case .wrongArguments: "the number of values is wrong."
        case .unsupportedValue: "Zeo does not support this value."
        case .brokenQuotes: "a quotation mark or a backslash is not complete."
        case .unclosedBlock: "the block has no end."
        case .notInsideConnection: "Zeo does not support this setting inside a connection block."
        case .keyOutsideBlock: "a certificate or key begins here without its tag. Is this the right file?"
        case .repeated: "the option is there twice, with different values."
        case .weakCipher: "this encryption is broken or missing. Ask the administrator for a modern cipher."
        case .weakDigest: "this message check is broken or missing. Ask the administrator for SHA256."
        case .certificateKeyTooShort: "the certificate's key is too short, under 2048 bits. Ask the administrator for a new certificate."
        case .certificateSignatureTooOld: "the certificate is signed in an old way (MD5 or SHA-1). Ask the administrator for a new certificate."
        case .ipv6Server: "Zeo does not reach a server over IPv6 yet."
        case .onlyAsFile: "Zeo can read this only from a file of its own, not inside this one."
        case .missing: "the file does not have this setting, and Zeo needs it."
        case .authorityAndFingerprint: "the file has a fingerprint and another check of the server. Zeo can use only one of them."
        case .certificateTwice: "the certificate or its key is also in another option."
        case .intermediateCertificates: "the file has more certificates that the server may need to recognise yours. Zeo cannot send them yet."
        case .serversTwice: "servers are listed inside and outside of connection blocks."
        case .noSignIn: "the file has neither a client certificate nor a sign-in with a username."
        case .invalidCertificate: "the certificate is damaged."
        case .invalidKey: "the key is damaged or of a kind that Zeo does not know."
        case .keyDoesNotMatch: "the key does not belong to the certificate."
        }
    }

    static func partName(_ option: String) -> String {
        switch option {
        case "ca": "Certificate of the authority"
        case "cert": "Your certificate"
        case "key": "Your private key"
        case "pkcs12": "Your certificate and key (PKCS#12)"
        default: "TLS key"
        }
    }
}

/// The public part of an imported OpenVPN profile. The private key and the TLS
/// key are not in it, and neither is any text of the file that is passed on.
public struct OpenVPNSettings: Equatable, Sendable {
    public static let maximumServers = 16
    public static let maximumRoutes = 64
    public static let maximumAuthorityCertificates = 8

    /// Wider ones could take most of the traffic without saying so.
    public static func isAllowedRoute(_ prefix: IPPrefix) -> Bool {
        prefix.length >= (prefix.address.family == .ipv4 ? 8 : 16)
    }

    public struct Server: Hashable, Sendable {
        public let endpoint: VPNEndpoint
        public let transport: OpenVPN.Transport

        public init(endpoint: VPNEndpoint, transport: OpenVPN.Transport) {
            self.endpoint = endpoint
            self.transport = transport
        }
    }

    /// When AES-CBC may be used. It is old, not broken, and never the choice
    /// of Zeo itself.
    public enum CBCUse: String, CaseIterable, Sendable {
        case never
        /// The file names it for a server that cannot negotiate.
        case fallback
        /// The file names no newer cipher.
        case required
    }

    /// A question that the file announces, for example for a one-time code.
    public struct Challenge: Equatable, Sendable {
        public static let maximumBytes = 256
        /// Untrusted text of the file. To be cleaned before it is shown.
        public let question: String
        public let showsAnswer: Bool

        public init(question: String, showsAnswer: Bool) {
            self.question = question
            self.showsAnswer = showsAnswer
        }

        /// The question as the label of a field. Nil when nothing readable is
        /// left of it.
        public var label: String? {
            var text = "", bytes = 0
            for character in question where !character.unicodeScalars.contains(where: isInvisibleOrBreaking) {
                bytes += character.utf8.count
                guard text.count < CredentialContract.maximumLabelCharacters, bytes <= CredentialContract.maximumLabelBytes else { break }
                text.append(character)
            }
            return text.allSatisfy(\.isWhitespace) ? nil : text
        }
    }

    /// What the user should know about a file that was accepted.
    public enum Note: Hashable, Sendable {
        /// An option that has no use here.
        case notNeeded(String)
        /// An option that Zeo does not carry out.
        case notApplied(String)
        /// An option marked "use it if you know it", which Zeo does not know.
        case unknownLeftOut(line: Int)
        /// The file does not say how to tell a server from a client.
        case serverMarkDemanded
        /// The file names no authority, so the other certificates of its
        /// PKCS#12 file decide which server is accepted. Their names are
        /// untrusted text.
        case authorityFromPKCS12([String])
        /// The file names a file with a user name and password. Not opened.
        case passwordFileIgnored
    }

    public var servers: [Server]
    /// The file asks for a random order.
    public var shufflesServers = false
    public var trust: OpenVPN.ServerTrust
    public var clientCertificate: String?
    public var controlKeyKind: OpenVPN.ControlKeyKind?
    public var asksForPassword = false
    /// The user's own entry. A name in the file is not taken over.
    public var username: VPNUsername?
    /// Password and code are not kept for a renewal of the keys.
    public var forgetsPassword = false
    public var challenge: Challenge?
    /// What to use with a server that names none. Nil when the file names none
    /// either: nobody can know then what such a server uses.
    public var cipher: OpenVPN.Cipher?
    public var cbc: CBCUse = .never
    public var digest: OpenVPN.Digest = .sha1
    public var requiresTLS13 = false
    public var compression: OpenVPN.Compression?
    public var timing = OpenVPN.Timing()
    public var tunnelMTU: UInt16?
    public var mssfix: OpenVPN.SegmentLimit?
    public var routes: [IPPrefix] = []
    public var excludedRoutes: [IPPrefix] = []
    public var dnsServers: [IPAddressLiteral] = []
    public var dnsDomains: [DNSDomain] = []
    public var notes: [Note] = []

    public init(servers: [Server], trust: OpenVPN.ServerTrust) {
        self.servers = servers
        self.trust = trust
    }

    /// The copy for the shared profile file: each host and port once, in
    /// order. That file knows no transport.
    public var endpoints: [VPNEndpoint] {
        var seen = Set<VPNEndpoint>()
        return servers.map(\.endpoint).filter { seen.insert($0).inserted }
    }
}

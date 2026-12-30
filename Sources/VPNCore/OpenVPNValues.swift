/// The values of an OpenVPN profile that the import and the runner share. Each
/// raw value is a fixed text of the configuration, never one from a file.
public enum OpenVPN {
    public enum Transport: String, CaseIterable, Sendable { case udp, tcp = "tcp-client" }

    public enum Cipher: String, CaseIterable, Sendable {
        case aes128GCM = "AES-128-GCM", aes192GCM = "AES-192-GCM", aes256GCM = "AES-256-GCM"
        case chaCha20Poly1305 = "CHACHA20-POLY1305"
        case aes128CBC = "AES-128-CBC", aes192CBC = "AES-192-CBC", aes256CBC = "AES-256-CBC"

        public var isCBC: Bool {
            switch self {
            case .aes128CBC, .aes192CBC, .aes256CBC: true
            case .aes128GCM, .aes192GCM, .aes256GCM, .chaCha20Poly1305: false
            }
        }
    }

    public enum Digest: String, CaseIterable, Sendable {
        case sha1 = "SHA1", sha224 = "SHA224", sha256 = "SHA256", sha384 = "SHA384", sha512 = "SHA512"
    }

    /// The line of the profile that asks for a compression frame.
    public enum Compression: String, CaseIterable, Sendable {
        case lzo = "comp-lzo", lzoFrameOnly = "comp-lzo no", frameOnly = "compress"
        case newLZO = "compress lzo", lz4 = "compress lz4", lz4v2 = "compress lz4-v2"
        /// An empty frame that every client accepts.
        case stubV2 = "compress stub-v2"

        /// The library takes the older frames, empty or not, only in the mode
        /// that also unpacks. That is the user's decision for each profile.
        public var needsConsent: Bool { self != .stubV2 }
    }

    /// How a server's certificate is told from a client's.
    public enum ServerMark: String, CaseIterable, Sendable {
        case extendedKeyUsage = "remote-cert-tls server", netscape = "ns-cert-type server"
    }

    public enum NameCheck: Equatable, Sendable {
        case subject(String), name(String), namePrefix(String)
    }

    public enum ServerTrust: Equatable, Sendable {
        case authority(String, mark: ServerMark, name: NameCheck?)
        /// SHA-256 fingerprints, each as 32 pairs of hex digits with colons.
        case fingerprints([String])
    }

    public enum ControlKeyKind: Equatable, Sendable {
        /// `direction` is nil, 0 or 1.
        case tlsAuth(direction: UInt8?), tlsCrypt, tlsCryptV2
    }

    public struct Timing: Equatable, Sendable {
        public var ping: UInt32?, pingRestart: UInt32?, renegotiate: UInt32?
        public init(ping: UInt32? = nil, pingRestart: UInt32? = nil, renegotiate: UInt32? = nil) {
            self.ping = ping
            self.pingRestart = pingRestart
            self.renegotiate = renegotiate
        }
    }
}

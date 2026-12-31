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
        /// The file asks for both marks.
        case both = "remote-cert-tls server\nns-cert-type server"
    }

    public enum NameCheck: Equatable, Sendable {
        case subject(String), name(String), namePrefix(String)

        /// A name that can stand between double quotes in one line.
        public static func isAllowed(_ text: String) -> Bool {
            (1...256).contains(text.utf8.count) && !text.unicodeScalars.contains {
                $0 == "\"" || $0 == "\\" || $0.value < 0x20 || (0x7F...0x9F).contains($0.value)
                    || $0.value == 0x2028 || $0.value == 0x2029
            }
        }
    }

    /// The largest TCP segment, and what its number counts.
    public struct SegmentLimit: Equatable, Sendable {
        public enum Measure: String, CaseIterable, Sendable {
            /// The packet with the headers of OpenVPN, without those around it.
            case packet = ""
            case withOuterHeaders = "mtu"
            case segmentOnly = "fixed"
        }

        public let size: UInt16
        public let measure: Measure

        /// 0 switches the limit off.
        public init?(size: UInt16, measure: Measure = .packet) {
            guard size == 0 || (576...9_000).contains(size) else { return nil }
            self.size = size
            self.measure = measure
        }
    }

    public enum ServerTrust: Equatable, Sendable {
        case authority(String, mark: ServerMark, name: NameCheck?)
        /// SHA-256 fingerprints, each as 32 pairs of hex digits with colons.
        /// The library checks the mark as well, if there is one.
        case fingerprints([String], mark: ServerMark?)
    }

    public enum ControlKeyKind: Equatable, Sendable {
        /// `direction` is nil, 0 or 1.
        case tlsAuth(direction: UInt8?), tlsCrypt, tlsCryptV2
    }

    public struct Timing: Equatable, Sendable {
        /// In seconds. 0 turns the last two off.
        public static let pingRange: ClosedRange<UInt32> = 1...3_600
        public static let pingRestartRange: ClosedRange<UInt32> = 0...86_400
        public static let renegotiateRange: ClosedRange<UInt32> = 0...604_800

        public var ping: UInt32?, pingRestart: UInt32?, renegotiate: UInt32?
        public init(ping: UInt32? = nil, pingRestart: UInt32? = nil, renegotiate: UInt32? = nil) {
            self.ping = ping
            self.pingRestart = pingRestart
            self.renegotiate = renegotiate
        }
    }
}

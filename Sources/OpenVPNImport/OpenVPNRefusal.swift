/// Why a file, or one line of it, was refused. It never holds text of the
/// file: only the line, and the option's name if it is a known one.
public struct OpenVPNRefusal: Error, Equatable, Sendable {
    public enum Reason: Error, Equatable, Sendable {
        // The file as a whole.
        case fileTooLarge, tooManyLines, lineTooLong, notText, tooManyServers, tooManyRoutes, tooManyCertificates
        case certificatesTooLarge
        // One line.
        /// Could start a program, open a path or change this Mac.
        case notAllowed
        case unknownOption
        /// A stricter check that Zeo does not have. Leaving it out would make
        /// the connection less safe than its author wanted.
        case checkNotSupported
        case wrongArguments, unsupportedValue, brokenQuotes
        case unclosedBlock, notInsideConnection
        /// A certificate or key without the tag around it, or a wrong file.
        case keyOutsideBlock
        /// The option is there twice with different values.
        case repeated
        case weakCipher, weakDigest
        /// The certificate's RSA key is under 2048 bits.
        case certificateKeyTooShort
        /// The certificate is signed with MD5 or SHA-1.
        case certificateSignatureTooOld
        case ipv6Server
        /// Zeo reads this only from a file of its own.
        case onlyAsFile
        // What belongs together.
        case missing, authorityAndFingerprint, serversTwice, noSignIn
        /// In `pkcs12` and in `cert` or `key`.
        case certificateTwice
        /// The PKCS#12 file has certificates between the user's own and the
        /// authority. The server may need them, and the runner sends only one.
        case intermediateCertificates
        case invalidCertificate, invalidKey, keyDoesNotMatch
    }

    public let line: Int?
    public let option: String?
    public let reason: Reason

    init(_ reason: Reason, option: String? = nil, line: Int? = nil) {
        self.reason = reason
        self.line = line
        self.option = option.flatMap { OptionNames.known.contains($0) ? $0 : nil }
    }
}

/// All refusals of one file, in the order of its lines, up to a limit.
public struct OpenVPNRefusals: Error, Equatable, Sendable {
    public static let maximum = 20
    public let refusals: [OpenVPNRefusal]
    public let hasMore: Bool

    init(_ all: [OpenVPNRefusal]) {
        let sorted = all.enumerated().sorted {
            ($0.element.line ?? .max, $0.offset) < ($1.element.line ?? .max, $1.offset)
        }.map(\.element)
        refusals = Array(sorted.prefix(Self.maximum))
        hasMore = sorted.count > Self.maximum
    }
}

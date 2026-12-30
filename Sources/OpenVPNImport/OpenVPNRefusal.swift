/// Why a file, or one line of it, was refused. It never holds a value of the
/// file: only the option's name, if that is a plain word, and the line.
public struct OpenVPNRefusal: Error, Equatable, Sendable {
    public enum Reason: Equatable, Sendable {
        // The file as a whole.
        case fileTooLarge, tooManyLines, lineTooLong, notText, tooManyServers, tooManyRoutes, tooManyCertificates
        case certificatesTooLarge
        // One line.
        /// Could start a program, open a path or change this Mac.
        case notAllowed
        case unknownOption
        case wrongArguments, unsupportedValue, brokenQuotes
        case unclosedBlock, notInsideConnection
        /// The option is there twice with different values.
        case repeated
        case weakCipher, weakDigest
        /// The certificate's RSA key is under 2048 bits.
        case certificateKeyTooShort
        /// The certificate is signed with MD5 or SHA-1.
        case certificateSignatureTooOld
        case ipv6Server
        /// Zeo cannot read this kind of file yet.
        case notSupportedYet
        // What belongs together.
        case missing, authorityAndFingerprint, serversTwice, noSignIn
        case invalidCertificate, invalidKey, keyDoesNotMatch
    }

    public let line: Int?
    public let option: String?
    public let reason: Reason

    init(_ reason: Reason, option: String? = nil, line: Int? = nil) {
        self.reason = reason
        self.line = line
        self.option = option.flatMap { name in
            (1...40).contains(name.utf8.count) && name.utf8.allSatisfy {
                (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 || $0 == 95
            } ? name : nil
        }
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

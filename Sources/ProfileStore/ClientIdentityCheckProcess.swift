import Darwin
import Foundation
import VPNCore

/// Which process opens a certificate file with the Security framework.
public enum ClientIdentityCheck: Sendable {
    /// This one. For tools and tests; a file that crashes the framework ends
    /// the caller.
    case inProcess
    /// A short-lived run of `executable`, which must call
    /// ``ClientIdentityCheckProcess/runIfRequested(arguments:)`` first. The app
    /// passes its own executable. Nil refuses every check.
    case separateProcess(executable: URL?)

    var validator: any ClientIdentityValidating {
        switch self {
        case .inProcess: SystemClientIdentityValidator()
        case .separateProcess(let executable): ClientIdentityCheckLauncher(executable: executable)
        }
    }
}

/// The child side of a separate check: reads one file and its passphrase from
/// standard input, checks them, writes one reply to descriptor 3 and exits. For
/// an OpenVPN import the certificates and the key follow the reply, on the same
/// private socket.
///
/// It contains crashes and hangs of the Security framework. It is not a
/// security boundary: it runs as the same user with the app's own signature.
public enum ClientIdentityCheckProcess {
    static let argument = "--check-client-identity"
    /// Checks the file and hands back its certificates and its key.
    static let unpackArgument = "--unpack-client-identity"
    static let replyDescriptor: Int32 = 3

    /// Runs the check and exits when the process was started for one;
    /// otherwise returns at once. Call it before anything else in `main`.
    public static func runIfRequested(arguments: [String] = CommandLine.arguments) {
        let unpacks = arguments.dropFirst().contains(unpackArgument)
        guard unpacks || arguments.dropFirst().contains(argument) else { return }
        guard arguments.count == 2 else { exit(EX_USAGE) }
        containCrashes()
        guard let request = readRequest() else { exit(EX_DATAERR) }
        let reply: ClientIdentityCheckReply
        var unpacked = Data()
        do {
            if unpacks {
                unpacked = try PKCS12Unpacking.unpack(request.contents, passphrase: request.passphrase)
                guard unpacked.count <= ClientIdentityContract.maximumUnpackedBytes else { exit(EX_SOFTWARE) }
                reply = .valid(nil)
            } else {
                reply = .valid(try PKCS12Validation.validate(request.contents, passphrase: request.passphrase))
            }
        } catch let error as ClientIdentityError {
            guard let refusal = ClientIdentityCheckReply(error) else { exit(EX_SOFTWARE) }
            reply = refusal
        } catch {
            exit(EX_SOFTWARE)
        }
        guard let data = reply.encoded() else { exit(EX_IOERR) }
        if unpacks {
            guard send(withUnsafeBytes(of: UInt32(data.count).bigEndian) { Data($0) }) else { exit(EX_IOERR) }
        }
        guard send(data), send(unpacked) else { exit(EX_IOERR) }
        exit(EX_OK)
    }

    /// A crash ends the process with a status and leaves no core file, and no
    /// report that looks like a crash of the app.
    private static func containCrashes() {
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        guard setrlimit(RLIMIT_CORE, &none) == 0 else { exit(EX_OSERR) }
        NSSetUncaughtExceptionHandler { _ in _exit(EX_SOFTWARE) }
        for number in [SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE] {
            signal(number) { _ in _exit(EX_SOFTWARE) }
        }
    }

    private struct Request: ~Copyable {
        let contents: SecretBytes
        let passphrase: SecretBytes
    }

    /// The whole request and nothing after it, or nil.
    private static func readRequest() -> Request? {
        guard let contentsCount = readCount(), (1...ClientIdentityContract.maximumFileBytes).contains(contentsCount),
              let passphraseCount = readCount(), passphraseCount <= ClientIdentityContract.maximumPassphraseBytes,
              let contents = readSecret(contentsCount),
              let passphrase = readSecret(passphraseCount)
        else { return nil }
        var extra: UInt8 = 0
        guard readSome(&extra, 1) == 0 else { return nil }
        return Request(contents: contents, passphrase: passphrase)
    }

    private static func readCount() -> Int? {
        var value: UInt32 = 0
        let filled = withUnsafeMutableBytes(of: &value) { fill($0) }
        return filled ? Int(UInt32(bigEndian: value)) : nil
    }

    private static func readSecret(_ count: Int) -> SecretBytes? {
        var buffer = [UInt8](repeating: 0, count: count)
        defer { buffer.withUnsafeMutableBytes { bytes in if let base = bytes.baseAddress { memset_s(base, bytes.count, 0, bytes.count) } } }
        guard buffer.withUnsafeMutableBytes({ fill($0) }) else { return nil }
        return SecretBytes(copying: buffer)
    }

    private static func fill(_ buffer: UnsafeMutableRawBufferPointer) -> Bool {
        var done = 0
        while done < buffer.count {
            guard let base = buffer.baseAddress else { return false }
            let count = readSome(base + done, buffer.count - done)
            guard count > 0 else { return false }
            done += count
        }
        return true
    }

    private static func readSome(_ target: UnsafeMutableRawPointer, _ limit: Int) -> Int {
        while true {
            let count = Darwin.read(STDIN_FILENO, target, limit)
            if count < 0, errno == EINTR { continue }
            return count
        }
    }

    private static func send(_ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            var done = 0
            while done < bytes.count {
                let count = Darwin.write(replyDescriptor, bytes.baseAddress! + done, bytes.count - done)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return false }
                done += count
            }
            return true
        }
    }
}

/// The one reply of a check. It holds no secret.
struct ClientIdentityCheckReply: Codable, Equatable {
    static let maximumBytes = 8_192

    private enum Outcome: String, Codable {
        case valid, passphraseNotUTF8, wrongPassphrase, notPKCS12, noIdentity, severalIdentities
        case iterationCountTooHigh, unsupportedProtection, validationFailed
    }

    private var outcome: Outcome
    private var status: Int32?
    private var name: String?
    private var expires: Int64?

    static func valid(_ details: ClientIdentityDetails?) -> ClientIdentityCheckReply {
        ClientIdentityCheckReply(outcome: .valid, name: details?.name,
                                 expires: details?.expires.map { Int64($0.timeIntervalSince1970) })
    }

    private init(outcome: Outcome, status: Int32? = nil, name: String? = nil, expires: Int64? = nil) {
        self.outcome = outcome
        self.status = status
        self.name = name
        self.expires = expires
    }

    /// Nil for an error that the check itself never throws.
    init?(_ error: ClientIdentityError) {
        switch error {
        case .passphraseNotUTF8: self.init(outcome: .passphraseNotUTF8)
        case .wrongPassphrase: self.init(outcome: .wrongPassphrase)
        case .notPKCS12: self.init(outcome: .notPKCS12)
        case .noIdentity: self.init(outcome: .noIdentity)
        case .severalIdentities: self.init(outcome: .severalIdentities)
        case .iterationCountTooHigh: self.init(outcome: .iterationCountTooHigh)
        case .unsupportedProtection: self.init(outcome: .unsupportedProtection)
        case .validationFailed(let status): self.init(outcome: .validationFailed, status: status)
        case .identityInUse, .importRequiresMacOS15, .fileNotFound, .notRegularFile, .fileTooLarge, .fileEmpty,
             .readFailed, .passphraseTooLong, .checkDidNotFinish:
            return nil
        }
    }

    func encoded() -> Data? {
        guard let data = try? JSONEncoder().encode(self), data.count <= Self.maximumBytes else { return nil }
        return data
    }

    init?(decoding data: Data) {
        guard data.count <= Self.maximumBytes,
              let reply = try? JSONDecoder().decode(Self.self, from: data) else { return nil }
        self = reply
    }

    func details() throws -> ClientIdentityDetails? {
        switch outcome {
        case .valid:
            return ClientIdentityDetails(name: name, expires: expires.map { Date(timeIntervalSince1970: TimeInterval($0)) })
        case .passphraseNotUTF8: throw ClientIdentityError.passphraseNotUTF8
        case .wrongPassphrase: throw ClientIdentityError.wrongPassphrase
        case .notPKCS12: throw ClientIdentityError.notPKCS12
        case .noIdentity: throw ClientIdentityError.noIdentity
        case .severalIdentities: throw ClientIdentityError.severalIdentities
        case .iterationCountTooHigh: throw ClientIdentityError.iterationCountTooHigh
        case .unsupportedProtection: throw ClientIdentityError.unsupportedProtection
        case .validationFailed:
            guard let status else { throw ClientIdentityError.checkDidNotFinish }
            throw ClientIdentityError.validationFailed(status: status)
        }
    }
}

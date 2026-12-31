import Foundation
import VPNCore

/// An `.ovpn` file while it is imported. It opens no path and starts nothing:
/// bytes go in, and typed settings or the reasons of a refusal come out.
public struct OpenVPNFile: ~Copyable {
    /// A certificate or key that is not in the file itself.
    public struct MissingPart: Equatable, Sendable {
        /// The option that names it, for example `ca`.
        public let option: String
        public let line: Int
        /// The last part of the path in the file. Untrusted text, to be
        /// cleaned before it is shown, and never opened.
        public let fileName: String
        /// The part is a PKCS#12 file. What ``OpenVPNFile/add(_:for:)`` takes
        /// for it is the PEM text of its certificates and its key.
        public var isPKCS12: Bool { option == OptionReader.Part.pkcs12.rawValue }
    }

    public static let maximumBytes = ConfigurationLines.maximumFileBytes

    /// What a stored certificate says about itself. The name is untrusted
    /// text, to be cleaned before it is shown.
    public static func certificateDetails(_ text: String) -> (name: String?, expires: Date?)? {
        let contents = SecretBytes(copying: Array(text.utf8))
        guard let certificate = try? certificates(contents).first else { return nil }
        return (certificate.name, certificate.expires)
    }

    /// All certificates and keys together.
    static let maximumPartBytes = 32 * 1_024

    private var settings: OpenVPNSettings
    private var sources: [OptionReader.Part: OptionReader.PartSource]
    private var parts: Parts

    /// The certificates and keys read so far.
    private struct Parts: ~Copyable {
        var authority: [ImportedCertificate] = []
        var certificate: ImportedCertificate?
        /// Beside it in a PKCS#12 file. What they are for is not known.
        var others: [ImportedCertificate] = []
        var clientKey: SecretBytes?
        var needsPassphrase = false
        var controlKey: SecretBytes?
        var bytes = 0

        mutating func take(_ part: OptionReader.Part, _ contents: borrowing SecretBytes) throws(OpenVPNRefusal.Reason) {
            guard contents.count <= OpenVPNFile.maximumPartBytes - bytes else { throw .certificatesTooLarge }
            switch part {
            case .ca:
                let found = try OpenVPNFile.certificates(contents)
                guard found.count <= OpenVPNSettings.maximumAuthorityCertificates else { throw .tooManyCertificates }
                if let weakness = found.lazy.compactMap(\.weakness).first { throw weakness }
                authority = found
            case .cert:
                // Certificates after the first belong to the authorities in
                // between. The runner sends one certificate only.
                let found = try OpenVPNFile.certificates(contents)
                guard found.count == 1, let own = found.first else { throw .tooManyCertificates }
                if let weakness = own.weakness { throw weakness }
                certificate = own
            case .key: try takeKey(contents)
            case .pkcs12:
                // The user's certificate comes first, the others follow.
                let found = try OpenVPNFile.certificates(contents)
                guard found.count <= OpenVPNSettings.maximumAuthorityCertificates + 1 else { throw .tooManyCertificates }
                guard let own = found.first else { throw .invalidCertificate }
                if let weakness = own.weakness { throw weakness }
                try takeKey(contents)
                (certificate, others) = (own, Array(found.dropFirst()))
            case .tlsAuth, .tlsCrypt:
                let key = try OpenVPNFile.secretBlock(contents, labels: PEMText.staticKeyLabels)
                // 2048 bits as hex digits.
                let digits = key.withUnsafeBytes { bytes in
                    bytes.split(separator: 0x0A).dropFirst().dropLast().reduce(0) { sum, line in
                        line.allSatisfy(PEMText.isHexDigit) ? sum + line.count : -1_000_000
                    }
                }
                guard digits == 512 else { throw .invalidKey }
                controlKey = consume key
            case .tlsCryptV2:
                let key = try OpenVPNFile.secretBlock(contents, labels: PEMText.cryptV2Labels)
                guard OpenVPNFile.isWholeCryptV2(key) else { throw .invalidKey }
                controlKey = consume key
            }
            bytes += contents.count
        }

        private mutating func takeKey(_ contents: borrowing SecretBytes) throws(OpenVPNRefusal.Reason) {
            let key = try OpenVPNFile.secretBlock(contents, labels: PEMText.privateKeyLabels)
            let isLocked = key.withUnsafeBytes { bytes in
                bytes.starts(with: "-----BEGIN ENCRYPTED".utf8)
                    || bytes.split(separator: 0x0A, maxSplits: 2).dropFirst().first?.starts(with: "Proc-Type".utf8) == true
            }
            guard OpenVPNFile.isWholeKey(key) else { throw .invalidKey }
            clientKey = consume key
            needsPassphrase = isLocked
        }
    }

    /// Reads the options and the parts that the file holds itself.
    public init(_ contents: borrowing SecretBytes) throws(OpenVPNRefusals) {
        var refusals: [OpenVPNRefusal] = []
        var read: OptionReader?
        var settings: OpenVPNSettings?
        contents.withUnsafeBytes { bytes in
            do throws(OpenVPNRefusal) {
                var reader = OptionReader(try ConfigurationLines(bytes), in: bytes)
                settings = reader.finish()
                refusals = reader.refusals
                read = reader
            } catch { refusals = [error] }
        }
        guard let settings, let read else { throw OpenVPNRefusals(refusals) }
        var parts = Parts()
        for (part, source) in read.parts.sorted(by: { $0.value.line < $1.value.line }) {
            guard let block = source.block else { continue }
            do throws(OpenVPNRefusal.Reason) {
                // The slice is copied once, so that the same code reads it and
                // a chosen file.
                let piece = contents.withUnsafeBytes { Self.copy($0, block) }
                guard let piece = piece.value.take() else { throw .certificatesTooLarge }
                try parts.take(part, piece)
            } catch { refusals.append(OpenVPNRefusal(error, option: part.rawValue, line: source.line)) }
        }
        guard refusals.isEmpty else { throw OpenVPNRefusals(refusals) }
        self.settings = settings
        sources = read.parts
        self.parts = parts
    }

    /// Takes a secret out of a closure that can return copyable values only.
    private final class Box {
        var value: SecretBytes?
        init(_ value: consuming SecretBytes?) { self.value = value }
    }

    private static func copy(_ bytes: UnsafeRawBufferPointer, _ range: Range<Int>) -> Box {
        guard range.count <= maximumPartBytes, var output = try? SecretBytesBuilder(capacity: range.count),
              (try? output.append(contentsOf: UnsafeRawBufferPointer(rebasing: bytes[range]))) != nil else { return Box(nil) }
        return Box(output.finish())
    }

    public var missingParts: [MissingPart] {
        sources.filter { $0.value.block == nil && !has($0.key) }.map {
            MissingPart(option: $0.key.rawValue, line: $0.value.line, fileName: $0.value.fileName ?? "")
        }.sorted { $0.line < $1.line }
    }

    private func has(_ part: OptionReader.Part) -> Bool {
        switch part {
        case .ca: !parts.authority.isEmpty
        case .cert, .pkcs12: parts.certificate != nil
        case .key: parts.clientKey != nil
        case .tlsAuth, .tlsCrypt, .tlsCryptV2: parts.controlKey != nil
        }
    }

    /// Adds a file that the user chose for a part that is still missing.
    public mutating func add(_ contents: borrowing SecretBytes, for missing: MissingPart) throws(OpenVPNRefusal) {
        guard let part = OptionReader.Part(rawValue: missing.option), sources[part]?.block == nil, sources[part] != nil else {
            throw OpenVPNRefusal(.unknownOption, option: missing.option)
        }
        guard !has(part) else { throw OpenVPNRefusal(.repeated, option: missing.option, line: missing.line) }
        do throws(OpenVPNRefusal.Reason) { try parts.take(part, contents) } catch {
            throw OpenVPNRefusal(error, option: missing.option, line: missing.line)
        }
    }

    private static func certificates(_ contents: borrowing SecretBytes) throws(OpenVPNRefusal.Reason) -> [ImportedCertificate] {
        let found: [ImportedCertificate]? = contents.withUnsafeBytes { bytes in
            guard let blocks = BlockScanner.blocks(in: bytes, labels: PEMText.certificateLabels), !blocks.isEmpty else { return nil }
            var certificates: [ImportedCertificate] = []
            for block in blocks {
                guard let data = BlockScanner.decode(bytes[block.body]),
                      let certificate = ImportedCertificate(data.withUnsafeBytes { Data($0) }) else { return nil }
                certificates.append(certificate)
            }
            return certificates
        }
        guard let found else { throw .invalidCertificate }
        return found
    }

    private static func secretBlock(
        _ contents: borrowing SecretBytes, labels: [String]
    ) throws(OpenVPNRefusal.Reason) -> SecretBytes {
        let box = contents.withUnsafeBytes { bytes in
            guard let blocks = BlockScanner.blocks(in: bytes, labels: labels), blocks.count == 1 else { return Box(nil) }
            return Box(try? BlockScanner.copy(blocks, of: bytes))
        }
        guard let key = box.value.take(), key.withUnsafeBytes({ PEMText.isWhole($0, labels: labels) }) else { throw .invalidKey }
        return key
    }

    /// The decoded content of a block that ``secretBlock(_:labels:)`` made,
    /// after the header lines of an old encrypted key.
    private static func content(_ bytes: UnsafeRawBufferPointer) -> SecretBytes? {
        guard let block = BlockScanner.blocks(in: bytes, labels: PEMText.privateKeyLabels + PEMText.cryptV2Labels)?.first else { return nil }
        var body = bytes[block.body]
        if body.starts(with: "Proc-Type".utf8) {
            // Two lines and an empty one.
            for _ in 0..<3 { body = body.drop { $0 != 0x0A }.dropFirst() }
        }
        return BlockScanner.decode(body)
    }

    private static func isWholeKey(_ key: borrowing SecretBytes) -> Bool {
        key.withUnsafeBytes { bytes in
            guard let content = content(bytes) else { return false }
            return content.withUnsafeBytes { plain in
                if bytes.starts(with: "-----BEGIN ENCRYPTED".utf8) { return KeyShape.isEncryptedKey(plain) }
                // The content of an old encrypted key has no structure.
                if bytes.split(separator: 0x0A, maxSplits: 2).dropFirst().first?.starts(with: "Proc-Type".utf8) == true {
                    return !plain.isEmpty
                }
                return KeyShape(plain) != nil
            }
        }
    }

    /// 256 bytes of the client's key, then the same key wrapped for the
    /// server, which ends with its own length in two bytes.
    private static func isWholeCryptV2(_ key: borrowing SecretBytes) -> Bool {
        key.withUnsafeBytes { bytes in
            guard let content = content(bytes) else { return false }
            return content.withUnsafeBytes { plain in
                let wrapped = plain.count - 256
                return (290...1_024).contains(wrapped)
                    && Int(plain[plain.count - 2]) << 8 | Int(plain[plain.count - 1]) == wrapped
            }
        }
    }

    /// The finished import. Refused while a part is missing, or when the
    /// certificate and the key do not belong together.
    public consuming func finish() throws(OpenVPNRefusals) -> ImportedOpenVPN {
        let missing = missingParts
        guard missing.isEmpty else {
            throw OpenVPNRefusals(missing.map { OpenVPNRefusal(.missing, option: $0.option, line: $0.line) })
        }
        let bundleLine = sources[.pkcs12]?.line
        if case .authority(_, let mark, let name) = settings.trust {
            // As OpenVPN does: the file's own authority, or else the other
            // certificates in the PKCS#12 file. Nothing says that those are
            // meant for the server, so the user is told.
            if sources[.ca] == nil {
                guard !parts.others.isEmpty else { throw OpenVPNRefusals([OpenVPNRefusal(.missing, option: "ca", line: bundleLine)]) }
                if let weakness = parts.others.lazy.compactMap(\.weakness).first {
                    throw OpenVPNRefusals([OpenVPNRefusal(weakness, option: "pkcs12", line: bundleLine)])
                }
                parts.authority = parts.others
                settings.notes.append(.authorityFromPKCS12(parts.others.map { $0.name ?? "a certificate without a name" }))
            }
            settings.trust = .authority(parts.authority.map(\.text).joined(), mark: mark, name: name)
        }
        // One that signed itself is never needed by the server.
        let trusted = Set(parts.authority.map(\.data))
        guard parts.others.allSatisfy({ $0.isSelfSigned || trusted.contains($0.data) }) else {
            throw OpenVPNRefusals([OpenVPNRefusal(.intermediateCertificates, option: "pkcs12", line: bundleLine)])
        }
        settings.clientCertificate = parts.certificate?.text
        if let publicKey = parts.certificate?.publicKey, !parts.needsPassphrase, Self.matches(parts.clientKey, publicKey) == false {
            throw OpenVPNRefusals([OpenVPNRefusal(.keyDoesNotMatch, option: "key", line: (sources[.key] ?? sources[.pkcs12])?.line)])
        }
        return ImportedOpenVPN(
            settings: settings, certificate: parts.certificate.map { ImportedCertificateSummary(name: $0.name, expires: $0.expires) },
            clientKey: parts.clientKey, clientKeyNeedsPassphrase: parts.needsPassphrase, controlKey: parts.controlKey)
    }

    private static func matches(_ key: borrowing SecretBytes?, _ publicKey: Data) -> Bool? {
        switch key {
        case .none: return nil
        case .some(let key):
            return key.withUnsafeBytes { bytes in
                guard let plain = content(bytes) else { return nil }
                return plain.withUnsafeBytes { plain in
                    publicKey.withUnsafeBytes { KeyShape(plain)?.matches(publicKey: $0) }
                }
            }
        }
    }
}

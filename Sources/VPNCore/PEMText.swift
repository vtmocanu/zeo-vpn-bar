/// Certificates and keys as text. Only the outer form is checked here: whole
/// blocks with a known label and nothing beside them.
public enum PEMText {
    public static let certificateLabels = ["CERTIFICATE"]
    public static let privateKeyLabels = [
        "PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY",
    ]
    public static let staticKeyLabels = ["OpenVPN Static key V1"]
    public static let cryptV2Labels = ["OpenVPN tls-crypt-v2 client key"]

    /// The labels whose blocks may carry the two header lines of an old
    /// encrypted key.
    private static let labelsWithHeaders: Set = ["RSA PRIVATE KEY", "EC PRIVATE KEY"]

    /// One or more blocks with one of these labels: lines of at most 76 base64
    /// or hex digits, each ended by a newline. The only other lines allowed
    /// are "Proc-Type: 4,ENCRYPTED", "DEK-Info: name,digits" and the empty line
    /// after them, in this order and at the start of an old key.
    public static func isWhole(_ bytes: UnsafeRawBufferPointer, labels: [String]) -> Bool {
        guard bytes.last == UInt8(ascii: "\n") else { return false }
        var open: String?
        var bodyLines = 0
        var headerLines = 0
        var blocks = 0
        var start = bytes.startIndex
        while start < bytes.endIndex {
            let end = bytes[start...].firstIndex(of: UInt8(ascii: "\n")) ?? bytes.endIndex
            let line = bytes[start..<end]
            start = end + 1
            guard line.count <= 76 else { return false }
            guard let label = open else {
                guard let label = labels.first(where: { line.elementsEqual("-----BEGIN \($0)-----".utf8) }) else { return false }
                open = label
                bodyLines = 0
                headerLines = 0
                continue
            }
            if line.elementsEqual("-----END \(label)-----".utf8) {
                guard bodyLines > 0 else { return false }
                open = nil
                blocks += 1
            } else if bodyLines == 0, headerLines == 0, labelsWithHeaders.contains(label),
                      line.elementsEqual("Proc-Type: 4,ENCRYPTED".utf8) {
                headerLines = 1
            } else if headerLines == 1 {
                guard isKeyInfo(line) else { return false }
                headerLines = 2
            } else if headerLines == 2 {
                guard line.isEmpty else { return false }
                headerLines = 3
            } else {
                guard !line.isEmpty, line.allSatisfy(isBase64) else { return false }
                bodyLines += 1
            }
        }
        return open == nil && blocks > 0
    }

    /// "DEK-Info: AES-256-CBC,0123ABCD…"
    private static func isKeyInfo(_ line: Slice<UnsafeRawBufferPointer>) -> Bool {
        let prefix = "DEK-Info: ".utf8
        guard line.starts(with: prefix) else { return false }
        let parts = line.dropFirst(prefix.count).split(separator: UInt8(ascii: ","), omittingEmptySubsequences: false)
        return parts.count == 2 && !parts[0].isEmpty && !parts[1].isEmpty
            && parts[0].allSatisfy { isUppercaseOrDigit($0) || $0 == UInt8(ascii: "-") } && parts[1].allSatisfy(isHexDigit)
    }

    private static func isUppercaseOrDigit(_ byte: UInt8) -> Bool {
        (UInt8(ascii: "A")...UInt8(ascii: "Z")).contains(byte) || (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(byte)
    }

    private static func isBase64(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "+"), UInt8(ascii: "/"), UInt8(ascii: "="): true
        default: isUppercaseOrDigit(byte)
        }
    }

    public static func isHexDigit(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "a")...UInt8(ascii: "f"),
             UInt8(ascii: "A")...UInt8(ascii: "F"): true
        default: false
        }
    }
}

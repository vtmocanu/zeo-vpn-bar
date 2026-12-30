/// The address of one page that a check asks for: whether the request is
/// encrypted, the server, and the path. Nothing else can be typed, so the
/// checks file holds no user name, password or query.
public struct WebsiteAddress: Hashable, Sendable {
    public static let maximumBytes = 1024

    public let isEncrypted: Bool
    public let endpoint: VPNEndpoint
    /// Begins with a slash; only characters that a request line may hold.
    public let path: String

    /// Reads what was typed. Without a scheme it is `https`.
    public init(_ text: String) throws(CheckValidationError) {
        guard !text.isEmpty, text.utf8.count <= Self.maximumBytes, text.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }) else { throw .invalidWebsite }
        var rest = Substring(text)
        var isEncrypted = true
        if let separator = rest.firstRange(of: "://") {
            switch rest[..<separator.lowerBound].lowercased() {
            case "https": break
            case "http": isEncrypted = false
            default: throw .invalidWebsite
            }
            rest = rest[separator.upperBound...]
        }
        let authority = rest.prefix { !"/?#".contains($0) }
        let path = rest[authority.endIndex...]
        guard !authority.contains("@") else { throw .websiteHasSignIn }
        guard !path.contains(where: { "?#".contains($0) }) else { throw .websiteHasQuery }
        guard let endpoint = Self.endpoint(authority, isEncrypted: isEncrypted), Self.isPath(path) else { throw .invalidWebsite }
        self.isEncrypted = isEncrypted
        self.endpoint = endpoint
        self.path = path.isEmpty ? "/" : String(path)
    }

    /// The same address in one form only.
    public var text: String { (isEncrypted ? "https://" : "http://") + authority + path }

    /// The server as an address and a request name it: a port only if it is not
    /// the usual one, and an IPv6 address in brackets.
    public var authority: String {
        let host = endpoint.host.contains(":") ? "[\(endpoint.host)]" : endpoint.host
        return endpoint.port == Self.usualPort(isEncrypted) ? host : host + ":\(endpoint.port)"
    }

    private static func usualPort(_ isEncrypted: Bool) -> UInt16 { isEncrypted ? 443 : 80 }

    /// Host and port, by the rules of a connection check. Nil for anything else.
    static func endpoint(_ authority: Substring, isEncrypted: Bool) -> VPNEndpoint? {
        let host: Substring, port: Substring?
        if authority.hasPrefix("[") {
            guard let end = authority.firstIndex(of: "]") else { return nil }
            host = authority[authority.index(after: authority.startIndex)..<end]
            let after = authority[authority.index(after: end)...]
            guard after.isEmpty || after.hasPrefix(":"), IPAddressLiteral(rawValue: String(host))?.family == .ipv6 else { return nil }
            port = after.isEmpty ? nil : after.dropFirst()
        } else {
            let parts = authority.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            host = parts[0]
            // More than one colon is an IPv6 address without its brackets.
            guard parts.count == 1 || !parts[1].contains(":") else { return nil }
            port = parts.count == 2 ? parts[1] : nil
        }
        return try? CheckDefinition.endpoint(host: String(host), port: port.map(String.init) ?? String(usualPort(isEncrypted)))
    }

    /// The characters of a path in RFC 3986, with whole percent escapes.
    private static func isPath(_ path: Substring) -> Bool {
        let bytes = Array(path.utf8)
        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            if byte == UInt8(ascii: "%") {
                guard index + 2 < bytes.count, isHexDigit(bytes[index + 1]), isHexDigit(bytes[index + 2]) else { return false }
                index += 3
                continue
            }
            guard isAlphanumeric(byte) || "/-._~!$&'()*+,;=:@".utf8.contains(byte) else { return false }
            index += 1
        }
        return true
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool { (48...57).contains(byte) || (65...70).contains(byte) || (97...102).contains(byte) }
    private static func isAlphanumeric(_ byte: UInt8) -> Bool { (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte) }

    // MARK: Redirects

    /// The host that a `Location` line leads to, worked out from this address
    /// without any traffic. Nil for anything but a web address with a host that
    /// could have been typed.
    public func redirectHost(_ location: String) -> String? {
        guard location.utf8.count <= 2 * Self.maximumBytes, location.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7F }), !location.contains("\\") else { return nil }
        var rest = Substring(location)
        var isEncrypted = isEncrypted
        let first = rest.prefix { !"/?#".contains($0) }
        if let colon = first.firstIndex(of: ":") {
            switch first[..<colon].lowercased() {
            case "https": isEncrypted = true
            case "http": isEncrypted = false
            default: return nil
            }
            rest = rest[rest.index(after: colon)...]
            guard rest.hasPrefix("//") else { return nil }
        }
        // Without a server of its own it leads to a page of this one.
        guard rest.hasPrefix("//") else { return endpoint.host }
        let authority = rest.dropFirst(2).prefix { !"/?#".contains($0) }
        guard !authority.contains("@") else { return nil }
        // An empty port means the usual one.
        return Self.endpoint(authority.hasSuffix(":") ? authority.dropLast() : authority, isEncrypted: isEncrypted)?.host
    }
}

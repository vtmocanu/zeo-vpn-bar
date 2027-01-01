import Darwin
import Foundation

/// An IPv4 or IPv6 address in its canonical text form: the system parser
/// accepts it and the system formatter reproduces it byte for byte. No zone
/// suffix and no brackets.
public struct IPAddressLiteral: RawRepresentable, Hashable, Sendable {
    public enum Family: Sendable {
        case ipv4
        case ipv6
    }

    public let rawValue: String
    public let family: Family

    public init?(rawValue: String) {
        guard !rawValue.isEmpty,
              !rawValue.utf8.contains(where: { $0 == UInt8(ascii: "%") || $0 == UInt8(ascii: "[") || $0 == UInt8(ascii: "]") })
        else {
            return nil
        }
        if let bytes = AddressText.parse(rawValue, family: AF_INET), AddressText.format(bytes, family: AF_INET) == rawValue {
            family = .ipv4
        } else if let bytes = AddressText.parse(rawValue, family: AF_INET6),
                  AddressText.format(bytes, family: AF_INET6) == rawValue {
            family = .ipv6
        } else {
            return nil
        }
        self.rawValue = rawValue
    }

    /// The address in network byte order: 4 bytes for IPv4, 16 for IPv6.
    public var bytes: [UInt8] {
        AddressText.parse(rawValue, family: family == .ipv4 ? AF_INET : AF_INET6) ?? []
    }

    /// The maximum prefix length for the family.
    public var bitWidth: UInt8 {
        family == .ipv4 ? 32 : 128
    }
}

/// A canonical CIDR prefix: `<canonical literal>/<length>`, the length in
/// decimal without leading zeros and within the family's width, and every host
/// bit zero.
public struct IPPrefix: RawRepresentable, Hashable, Sendable {
    public let rawValue: String
    public let address: IPAddressLiteral
    public let length: UInt8

    public init?(rawValue: String) {
        let parts = rawValue.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let address = IPAddressLiteral(rawValue: String(parts[0])),
              let length = decimalWithoutLeadingZeros(parts[1]),
              length <= Int(address.bitWidth)
        else {
            return nil
        }
        let bytes = address.bytes
        for bit in length..<Int(address.bitWidth) where bytes[bit / 8] & (0x80 >> UInt8(bit % 8)) != 0 {
            return nil
        }
        self.rawValue = rawValue
        self.address = address
        self.length = UInt8(length)
    }

    /// The range someone means by `text`: an address alone is its own range,
    /// an IPv6 address may be in any spelling, and spaces around it do not
    /// count. With host bits set, `isExact` is false and the range is the one
    /// around the address. Nil when it is no address or range.
    public static func typed(_ text: String) -> (prefix: IPPrefix, isExact: Bool)? {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard let first = parts.first, parts.count <= 2 else { return nil }
        let typed = first.drop { $0 == " " }
        let family = typed.contains(":") ? AF_INET6 : AF_INET
        let host = parts.count == 1 ? typed.trimmingSuffix(" ") : String(typed)
        guard !host.contains("%"), var bytes = AddressText.parse(host, family: family),
              // Leading zeros in IPv4 mean octal to some programs.
              family == AF_INET6 || AddressText.format(bytes, family: family) == host else { return nil }
        let width = bytes.count * 8
        guard let length = parts.count == 1 ? width : decimalWithoutLeadingZeros(Substring(Substring(parts[1]).trimmingSuffix(" "))),
              length <= width else { return nil }
        let given = bytes
        for bit in length..<width { bytes[bit / 8] &= ~(0x80 >> UInt8(bit % 8)) }
        guard let address = AddressText.format(bytes, family: family), let prefix = IPPrefix(rawValue: "\(address)/\(length)") else { return nil }
        return (prefix, bytes == given)
    }

    /// Different address families never contain or overlap each other.
    public func contains(_ other: IPPrefix) -> Bool { length <= other.length && contains(other.address) }

    public func overlaps(_ other: IPPrefix) -> Bool { contains(other) || other.contains(self) }
}

/// A DNS domain: lowercase LDH labels of 1...63 bytes, 1...253 bytes in all,
/// no trailing dot.
public struct DNSDomain: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 253

    public let rawValue: String

    public init?(rawValue: String) {
        guard (1...Self.maximumBytes).contains(rawValue.utf8.count),
              rawValue.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
                  isLowercaseLDHLabel($0)
              })
        else {
            return nil
        }
        self.rawValue = rawValue
    }

    /// The name someone means by `text`: capital letters, spaces around it, a
    /// final dot and a leading `*.` do not count, because a name always stands
    /// for everything below it too. Nil when it is no name, or an address.
    public static func typed(_ text: String) -> DNSDomain? {
        // Before lowercasing: some other letters have an ASCII lowercase.
        guard text.utf8.allSatisfy({ $0 < 0x80 }) else { return nil }
        var name = Substring(text.drop { $0 == " " }.lowercased()).trimmingSuffix(" ")
        if name.hasPrefix("*.") { name.removeFirst(2) }
        if name.hasSuffix(".") { name.removeLast() }
        guard name.split(separator: ".").last?.allSatisfy(\.isNumber) == false else { return nil }
        return DNSDomain(rawValue: name)
    }

    /// Names no VPN may answer for: local, loopback and reverse-lookup names.
    public var isSpecialPurpose: Bool {
        ["local", "localhost", "home.arpa"].contains { rawValue == $0 || rawValue.hasSuffix("." + $0) }
            || ["arpa", "in-addr.arpa", "ip6.arpa"].contains(rawValue)
    }
}

/// The gateway URL an engine connects to after authentication.
///
/// 1...2,048 bytes of 0x21...0x7E other than `"` and `\`; the scheme is exactly
/// `https://`; the authority has no userinfo; the host is a canonical
/// hostname (never a legacy numeric address form) or IPv4 literal, or a bracketed canonical IPv6 literal without a
/// zone; an optional port is 1...65535 (default 443); a path may follow; any
/// query or fragment is rejected.
public struct EngineConnectURL: RawRepresentable, Hashable, Sendable {
    public static let maximumBytes = 2_048
    public static let scheme = "https://"

    public let rawValue: String
    /// The host without brackets.
    public let host: String
    public let port: UInt16

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        let scheme = Array(Self.scheme.utf8)
        guard (1...Self.maximumBytes).contains(bytes.count),
              bytes.allSatisfy({ (0x21...0x7E).contains($0) && $0 != 0x22 && $0 != 0x5C }),
              !bytes.contains(UInt8(ascii: "?")),
              !bytes.contains(UInt8(ascii: "#")),
              bytes.starts(with: scheme)
        else {
            return nil
        }
        let rest = bytes[scheme.count...]
        let authority = rest.prefix { $0 != UInt8(ascii: "/") }
        guard !authority.isEmpty, !authority.contains(UInt8(ascii: "@")) else { return nil }

        let hostText: String
        let portText: ArraySlice<UInt8>?
        if authority.first == UInt8(ascii: "[") {
            guard let close = authority.firstIndex(of: UInt8(ascii: "]")) else { return nil }
            let literal = String(decoding: authority[(authority.startIndex + 1)..<close], as: UTF8.self)
            guard let address = IPAddressLiteral(rawValue: literal), address.family == .ipv6 else { return nil }
            hostText = literal
            let after = authority[(close + 1)...]
            if after.isEmpty {
                portText = nil
            } else {
                guard after.first == UInt8(ascii: ":") else { return nil }
                portText = after.dropFirst()
            }
        } else {
            let hostPart = authority.prefix { $0 != UInt8(ascii: ":") }
            hostText = String(decoding: hostPart, as: UTF8.self)
            let after = authority[hostPart.endIndex...]
            portText = after.isEmpty ? nil : after.dropFirst()
            if let address = IPAddressLiteral(rawValue: hostText) {
                guard address.family == .ipv4 else { return nil }
            } else {
                guard let endpoint = try? VPNEndpoint(host: hostText, port: 443), endpoint.host == hostText else {
                    return nil
                }
            }
        }

        let port: Int
        if let portText {
            guard let parsed = decimalWithoutLeadingZeros(Substring(decoding: portText, as: UTF8.self)),
                  (1...65_535).contains(parsed)
            else {
                return nil
            }
            port = parsed
        } else {
            port = 443
        }

        self.rawValue = rawValue
        host = hostText
        self.port = UInt16(port)
    }
}

/// One redacted engine diagnostic line: 1...128 bytes of 0x20...0x7E.
public struct EngineDiagnosticLine: RawRepresentable, Hashable, Sendable {
    /// Every line is a fixed text of Zeo's own, the longest 126 bytes. A longer
    /// text would be dropped without a word, so each source has a test. The
    /// largest `engine.status` holds 16 lines and depends on this number.
    public static let maximumBytes = 128

    public let rawValue: String

    public init?(rawValue: String) {
        let bytes = Array(rawValue.utf8)
        guard (1...Self.maximumBytes).contains(bytes.count),
              bytes.allSatisfy({ (0x20...0x7E).contains($0) })
        else {
            return nil
        }
        self.rawValue = rawValue
    }
}

/// A non-negative decimal with no sign and no leading zero ("0" itself is
/// allowed), at most five digits.
func decimalWithoutLeadingZeros(_ text: Substring) -> Int? {
    let bytes = Array(text.utf8)
    guard (1...5).contains(bytes.count),
          bytes.allSatisfy({ (0x30...0x39).contains($0) }),
          bytes.count == 1 || bytes.first != 0x30
    else {
        return nil
    }
    return Int(String(text))
}

func isLowercaseLDHLabel(_ label: Substring) -> Bool {
    let bytes = Array(label.utf8)
    func isLowerAlphanumeric(_ byte: UInt8) -> Bool {
        (0x30...0x39).contains(byte) || (0x61...0x7A).contains(byte)
    }
    guard (1...63).contains(bytes.count),
          let first = bytes.first,
          let last = bytes.last,
          isLowerAlphanumeric(first),
          isLowerAlphanumeric(last)
    else {
        return false
    }
    return bytes.allSatisfy { isLowerAlphanumeric($0) || $0 == 0x2D }
}

/// The system address parser and formatter, shared by the literal types.
enum AddressText {
    static func parse(_ text: String, family: Int32) -> [UInt8]? {
        // The parser would stop at a NUL and ignore what follows.
        guard !text.utf8.contains(0) else { return nil }
        var storage = [UInt8](repeating: 0, count: family == AF_INET ? 4 : 16)
        let parsed = text.withCString { source in
            storage.withUnsafeMutableBytes { inet_pton(family, source, $0.baseAddress) }
        }
        return parsed == 1 ? storage : nil
    }

    static func format(_ bytes: [UInt8], family: Int32) -> String? {
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let formatted = bytes.withUnsafeBytes { source in
            inet_ntop(family, source.baseAddress, &output, socklen_t(output.count))
        }
        guard formatted != nil else { return nil }
        return String(decoding: output.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}

private extension Substring {
    func trimmingSuffix(_ character: Character) -> String {
        var rest = self
        while rest.last == character { rest.removeLast() }
        return String(rest)
    }
}

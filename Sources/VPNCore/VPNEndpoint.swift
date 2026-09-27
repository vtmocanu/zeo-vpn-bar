import Darwin
import Foundation

public enum VPNEndpointValidationError: Error, Equatable, Sendable {
    case invalidHost
    case invalidPort
}

public struct VPNEndpoint: Hashable, Sendable {
    public let host: String
    public let port: UInt16

    public init(host: String, port: Int) throws {
        guard let port = UInt16(exactly: port), port != 0 else {
            throw VPNEndpointValidationError.invalidPort
        }

        self.host = try Self.normalize(host: host)
        self.port = port
    }

    private static func normalize(host: String) throws -> String {
        guard !host.isEmpty,
              !host.contains("%"),
              !host.contains("["),
              !host.contains("]"),
              host.unicodeScalars.allSatisfy({
                  !CharacterSet.controlCharacters.contains($0)
                      && !CharacterSet.whitespacesAndNewlines.contains($0)
              })
        else {
            throw VPNEndpointValidationError.invalidHost
        }

        if let address = normalizeIPv4(host) ?? normalizeIPv6(host) {
            return address
        }

        guard host.unicodeScalars.allSatisfy({ $0.value < 128 }) else {
            throw VPNEndpointValidationError.invalidHost
        }

        var hostname = host
        if hostname.hasSuffix(".") {
            hostname.removeLast()
        }

        guard !hostname.isEmpty,
              !hostname.hasSuffix("."),
              hostname.utf8.count <= 253
        else {
            throw VPNEndpointValidationError.invalidHost
        }

        let labels = hostname.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy(isValidDNSLabel),
              !isNumericAddressForm(labels)
        else {
            throw VPNEndpointValidationError.invalidHost
        }

        return hostname.lowercased()
    }

    private static func isValidDNSLabel(_ label: Substring) -> Bool {
        let bytes = Array(label.utf8)
        guard (1...63).contains(bytes.count),
              let first = bytes.first,
              let last = bytes.last,
              isASCIIAlphanumeric(first),
              isASCIIAlphanumeric(last)
        else {
            return false
        }

        return bytes.allSatisfy { isASCIIAlphanumeric($0) || $0 == 45 }
    }

    /// A name the system resolver would read as an IPv4 address in a legacy
    /// form (`2130706433`, `127.1`, `0x7f000001`): its final label is all
    /// digits, or a label starts with `0x`. An IPv4 address must be written as
    /// a canonical literal instead.
    static func isNumericAddressForm(_ labels: [Substring]) -> Bool {
        if let last = labels.last, last.utf8.allSatisfy({ (48...57).contains($0) }) {
            return true
        }
        return labels.contains { $0.lowercased().hasPrefix("0x") }
    }

    private static func isASCIIAlphanumeric(_ byte: UInt8) -> Bool {
        (48...57).contains(byte) || (65...90).contains(byte) || (97...122).contains(byte)
    }

    private static func normalizeIPv4(_ host: String) -> String? {
        var address = in_addr()
        let parsed = host.withCString { inet_pton(AF_INET, $0, &address) }
        guard parsed == 1 else {
            return nil
        }

        var output = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &output, socklen_t(output.count)) != nil else {
            return nil
        }
        let canonical = String(
            decoding: output.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) },
            as: UTF8.self
        )
        // A leading zero reads as octal to the system resolver but as decimal
        // here, so only the canonical form is an IPv4 literal; anything else
        // falls through to the hostname rules, which refuse numeric forms.
        return canonical == host ? canonical : nil
    }

    private static func normalizeIPv6(_ host: String) -> String? {
        var address = in6_addr()
        let parsed = host.withCString { inet_pton(AF_INET6, $0, &address) }
        guard parsed == 1 else {
            return nil
        }

        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &address, &output, socklen_t(output.count)) != nil else {
            return nil
        }
        return String(
            decoding: output.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) },
            as: UTF8.self
        )
    }
}

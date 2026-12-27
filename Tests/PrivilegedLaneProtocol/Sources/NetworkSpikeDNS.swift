import Foundation

public enum NetworkSpikeDNSMode: String, Codable, CaseIterable, Sendable {
    case positive, negative, serverFailure, silent, truncated
}

public enum NetworkSpikeDNSZone: String, Codable, CaseIterable, Sendable {
    case a = "a.test"
}

public enum NetworkSpikeDNSServer: String, Codable, Sendable {
    case first, second

    public var ipv4: [UInt8] { self == .first ? [198, 51, 100, 53] : [203, 0, 113, 53] }
    public var ipv6: [UInt8] { [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [self == .first ? 0x53 : 0x54] }
    var answerIPv4: [UInt8] { self == .first ? [198, 51, 100, 80] : [203, 0, 113, 80] }
    var answerIPv6: [UInt8] { [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [self == .first ? 0x80 : 0x81] }
}

public struct NetworkSpikeNonce: Codable, Equatable, Sendable {
    public let label: String

    /// A generated 64-bit hexadecimal token, prefixed to avoid numeric labels.
    public init(hex: String) throws {
        guard hex.utf8.count == 16,
              hex.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
            throw NetworkSpikeDNSError.nonce
        }
        label = "n" + hex
    }

    public init(from decoder: any Decoder) throws {
        let label = try decoder.singleValueContainer().decode(String.self)
        guard label.first == "n" else { throw NetworkSpikeDNSError.nonce }
        try self.init(hex: String(label.dropFirst()))
    }

    public func encode(to encoder: any Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(label)
    }
}

public enum NetworkSpikeDNSError: Error, Equatable {
    case nonce, size, header, question, compression, label, trailing, opt
}

public struct NetworkSpikeDNSQuestion: Equatable, Sendable {
    public let id: UInt16
    public let flags: UInt16
    public let labels: [String]
    public let type: UInt16
    public let questionBytes: Data

    public func matches(nonce: NetworkSpikeNonce, zone: NetworkSpikeDNSZone) -> Bool {
        let suffix = zone.rawValue.split(separator: ".").map(String.init)
        return labels.first == nonce.label && labels.count > suffix.count && labels.suffix(suffix.count).elementsEqual(suffix)
    }
}

/// Pure DNS wire fixture. Questions must be uncompressed, have one IN
/// question, and optionally one valid EDNS(0) OPT. No system resolver or
/// sockets are accessed. Responses are authoritative and bounded to 512 bytes.
public enum NetworkSpikeDNS {
    public static let maximumBytes = 512

    /// Diagnostics for a refused question: the strict parser's reason, a
    /// query type from a tolerant label walk, and whether the nonce label is
    /// present. Never returns or retains the name.
    public static func questionReject(_ data: Data, nonce: NetworkSpikeNonce) -> NetworkSpikeQuestionReject {
        let b = [UInt8](data.prefix(maximumBytes + 1))
        var underscore = false, offset = 12, type: UInt16?
        if b.count >= 12 {
            walk: while offset < b.count {
                let length = Int(b[offset]); offset += 1
                if length == 0 { if b.count - offset >= 2 { type = word(b, offset) }; break walk }
                guard length & 0xc0 == 0, length <= 63, length <= b.count - offset else { break walk }
                if b[offset..<offset + length].contains(95) { underscore = true }
                offset += length
            }
        }
        let reason: NetworkSpikeQuestionReject.Reason
        do { _ = try question(data); reason = .other }
        catch NetworkSpikeDNSError.header { reason = .header }
        catch NetworkSpikeDNSError.question { reason = .question }
        catch NetworkSpikeDNSError.compression { reason = .compression }
        catch NetworkSpikeDNSError.label { reason = underscore ? .underscoreLabel : .label }
        catch NetworkSpikeDNSError.size { reason = .size }
        catch NetworkSpikeDNSError.trailing { reason = .trailing }
        catch NetworkSpikeDNSError.opt { reason = .opt }
        catch { reason = .other }
        let queryType: NetworkSpikeQuestionReject.QueryType = switch type {
            case 1: .a; case 28: .aaaa; case 6: .soa; case 12: .ptr; case 64: .svcb; case 65: .https
            case nil: .unreadable; default: .other
        }
        let token = [UInt8](nonce.label.utf8)
        let lowered = b.map { (65...90).contains($0) ? $0 + 32 : $0 }
        let carries = token.count <= lowered.count && (0...(lowered.count - token.count)).contains { lowered[$0..<$0 + token.count].elementsEqual(token) }
        return .init(reason: reason, queryType: queryType, carriesNonce: carries,
                     nameClass: isResolverDiscovery(data) ? .ddr : nil)
    }

    /// RFC 9462 section 4 designated-resolver discovery name.
    public static let resolverDiscoveryLabels = ["_dns", "resolver", "arpa"]

    /// True only for a complete, strictly valid IN SVCB query for exactly
    /// `_dns.resolver.arpa.` (case-insensitive). The strict parser is the same
    /// as `question`, except that exactly `_dns` is accepted as the first
    /// label. Diagnostic only: such a query stays a critical fixture reject.
    public static func isResolverDiscovery(_ data: Data) -> Bool {
        guard let question = try? parse(data, mode: .resolverDiscovery) else { return false }
        return question.type == 64 && question.labels == resolverDiscoveryLabels
    }

    /// RFC 6763 section 11 browse and registration domain enumeration labels.
    public static let serviceDiscoveryPrefixes: Set<String> = ["b", "db", "r", "dr", "lb"]

    /// True only for a complete, strictly valid IN PTR domain-enumeration
    /// query (`b|db|r|dr|lb._dns-sd._udp.<domain>`, nonempty domain) that does
    /// not carry the lookup nonce as a label. The strict parser is the same as
    /// `question`, except that exactly `_dns-sd` and `_udp` are accepted as the
    /// second and third labels.
    public static func isServiceDiscovery(_ data: Data, excluding nonce: NetworkSpikeNonce) -> Bool {
        guard let question = try? parse(data, mode: .serviceDiscovery) else { return false }
        let labels = question.labels
        return question.type == 12 && labels.count >= 4 && serviceDiscoveryPrefixes.contains(labels[0])
            && labels[1] == "_dns-sd" && labels[2] == "_udp" && !labels.contains(nonce.label)
    }

    public static func question(_ data: Data) throws -> NetworkSpikeDNSQuestion { try parse(data, mode: .strict) }

    private enum ParseMode { case strict, serviceDiscovery, resolverDiscovery }

    private static func parse(_ data: Data, mode: ParseMode) throws -> NetworkSpikeDNSQuestion {
        let b = [UInt8](data)
        guard b.count <= maximumBytes else { throw NetworkSpikeDNSError.size }
        guard b.count >= 12 else { throw NetworkSpikeDNSError.header }
        let flags = word(b, 2)
        guard flags & ~UInt16(0x0130) == 0, word(b, 4) == 1, word(b, 6) == 0,
              word(b, 8) == 0, word(b, 10) <= 1 else { throw NetworkSpikeDNSError.header }
        var offset = 12
        var labels: [String] = []
        while true {
            guard offset < b.count else { throw NetworkSpikeDNSError.question }
            let length = Int(b[offset]); offset += 1
            if length & 0xc0 == 0xc0 { throw NetworkSpikeDNSError.compression }
            guard length <= 63 else { throw NetworkSpikeDNSError.label }
            if length == 0 { break }
            guard length <= b.count - offset else { throw NetworkSpikeDNSError.question }
            let label = Array(b[offset..<offset + length])
            let lowered = String(decoding: label, as: UTF8.self).lowercased()
            if mode == .serviceDiscovery && (labels.count == 1 && lowered == "_dns-sd" || labels.count == 2 && lowered == "_udp")
                || mode == .resolverDiscovery && labels.isEmpty && lowered == "_dns" {
                labels.append(lowered)
                offset += length
                continue
            }
            guard label.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 }),
                  label.first != 45, label.last != 45 else { throw NetworkSpikeDNSError.label }
            labels.append(String(decoding: label, as: UTF8.self).lowercased())
            offset += length
            guard offset - 12 < 255 else { throw NetworkSpikeDNSError.size }
        }
        guard !labels.isEmpty, offset - 12 <= 255, b.count - offset >= 4,
              word(b, offset + 2) == 1 else { throw NetworkSpikeDNSError.question }
        let type = word(b, offset)
        offset += 4
        let questionEnd = offset
        if word(b, 10) == 1 {
            guard b.count - offset >= 11, b[offset] == 0, word(b, offset + 1) == 41,
                  word(b, offset + 3) >= 512, b[offset + 5] == 0, b[offset + 6] == 0 else {
                throw NetworkSpikeDNSError.opt
            }
            let length = Int(word(b, offset + 9))
            offset += 11
            guard length == b.count - offset else { throw NetworkSpikeDNSError.opt }
            let end = offset + length
            while offset < end {
                guard end - offset >= 4 else { throw NetworkSpikeDNSError.opt }
                let optionLength = Int(word(b, offset + 2))
                offset += 4
                guard optionLength <= end - offset else { throw NetworkSpikeDNSError.opt }
                offset += optionLength
            }
        }
        guard offset == b.count else { throw NetworkSpikeDNSError.trailing }
        return NetworkSpikeDNSQuestion(id: word(b, 0), flags: flags, labels: labels, type: type,
            questionBytes: Data(b[12..<questionEnd]))
    }

    public static func response(
        to question: NetworkSpikeDNSQuestion, mode: NetworkSpikeDNSMode,
        nonce: NetworkSpikeNonce, zone: NetworkSpikeDNSZone, server: NetworkSpikeDNSServer
    ) -> Data? {
        guard question.matches(nonce: nonce, zone: zone), mode != .silent else { return nil }
        var flags: UInt16 = 0x8000 | (question.flags & 0x0110)
        var answer: [UInt8] = []
        var authority: [UInt8] = []
        switch mode {
        case .positive:
            flags |= 0x0400
            if question.type == 1 || question.type == 28 {
                let address = question.type == 1 ? server.answerIPv4 : server.answerIPv6
                answer = [0xc0, 0x0c] + bytes(question.type) + bytes(1) + longBytes(60)
                    + bytes(UInt16(address.count)) + address
            } else if question.type == 6 {
                answer = soa(zone: zone)
            } else {
                authority = soa(zone: zone)
            }
        case .negative:
            flags |= 0x0403
            authority = soa(zone: zone)
        case .serverFailure: flags |= 2
        case .truncated: flags |= 0x0200
        case .silent: return nil
        }
        let header = bytes(question.id) + bytes(flags) + bytes(1)
            + bytes(answer.isEmpty ? 0 : 1) + bytes(authority.isEmpty ? 0 : 1) + bytes(0)
        let result = Data(header) + question.questionBytes + Data(answer + authority)
        return result.count <= maximumBytes ? result : nil
    }

    private static func soa(zone: NetworkSpikeDNSZone) -> [UInt8] { soa(name: zone.rawValue) }

    /// The negative-cache SOA for `name`, as a whole record.
    public static func soa(name: String) -> [UInt8] {
        let rdata = dnsName("ns." + name) + dnsName("hostmaster." + name)
            + [UInt32(1), 60, 60, 120, 60].flatMap(longBytes)
        return dnsName(name) + bytes(6) + bytes(1) + longBytes(60) + bytes(UInt16(rdata.count)) + rdata
    }

    private static func dnsName(_ name: String) -> [UInt8] {
        name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
    }

    static func word(_ b: [UInt8], _ offset: Int) -> UInt16 { UInt16(b[offset]) << 8 | UInt16(b[offset + 1]) }
    static func bytes(_ value: UInt16) -> [UInt8] { [UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value)] }
    private static func longBytes(_ value: UInt32) -> [UInt8] {
        [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) }
    }
}

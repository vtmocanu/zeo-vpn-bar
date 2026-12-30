import CryptoKit
import Foundation
import VPNCore

/// The few parts of a DER certificate that the app shows or checks. The
/// bytes come from an unverified server: every length is checked, nothing
/// recurses, and anything unexpected makes the certificate unreadable.
struct ServerCertificate: Equatable, Sendable {
    let pin: ServerPin
    let subject: String?
    let issuer: String?
    let notBefore: Date
    let notAfter: Date

    init?(der: [UInt8]) {
        var file = DERReader(der[...])
        guard var certificate = file.enter(DERReader.sequence), file.isAtEnd,
              var body = certificate.enter(DERReader.sequence)
        else { return nil }
        if body.nextTag == DERReader.version { _ = body.element() }
        guard body.element()?.tag == DERReader.integer,
              body.element()?.tag == DERReader.sequence,
              let issuerName = body.enter(DERReader.sequence),
              var validity = body.enter(DERReader.sequence),
              let start = validity.element().flatMap(Self.date), let end = validity.element().flatMap(Self.date),
              validity.isAtEnd,
              let subjectName = body.enter(DERReader.sequence),
              let key = body.element(), key.tag == DERReader.sequence,
              let pin = ServerPin(rawValue: ServerPin.prefix + Data(SHA256.hash(data: Data(key.encoded))).base64EncodedString())
        else { return nil }
        self.pin = pin
        issuer = Self.displayName(issuerName)
        subject = Self.displayName(subjectName)
        notBefore = start
        notAfter = end
    }

    private static let commonName: [UInt8] = [0x55, 0x04, 0x03]
    private static let organization: [UInt8] = [0x55, 0x04, 0x0A]

    /// The last common name, or else the last organization.
    private static func displayName(_ name: DERReader) -> String? {
        var name = name
        var common: String?
        var organizationName: String?
        while !name.isAtEnd {
            guard var set = name.enter(DERReader.set) else { return nil }
            while !set.isAtEnd {
                guard var attribute = set.enter(DERReader.sequence), let type = attribute.element(),
                      type.tag == DERReader.objectIdentifier, let value = attribute.element()
                else { return nil }
                if type.content.elementsEqual(commonName) { common = text(value) ?? common }
                if type.content.elementsEqual(organization) { organizationName = text(value) ?? organizationName }
            }
        }
        return common ?? organizationName
    }

    private static func text(_ value: DERReader.Element) -> String? {
        let result: String? = switch value.tag {
        case 0x0C, 0x13, 0x16: String(bytes: value.content, encoding: .utf8)
        case 0x14: String(bytes: value.content, encoding: .isoLatin1)
        case 0x1E: String(bytes: value.content, encoding: .utf16BigEndian)
        default: nil
        }
        return result.flatMap { $0.isEmpty ? nil : $0 }
    }

    /// UTCTime `YYMMDDHHMMSSZ` or GeneralizedTime `YYYYMMDDHHMMSSZ`, the only
    /// forms a certificate may use.
    private static func date(_ value: DERReader.Element) -> Date? {
        let yearDigits: Int
        switch value.tag {
        case 0x17: yearDigits = 2
        case 0x18: yearDigits = 4
        default: return nil
        }
        let bytes = Array(value.content)
        guard bytes.count == yearDigits + 11, bytes.last == UInt8(ascii: "Z"),
              bytes.dropLast().allSatisfy({ (0x30...0x39).contains($0) })
        else { return nil }
        func number(_ start: Int, _ count: Int) -> Int {
            bytes[start..<(start + count)].reduce(0) { $0 * 10 + Int($1 - 0x30) }
        }
        var parts = DateComponents()
        let year = number(0, yearDigits)
        parts.year = yearDigits == 4 ? year : (year < 50 ? 2000 + year : 1900 + year)
        parts.month = number(yearDigits, 2)
        parts.day = number(yearDigits + 2, 2)
        parts.hour = number(yearDigits + 4, 2)
        parts.minute = number(yearDigits + 6, 2)
        parts.second = number(yearDigits + 8, 2)
        var calendar = Calendar(identifier: .gregorian)
        guard let zone = TimeZone(secondsFromGMT: 0) else { return nil }
        calendar.timeZone = zone
        guard parts.isValidDate(in: calendar) else { return nil }
        return calendar.date(from: parts)
    }
}

/// Reads definite-length DER elements one after the other.
struct DERReader {
    struct Element {
        let tag: UInt8
        let content: ArraySlice<UInt8>
        /// With its tag and length.
        let encoded: ArraySlice<UInt8>
    }

    static let integer: UInt8 = 0x02
    static let objectIdentifier: UInt8 = 0x06
    static let sequence: UInt8 = 0x30
    static let set: UInt8 = 0x31
    static let version: UInt8 = 0xA0

    private var rest: ArraySlice<UInt8>

    init(_ bytes: ArraySlice<UInt8>) { rest = bytes }

    var isAtEnd: Bool { rest.isEmpty }
    var nextTag: UInt8? { rest.first }

    mutating func element() -> Element? {
        guard rest.count >= 2, let tag = rest.first, tag & 0x1F != 0x1F else { return nil }
        let first = rest[rest.startIndex + 1]
        var header = 2
        var length = Int(first)
        if first >= 0x80 {
            // The shortest form only, and no more than two length bytes.
            let count = Int(first & 0x7F)
            guard (1...2).contains(count), rest.count >= 2 + count else { return nil }
            length = rest[(rest.startIndex + 2)..<(rest.startIndex + 2 + count)].reduce(0) { $0 << 8 | Int($1) }
            guard length >= (count == 1 ? 0x80 : 0x100) else { return nil }
            header += count
        }
        guard rest.count - header >= length else { return nil }
        let start = rest.startIndex
        let end = start + header + length
        defer { rest = rest[end...] }
        return Element(tag: tag, content: rest[(start + header)..<end], encoded: rest[start..<end])
    }

    mutating func enter(_ tag: UInt8) -> DERReader? {
        guard nextTag == tag, let element = element() else { return nil }
        return DERReader(element.content)
    }
}

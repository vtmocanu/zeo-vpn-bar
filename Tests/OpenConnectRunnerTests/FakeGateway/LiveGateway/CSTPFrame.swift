/// A checked CSTP frame header: magic, type and length are validated, and the
/// length bounded, before any payload byte is read.
public struct LiveCSTPHeader: Sendable, Equatable {
    public enum Kind: UInt8, Sendable {
        case data = 0
        case dpdRequest = 3
        case dpdResponse = 4
        case disconnect = 5
        case keepalive = 7
        case compressed = 8
    }

    public static let size = 8
    public let kind: Kind
    public let length: Int

    public init(kind: Kind, length: Int) {
        self.kind = kind
        self.length = length
    }

    public static func parse(_ bytes: [UInt8], maximumLength: Int) -> LiveCSTPHeader? {
        guard bytes.count == size, bytes[0] == UInt8(ascii: "S"), bytes[1] == UInt8(ascii: "T"),
              bytes[2] == UInt8(ascii: "F"), bytes[3] == 1, bytes[7] == 0,
              let kind = Kind(rawValue: bytes[6]) else { return nil }
        let length = Int(bytes[4]) << 8 | Int(bytes[5])
        guard length <= maximumLength else { return nil }
        return LiveCSTPHeader(kind: kind, length: length)
    }

    public static func encode(_ kind: Kind, length: Int = 0) -> [UInt8] {
        [UInt8(ascii: "S"), UInt8(ascii: "T"), UInt8(ascii: "F"), 1,
         UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length), kind.rawValue, 0]
    }
}

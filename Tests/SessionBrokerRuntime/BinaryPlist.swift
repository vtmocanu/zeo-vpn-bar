import Foundation

/// One value of a binary property list. `uid` is the keyed-archiver object
/// reference that Foundation's own reader returns as an opaque type.
public indirect enum PlistValue: Equatable, Sendable {
    case null
    case bool(Bool)
    case integer(Int64)
    /// A 16-byte integer: the format's way to store an unsigned value above
    /// `Int64.max` (the high half must be zero).
    case unsignedInteger(UInt64)
    case real(Double)
    case date(Double)
    case data([UInt8])
    case string(String)
    case uid(UInt64)
    case array([PlistValue])
    case dictionary([String: PlistValue])
}

public enum BinaryPlistFailure: Error, Equatable, Sendable {
    case oversize
    case malformed(String)
}

/// A strict reader for `bplist00` files: every offset, length and reference
/// is bounds-checked, each object is decoded once (shared references reuse
/// the result), a reference cycle or excessive nesting is refused, and so are
/// sets, duplicate dictionary keys and non-string keys.
public enum BinaryPlist {
    public static let maximumBytes = 16 * 1024 * 1024
    static let maximumDepth = 64
    static let maximumObjects = 1 << 20

    public static func parse(_ bytes: [UInt8]) throws -> PlistValue {
        guard bytes.count <= maximumBytes else { throw BinaryPlistFailure.oversize }
        var reader = try Reader(bytes)
        return try reader.object(reader.top, depth: 0)
    }

    private struct Reader {
        let bytes: [UInt8]
        let offsetSize: Int
        let referenceSize: Int
        let count: Int
        let top: Int
        let tableOffset: Int
        var decoded: [Int: PlistValue] = [:]
        var inProgress: Set<Int> = []

        init(_ bytes: [UInt8]) throws {
            self.bytes = bytes
            let header = Array("bplist00".utf8)
            guard bytes.count >= header.count + 32, Array(bytes[0..<header.count]) == header else {
                throw BinaryPlistFailure.malformed("header")
            }
            let trailer = bytes.count - 32
            offsetSize = Int(bytes[trailer + 6])
            referenceSize = Int(bytes[trailer + 7])
            guard (1...8).contains(offsetSize), (1...8).contains(referenceSize) else {
                throw BinaryPlistFailure.malformed("trailer sizes")
            }
            guard let count = Self.unsigned(bytes, at: trailer + 8, size: 8),
                  let top = Self.unsigned(bytes, at: trailer + 16, size: 8),
                  let table = Self.unsigned(bytes, at: trailer + 24, size: 8),
                  count > 0, count <= UInt64(BinaryPlist.maximumObjects), top < count,
                  table >= UInt64(header.count), table <= UInt64(trailer) else {
                throw BinaryPlistFailure.malformed("trailer")
            }
            // The table must fit between its offset and the trailer.
            let (tableBytes, overflow) = Int(count).multipliedReportingOverflow(by: offsetSize)
            guard !overflow, Int(table) + tableBytes <= trailer else { throw BinaryPlistFailure.malformed("offset table") }
            self.count = Int(count)
            self.top = Int(top)
            self.tableOffset = Int(table)
        }

        /// Big-endian unsigned integer of `size` bytes, nil past the end.
        static func unsigned(_ bytes: [UInt8], at offset: Int, size: Int) -> UInt64? {
            guard offset >= 0, size >= 1, size <= 8, offset <= bytes.count - size else { return nil }
            var value: UInt64 = 0
            for index in offset..<(offset + size) { value = value << 8 | UInt64(bytes[index]) }
            return value
        }

        func offset(of index: Int) throws -> Int {
            guard index >= 0, index < count,
                  let value = Self.unsigned(bytes, at: tableOffset + index * offsetSize, size: offsetSize),
                  value >= 8, value < UInt64(tableOffset) else {
                throw BinaryPlistFailure.malformed("object offset")
            }
            return Int(value)
        }

        mutating func object(_ index: Int, depth: Int) throws -> PlistValue {
            if let done = decoded[index] { return done }
            guard depth <= BinaryPlist.maximumDepth else { throw BinaryPlistFailure.malformed("nesting") }
            guard !inProgress.contains(index) else { throw BinaryPlistFailure.malformed("reference cycle") }
            inProgress.insert(index)
            defer { inProgress.remove(index) }
            let value = try decode(at: try offset(of: index), depth: depth)
            decoded[index] = value
            return value
        }

        /// The length in a marker's low nibble, or the integer object after it
        /// when the nibble is 0xF. Returns the length and where content starts.
        func extent(marker: UInt8, at position: Int) throws -> (Int, Int) {
            let nibble = Int(marker & 0x0F)
            guard nibble == 0x0F else { return (nibble, position + 1) }
            let next = position + 1
            guard next < tableOffset else { throw BinaryPlistFailure.malformed("length") }
            let lengthMarker = bytes[next]
            guard lengthMarker & 0xF0 == 0x10 else { throw BinaryPlistFailure.malformed("length marker") }
            let size = 1 << Int(lengthMarker & 0x0F)
            guard size <= 8, let value = Self.unsigned(bytes, at: next + 1, size: size),
                  value <= UInt64(BinaryPlist.maximumBytes) else {
                throw BinaryPlistFailure.malformed("length")
            }
            return (Int(value), next + 1 + size)
        }

        /// Content of `length` bytes at `start`, inside the object area.
        func content(_ start: Int, _ length: Int) throws -> ArraySlice<UInt8> {
            guard length >= 0, start >= 8, start <= tableOffset, length <= tableOffset - start else {
                throw BinaryPlistFailure.malformed("content bounds")
            }
            return bytes[start..<(start + length)]
        }

        func references(_ start: Int, _ count: Int) throws -> [Int] {
            let (total, overflow) = count.multipliedReportingOverflow(by: referenceSize)
            guard !overflow else { throw BinaryPlistFailure.malformed("references") }
            let slice = try content(start, total)
            var result: [Int] = []
            result.reserveCapacity(count)
            var position = slice.startIndex
            while position < slice.endIndex {
                guard let value = Self.unsigned(bytes, at: position, size: referenceSize), value < UInt64(self.count) else {
                    throw BinaryPlistFailure.malformed("reference")
                }
                result.append(Int(value))
                position += referenceSize
            }
            return result
        }

        mutating func decode(at position: Int, depth: Int) throws -> PlistValue {
            guard position < tableOffset else { throw BinaryPlistFailure.malformed("object offset") }
            let marker = bytes[position]
            switch marker >> 4 {
            case 0x0:
                switch marker {
                case 0x00: return .null
                case 0x08: return .bool(false)
                case 0x09: return .bool(true)
                default: throw BinaryPlistFailure.malformed("marker")
                }
            case 0x1:
                let size = 1 << Int(marker & 0x0F)
                if size == 16 {
                    let raw = Array(try content(position + 1, 16))
                    guard Self.unsigned(raw, at: 0, size: 8) == 0, let low = Self.unsigned(raw, at: 8, size: 8) else {
                        throw BinaryPlistFailure.malformed("integer")
                    }
                    return low <= UInt64(Int64.max) ? .integer(Int64(low)) : .unsignedInteger(low)
                }
                guard size <= 8 else { throw BinaryPlistFailure.malformed("integer size") }
                let raw = Array(try content(position + 1, size))
                guard let value = Self.unsigned(raw, at: 0, size: size) else { throw BinaryPlistFailure.malformed("integer") }
                // Sizes below 8 are unsigned; 8 bytes is two's complement.
                return .integer(size == 8 ? Int64(bitPattern: value) : Int64(value))
            case 0x2:
                let size = 1 << Int(marker & 0x0F)
                let raw = Array(try content(position + 1, size))
                switch size {
                case 4: return .real(Double(Float(bitPattern: UInt32(Self.unsigned(raw, at: 0, size: 4)!))))
                case 8: return .real(Double(bitPattern: Self.unsigned(raw, at: 0, size: 8)!))
                default: throw BinaryPlistFailure.malformed("real size")
                }
            case 0x3:
                guard marker == 0x33 else { throw BinaryPlistFailure.malformed("date") }
                let raw = Array(try content(position + 1, 8))
                return .date(Double(bitPattern: Self.unsigned(raw, at: 0, size: 8)!))
            case 0x4:
                let (length, start) = try extent(marker: marker, at: position)
                return .data(Array(try content(start, length)))
            case 0x5:
                let (length, start) = try extent(marker: marker, at: position)
                let raw = try content(start, length)
                guard raw.allSatisfy({ $0 < 0x80 }) else { throw BinaryPlistFailure.malformed("ASCII string") }
                return .string(String(decoding: raw, as: UTF8.self))
            case 0x6:
                let (units, start) = try extent(marker: marker, at: position)
                let (byteCount, overflow) = units.multipliedReportingOverflow(by: 2)
                guard !overflow else { throw BinaryPlistFailure.malformed("UTF-16 string") }
                let raw = Array(try content(start, byteCount))
                var codeUnits: [UInt16] = []
                codeUnits.reserveCapacity(units)
                for index in stride(from: 0, to: raw.count, by: 2) {
                    codeUnits.append(UInt16(raw[index]) << 8 | UInt16(raw[index + 1]))
                }
                guard let text = String(validatingUTF16: codeUnits) else { throw BinaryPlistFailure.malformed("UTF-16 string") }
                return .string(text)
            case 0x8:
                let size = Int(marker & 0x0F) + 1
                guard size <= 8 else { throw BinaryPlistFailure.malformed("uid size") }
                let raw = Array(try content(position + 1, size))
                return .uid(Self.unsigned(raw, at: 0, size: size)!)
            case 0xA:
                let (itemCount, start) = try extent(marker: marker, at: position)
                var items: [PlistValue] = []
                items.reserveCapacity(itemCount)
                for reference in try references(start, itemCount) {
                    items.append(try object(reference, depth: depth + 1))
                }
                return .array(items)
            case 0xD:
                let (itemCount, start) = try extent(marker: marker, at: position)
                let (keyBytes, overflow) = itemCount.multipliedReportingOverflow(by: referenceSize)
                guard !overflow else { throw BinaryPlistFailure.malformed("dictionary") }
                let keys = try references(start, itemCount)
                let values = try references(start + keyBytes, itemCount)
                var result: [String: PlistValue] = [:]
                for (key, value) in zip(keys, values) {
                    guard case .string(let name) = try object(key, depth: depth + 1) else {
                        throw BinaryPlistFailure.malformed("dictionary key")
                    }
                    guard result[name] == nil else { throw BinaryPlistFailure.malformed("duplicate key") }
                    result[name] = try object(value, depth: depth + 1)
                }
                return .dictionary(result)
            default:
                throw BinaryPlistFailure.malformed("marker")
            }
        }
    }
}

extension String {
    /// Nil when the code units hold an unpaired surrogate.
    init?(validatingUTF16 units: [UInt16]) {
        var text = ""
        var iterator = units.makeIterator()
        var decoder = UTF16()
        loop: while true {
            switch decoder.decode(&iterator) {
            case .scalarValue(let scalar): text.unicodeScalars.append(scalar)
            case .emptyInput: break loop
            case .error: return nil
            }
        }
        self = text
    }
}

/// Steps through the outer structure of DER data. It copies nothing, so it may
/// look at a private key.
struct DERReader {
    static let integer: UInt8 = 0x02, bits: UInt8 = 0x03, octets: UInt8 = 0x04, identifier: UInt8 = 0x06, sequence: UInt8 = 0x30

    private var rest: Slice<UnsafeRawBufferPointer>

    init(_ bytes: UnsafeRawBufferPointer) { rest = bytes[...] }
    private init(_ rest: Slice<UnsafeRawBufferPointer>) { self.rest = rest }

    var isAtEnd: Bool { rest.isEmpty }

    /// The next element with any tag. Nil at the end or for a broken length.
    mutating func next() -> (tag: UInt8, content: Slice<UnsafeRawBufferPointer>)? {
        guard rest.count >= 2 else { return nil }
        let tag = rest[rest.startIndex]
        var position = rest.startIndex + 2
        var length = Int(rest[rest.startIndex + 1])
        if length >= 0x80 {
            let digits = length - 0x80
            guard (1...3).contains(digits), rest.endIndex - position >= digits else { return nil }
            length = rest[position..<position + digits].reduce(0) { $0 << 8 | Int($1) }
            position += digits
        }
        guard rest.endIndex - position >= length else { return nil }
        let content = rest[position..<position + length]
        rest = rest[(position + length)...]
        return (tag, content)
    }

    mutating func next(_ tag: UInt8) -> Slice<UnsafeRawBufferPointer>? {
        guard let element = next(), element.tag == tag else { return nil }
        return element.content
    }

    mutating func enter(_ tag: UInt8) -> DERReader? { next(tag).map(DERReader.init) }
}

/// Looks at a private key as far as its outer structure tells. Nothing is
/// computed with the key.
enum KeyShape {
    case rsa(modulus: Slice<UnsafeRawBufferPointer>)
    /// What follows the private number; the public point may be in it.
    case curve(rest: DERReader)
    /// Whole, but of a kind that is not compared here.
    case other

    /// `bytes` is the content of a PKCS#8, PKCS#1 or SEC 1 block. Nil when it
    /// is none of them, or cut.
    init?(_ bytes: UnsafeRawBufferPointer) {
        var outer = DERReader(bytes)
        guard var key = outer.enter(DERReader.sequence), outer.isAtEnd, key.next(DERReader.integer) != nil,
              let second = key.next() else { return nil }
        guard second.tag == DERReader.sequence else {
            guard let shape = KeyShape(second, rest: key) else { return nil }
            self = shape
            return
        }
        // PKCS#8: the algorithm, then the key itself.
        guard let inner = key.next(DERReader.octets), !inner.isEmpty else { return nil }
        var nested = DERReader(UnsafeRawBufferPointer(rebasing: inner))
        guard var plain = nested.enter(DERReader.sequence) else {
            self = .other
            return
        }
        guard nested.isAtEnd, plain.next(DERReader.integer) != nil, let value = plain.next() else { return nil }
        self = KeyShape(value, rest: plain) ?? .other
    }

    private init?(_ first: (tag: UInt8, content: Slice<UnsafeRawBufferPointer>), rest: DERReader) {
        switch first.tag {
        case DERReader.integer: self = .rsa(modulus: first.content)
        case DERReader.octets: self = .curve(rest: rest)
        default: return nil
        }
    }

    /// Whether an encrypted PKCS#8 block is whole: the method, then the data.
    static func isEncryptedKey(_ bytes: UnsafeRawBufferPointer) -> Bool {
        var outer = DERReader(bytes)
        guard var key = outer.enter(DERReader.sequence), outer.isAtEnd, key.next(DERReader.sequence) != nil,
              let data = key.next(DERReader.octets) else { return false }
        return !data.isEmpty && key.isAtEnd
    }

    /// `publicKey` is the system's form of a certificate's key: PKCS#1 for
    /// RSA, the point for a curve. Nil when it cannot be told.
    func matches(publicKey: UnsafeRawBufferPointer) -> Bool? {
        switch self {
        case .rsa(let own):
            var outer = DERReader(publicKey)
            guard var key = outer.enter(DERReader.sequence), let modulus = key.next(DERReader.integer) else { return false }
            return modulus.elementsEqual(own)
        case .curve(var rest):
            // The point is optional: [1] { BIT STRING }.
            while let element = rest.next() {
                guard element.tag == 0xA1 else { continue }
                var nested = DERReader(UnsafeRawBufferPointer(rebasing: element.content))
                guard let bits = nested.next(0x03), bits.first == 0 else { return nil }
                return bits.dropFirst().elementsEqual(publicKey)
            }
            return nil
        case .other: return nil
        }
    }
}

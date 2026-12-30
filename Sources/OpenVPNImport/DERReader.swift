/// Steps through the outer structure of DER data. It copies nothing, so it may
/// look at a private key.
struct DERReader {
    static let integer: UInt8 = 0x02, octets: UInt8 = 0x04, identifier: UInt8 = 0x06, sequence: UInt8 = 0x30

    private var rest: Slice<UnsafeRawBufferPointer>

    init(_ bytes: UnsafeRawBufferPointer) { rest = bytes[...] }
    private init(_ rest: Slice<UnsafeRawBufferPointer>) { self.rest = rest }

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

/// Compares a private key with a certificate's public key, as far as the outer
/// structure tells. Nothing is computed with the key.
enum KeyMatch {
    /// `privateKey` is the content of a PKCS#8, PKCS#1 or SEC 1 block,
    /// `publicKey` the system's form of the certificate's key: PKCS#1 for RSA,
    /// the point for an elliptic curve. Nil when it cannot be told.
    static func matches(privateKey: UnsafeRawBufferPointer, publicKey: UnsafeRawBufferPointer) -> Bool? {
        var outer = DERReader(privateKey)
        guard var key = outer.enter(DERReader.sequence), key.next(DERReader.integer) != nil, let second = key.next() else {
            return nil
        }
        switch second.tag {
        case DERReader.sequence:
            // PKCS#8: the algorithm, then the key itself.
            guard let inner = key.next(DERReader.octets) else { return nil }
            var nested = DERReader(UnsafeRawBufferPointer(rebasing: inner))
            guard var plain = nested.enter(DERReader.sequence), plain.next(DERReader.integer) != nil,
                  let value = plain.next(), value.tag != DERReader.sequence else { return nil }
            return compare(value, rest: &plain, with: publicKey)
        default:
            return compare(second, rest: &key, with: publicKey)
        }
    }

    private static func compare(
        _ first: (tag: UInt8, content: Slice<UnsafeRawBufferPointer>), rest: inout DERReader, with publicKey: UnsafeRawBufferPointer
    ) -> Bool? {
        switch first.tag {
        case DERReader.integer:
            var outer = DERReader(publicKey)
            guard var key = outer.enter(DERReader.sequence), let modulus = key.next(DERReader.integer) else { return false }
            return modulus.elementsEqual(first.content)
        case DERReader.octets:
            // The point is optional: [1] { BIT STRING }.
            while let element = rest.next() {
                guard element.tag == 0xA1 else { continue }
                var nested = DERReader(UnsafeRawBufferPointer(rebasing: element.content))
                guard let bits = nested.next(0x03), bits.first == 0 else { return nil }
                return bits.dropFirst().elementsEqual(publicKey)
            }
            return nil
        default: return nil
        }
    }
}

/// One HTTP request as the fixture accepts it.
public struct LiveHTTPRequest: Sendable, Equatable {
    public enum Method: String, Sendable { case get = "GET", post = "POST", connect = "CONNECT" }
    public struct Header: Sendable, Equatable {
        public let name: String
        public let value: String
    }

    public let method: Method
    public let path: String
    public let headers: [Header]
    public let body: [UInt8]

    public func values(of name: String) -> [String] {
        let wanted = name.lowercased()
        return headers.filter { $0.name.lowercased() == wanted }.map(\.value)
    }

    /// Every cookie pair from every Cookie header, later pairs winning.
    public var cookies: [String: String] {
        var result: [String: String] = [:]
        for header in values(of: "Cookie") {
            for pair in header.split(separator: ";") {
                let trimmed = pair.trimmingSpaces
                guard let equals = trimmed.firstIndex(of: "=") else { continue }
                result[String(trimmed[..<equals])] = String(trimmed[trimmed.index(after: equals)...])
            }
        }
        return result
    }
}

public enum LiveHTTPParseResult: Sendable, Equatable {
    case incomplete
    case complete(LiveHTTPRequest)
    case invalid
}

/// Validates framing rather than searching it: one request line, CRLF-only
/// header lines within a count, at most one decimal Content-Length within the
/// byte cap, no Transfer-Encoding, and no bytes after the declared body.
public enum LiveHTTPRequestParser {
    /// The only CONNECT target: the tunnel path.
    public static let tunnelPath = "/CSCOSSLC/tunnel"
    static let maximumTargetBytes = 2_048

    public static func parse(_ bytes: [UInt8], limits: LiveGatewayLimits) -> LiveHTTPParseResult {
        guard bytes.count <= limits.requestBytes else { return .invalid }
        guard let end = headEnd(bytes) else {
            // Fail early on a bare CR or LF so a client cannot hold a slot
            // with framing that can never become valid.
            if hasBareLineBreak(bytes[...], allowTrailingCR: true) { return .invalid }
            return bytes.count == limits.requestBytes ? .invalid : .incomplete
        }
        let head = bytes[..<end]
        guard !hasBareLineBreak(head, allowTrailingCR: false) else { return .invalid }
        var lines = split(head)
        guard !lines.isEmpty else { return .invalid }
        let requestLine = lines.removeFirst()
        guard let (method, path) = parseRequestLine(requestLine) else { return .invalid }
        guard lines.count <= limits.headerCount else { return .invalid }
        var headers: [LiveHTTPRequest.Header] = []
        for line in lines {
            guard let header = parseHeader(line) else { return .invalid }
            headers.append(header)
        }
        let request = LiveHTTPRequest(method: method, path: path, headers: headers, body: [])
        guard request.values(of: "Transfer-Encoding").isEmpty else { return .invalid }
        let lengths = request.values(of: "Content-Length")
        guard lengths.count <= 1 else { return .invalid }
        var bodyLength = 0
        if let text = lengths.first {
            guard let value = decimal(text) else { return .invalid }
            bodyLength = value
        }
        if method == .connect && bodyLength != 0 { return .invalid }
        let total = end + 4 + bodyLength
        guard total <= limits.requestBytes else { return .invalid }
        if bytes.count < total { return .incomplete }
        guard bytes.count == total else { return .invalid }
        return .complete(LiveHTTPRequest(method: method, path: path, headers: headers, body: Array(bytes[(end + 4)...])))
    }

    private static func headEnd(_ bytes: [UInt8]) -> Int? {
        guard bytes.count >= 4 else { return nil }
        for index in 0...(bytes.count - 4)
        where bytes[index] == 13 && bytes[index + 1] == 10 && bytes[index + 2] == 13 && bytes[index + 3] == 10 {
            return index
        }
        return nil
    }

    /// A CR must be followed by LF and an LF preceded by CR. A CR as the
    /// last byte of a partial buffer may still be completed.
    private static func hasBareLineBreak(_ bytes: ArraySlice<UInt8>, allowTrailingCR: Bool) -> Bool {
        var index = bytes.startIndex
        while index < bytes.endIndex {
            let byte = bytes[index]
            if byte == 13 {
                let next = bytes.index(after: index)
                if next == bytes.endIndex { return !allowTrailingCR }
                if bytes[next] != 10 { return true }
            } else if byte == 10 {
                if index == bytes.startIndex || bytes[bytes.index(before: index)] != 13 { return true }
            }
            index = bytes.index(after: index)
        }
        return false
    }

    private static func split(_ head: ArraySlice<UInt8>) -> [ArraySlice<UInt8>] {
        var lines: [ArraySlice<UInt8>] = []
        var start = head.startIndex
        var index = head.startIndex
        while index < head.endIndex {
            if head[index] == 13 {
                lines.append(head[start..<index])
                index += 2
                start = index
            } else {
                index += 1
            }
        }
        lines.append(head[start..<head.endIndex])
        return lines
    }

    private static func parseRequestLine(_ line: ArraySlice<UInt8>) -> (LiveHTTPRequest.Method, String)? {
        let parts = line.split(separator: 32, omittingEmptySubsequences: false)
        guard parts.count == 3,
              let methodText = ascii(parts[0]), let method = LiveHTTPRequest.Method(rawValue: methodText),
              let target = ascii(parts[1]), let version = ascii(parts[2]),
              version == "HTTP/1.1" || version == "HTTP/1.0",
              target.utf8.count <= maximumTargetBytes,
              target.utf8.allSatisfy({ (0x21...0x7e).contains($0) }) else { return nil }
        switch method {
        case .get, .post: guard target.hasPrefix("/") else { return nil }
        case .connect: guard target == tunnelPath else { return nil }
        }
        return (method, target)
    }

    private static func parseHeader(_ line: ArraySlice<UInt8>) -> LiveHTTPRequest.Header? {
        guard let colon = line.firstIndex(of: 58), colon > line.startIndex else { return nil }
        let name = line[line.startIndex..<colon]
        guard name.allSatisfy(isTokenByte) else { return nil }
        var value = line[line.index(after: colon)...]
        while let first = value.first, first == 32 || first == 9 { value = value.dropFirst() }
        while let last = value.last, last == 32 || last == 9 { value = value.dropLast() }
        guard value.allSatisfy({ $0 == 9 || (0x20...0x7e).contains($0) || $0 >= 0x80 }),
              let nameText = ascii(name) else { return nil }
        return LiveHTTPRequest.Header(name: nameText, value: String(decoding: value, as: UTF8.self))
    }

    private static func isTokenByte(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "A")...UInt8(ascii: "Z"):
            true
        default:
            "!#$%&'*+-.^_`|~".utf8.contains(byte)
        }
    }

    /// Decimal digits only: no sign, no space, no hex, at most ten digits.
    private static func decimal(_ text: String) -> Int? {
        guard !text.isEmpty, text.utf8.count <= 10,
              text.utf8.allSatisfy({ (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }) else { return nil }
        return Int(text)
    }

    private static func ascii(_ bytes: ArraySlice<UInt8>) -> String? {
        guard bytes.allSatisfy({ $0 < 0x80 }) else { return nil }
        return String(decoding: bytes, as: UTF8.self)
    }
}

extension StringProtocol {
    var trimmingSpaces: Substring {
        var text = self[...]
        while text.first == " " || text.first == "\t" { text = text.dropFirst() }
        while text.last == " " || text.last == "\t" { text = text.dropLast() }
        return Substring(text)
    }
}

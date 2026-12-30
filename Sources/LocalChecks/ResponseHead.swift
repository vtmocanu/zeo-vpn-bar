/// Reads the beginning of an answer to one HTTP request, up to the end of the
/// final header. Everything in it is untrusted, and only the status and the
/// `Location` lines are kept.
struct ResponseHead {
    static let maximumBytes = 16 * 1024
    /// Answers from 100 to 199 before the final one.
    static let maximumInterim = 4

    enum Progress: Equatable {
        case incomplete
        case answer(status: Int, locations: [String])
        case invalid
    }

    private var count = 0
    private var line: [UInt8] = []
    private var interim = 0
    /// Nil until the status line of the answer that is being read.
    private var status: Int?
    private var locations: [String] = []
    private var lastWasLocation = false

    /// Whether anything arrived.
    var hasBegun: Bool { count > 0 }

    /// Takes the next bytes. Do not call it again after an end.
    mutating func read(_ bytes: some Sequence<UInt8>) -> Progress {
        for byte in bytes {
            count += 1
            guard count <= Self.maximumBytes else { return .invalid }
            guard byte == UInt8(ascii: "\n") else {
                line.append(byte)
                continue
            }
            if line.last == UInt8(ascii: "\r") { line.removeLast() }
            let progress = endLine()
            guard progress == .incomplete else { return progress }
            line.removeAll(keepingCapacity: true)
        }
        return .incomplete
    }

    private mutating func endLine() -> Progress {
        guard !line.contains(where: { $0 == UInt8(ascii: "\r") || $0 == 0 }) else { return .invalid }
        guard let status else {
            guard let status = Self.status(line) else { return .invalid }
            // The check never asks to switch to another protocol.
            guard status != 101 else { return .invalid }
            self.status = status
            return .incomplete
        }
        guard line.isEmpty else { return takeHeader() ? .incomplete : .invalid }
        guard status < 200 else { return .answer(status: status, locations: locations) }
        interim += 1
        guard interim <= Self.maximumInterim else { return .invalid }
        (self.status, locations, lastWasLocation) = (nil, [], false)
        return .incomplete
    }

    /// `HTTP/1.0` or `HTTP/1.1`, a space, three digits, then the end or a space
    /// and any words.
    private static func status(_ line: [UInt8]) -> Int? {
        guard line.starts(with: "HTTP/1.0 ".utf8) || line.starts(with: "HTTP/1.1 ".utf8), line.count >= 12,
              line.count == 12 || line[12] == UInt8(ascii: " "), line[9..<12].allSatisfy({ (48...57).contains($0) })
        else { return nil }
        let status = line[9..<12].reduce(0) { $0 * 10 + Int($1 - 48) }
        return (100...599).contains(status) ? status : nil
    }

    private mutating func takeHeader() -> Bool {
        if line[0] == UInt8(ascii: " ") || line[0] == UInt8(ascii: "\t") {
            // The old way to go on with a line. A target in two parts is not
            // put together: like two targets, it names none.
            if lastWasLocation { locations.append("") }
            return true
        }
        guard let colon = line.firstIndex(of: UInt8(ascii: ":")), colon > 0,
              line[..<colon].allSatisfy({ $0 > 0x20 && $0 < 0x7F })
        else { return false }
        lastWasLocation = String(decoding: line[..<colon], as: UTF8.self).lowercased() == "location"
        if lastWasLocation {
            let isBlank = { (byte: UInt8) in byte == UInt8(ascii: " ") || byte == UInt8(ascii: "\t") }
            let value = line[(colon + 1)...].drop(while: isBlank)
            let end = value.lastIndex { !isBlank($0) }.map { $0 + 1 } ?? value.startIndex
            locations.append(String(decoding: value[value.startIndex..<end], as: UTF8.self))
        }
        return true
    }
}

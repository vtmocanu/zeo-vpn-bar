import VPNCore

/// One option of the file with its words, or one embedded block.
struct ConfigurationItem {
    let line: Int
    let words: [String]
    /// Where an embedded block's content is in the file. The words are then
    /// only its name. The content of a secret block is never made a string.
    var block: Range<Int>?
    /// Which `<connection>` the option is in.
    var connection: Int?

    var name: String { words[0] }
    var arguments: ArraySlice<String> { words.dropFirst() }
}

/// Splits a file into options and blocks. Knows nothing about their meaning.
struct ConfigurationLines {
    static let maximumFileBytes = 256 * 1_024
    static let maximumLines = 2_000
    static let maximumLineBytes = 1_024

    private(set) var items: [ConfigurationItem] = []
    private(set) var connections = 0
    private(set) var refusals: [OpenVPNRefusal] = []

    init(_ bytes: UnsafeRawBufferPointer) throws(OpenVPNRefusal) {
        guard bytes.count <= Self.maximumFileBytes else { throw OpenVPNRefusal(.fileTooLarge) }
        var position = bytes.starts(with: [0xEF, 0xBB, 0xBF]) ? 3 : 0
        var number = 0
        var open: (name: String, line: Int, start: Int)?
        var connection: (index: Int, line: Int)?

        while position < bytes.count {
            number += 1
            guard number <= Self.maximumLines else { throw OpenVPNRefusal(.tooManyLines) }
            let start = position
            let end = bytes[start...].firstIndex(of: 0x0A) ?? bytes.count
            position = end + 1
            var content = bytes[start..<end]
            if content.last == 0x0D { content = content.dropLast() }

            if let block = open {
                if Self.isEnd(content, of: block.name) {
                    items.append(ConfigurationItem(
                        line: block.line, words: [block.name], block: block.start..<start, connection: connection?.index))
                    open = nil
                }
                continue
            }
            guard content.count <= Self.maximumLineBytes else { throw OpenVPNRefusal(.lineTooLong, line: number) }
            guard let text = String(validating: content, as: UTF8.self),
                  !text.unicodeScalars.contains(where: { Self.isControl($0) && $0 != "\t" })
            else { throw OpenVPNRefusal(.notText, line: number) }
            guard var words = Self.words(text) else {
                refusals.append(OpenVPNRefusal(.brokenQuotes, line: number))
                continue
            }
            guard let first = words.first else { continue }

            if words.count == 1, first.hasPrefix("<"), first.hasSuffix(">"), first.count > 2 {
                let name = String(first.dropFirst().dropLast())
                if name == "connection", connection == nil {
                    connection = (connections, number)
                    connections += 1
                } else if name == "/connection", connection != nil {
                    connection = nil
                } else if name == "connection" || name.hasPrefix("/") {
                    refusals.append(OpenVPNRefusal(.unclosedBlock, option: "connection", line: number))
                } else {
                    open = (name, number, position)
                }
                continue
            }
            if first.hasPrefix("--") { words[0] = String(first.dropFirst(2)) }
            items.append(ConfigurationItem(line: number, words: words, connection: connection?.index))
        }
        if let open { throw OpenVPNRefusal(.unclosedBlock, option: open.name, line: open.line) }
        if let connection { throw OpenVPNRefusal(.unclosedBlock, option: "connection", line: connection.line) }
    }

    private static func isControl(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.properties.generalCategory {
        case .control, .lineSeparator, .paragraphSeparator: true
        default: false
        }
    }

    private static func isEnd(_ line: Slice<UnsafeRawBufferPointer>, of name: String) -> Bool {
        let isSpace = { (byte: UInt8) in byte == 0x20 || byte == 0x09 }
        let trimmed = line.drop(while: isSpace)
        let end = trimmed.lastIndex { !isSpace($0) }.map { trimmed[...$0] } ?? trimmed[trimmed.endIndex...]
        return end.elementsEqual("</\(name)>".utf8)
    }

    /// The words of a line by the rules of the file format: a comment starts
    /// with # or ; at the start of a word, double quotes and bare words know
    /// the backslash, single quotes do not. Nil when a quote or a backslash is
    /// left open.
    static func words(_ line: String) -> [String]? {
        enum State { case between, bare, single, double }
        var state = State.between
        var words: [String] = []
        var word = ""
        var escaped = false
        for character in line.unicodeScalars {
            if escaped {
                // Only these three have a meaning after a backslash.
                guard character == "\\" || character == "\"" || character == " " else { return nil }
                word.unicodeScalars.append(character)
                escaped = false
                continue
            }
            let isSpace = character == " " || character == "\t"
            switch state {
            case .between:
                if isSpace { continue }
                if character == "#" || character == ";" { return words }
                word = ""
                switch character {
                case "'": state = .single
                case "\"": state = .double
                case "\\": (state, escaped) = (.bare, true)
                default:
                    state = .bare
                    word.unicodeScalars.append(character)
                }
            case .bare:
                if isSpace {
                    words.append(word)
                    state = .between
                } else if character == "\\" {
                    escaped = true
                } else {
                    word.unicodeScalars.append(character)
                }
            case .single, .double:
                if character == (state == .single ? "'" : "\"") {
                    words.append(word)
                    state = .between
                } else if state == .double, character == "\\" {
                    escaped = true
                } else {
                    word.unicodeScalars.append(character)
                }
            }
        }
        guard !escaped else { return nil }
        switch state {
        case .between: return words
        case .bare: return words + [word]
        case .single, .double: return nil
        }
    }
}

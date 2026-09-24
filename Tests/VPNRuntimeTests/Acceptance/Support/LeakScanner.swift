import Foundation

extension Acceptance {
    /// Finds forbidden material in text and bytes. Every probe here has a
    /// positive control in `HygieneAcceptanceTests` proving it can fire.
    struct LeakScanner {
        struct Needle {
            let label: String
            let bytes: [UInt8]
        }

        /// Secret-like needles: searched as raw bytes, UTF-8 text, hex, base64,
        /// base64url, and as a reflected byte array in `dump` output.
        var secrets: [Needle] = []
        /// Plain text needles (names, hosts, forged control sequences).
        var texts: [(label: String, text: String)] = []

        private static func hex(_ bytes: [UInt8]) -> String {
            bytes.map { String(format: "%02x", $0) }.joined()
        }

        private static func base64url(_ bytes: [UInt8]) -> String {
            Data(bytes).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }

        private static func encodings(_ bytes: [UInt8]) -> [String] {
            var forms = [hex(bytes), hex(bytes).uppercased(), Data(bytes).base64EncodedString(), base64url(bytes)]
            if let text = String(bytes: bytes, encoding: .utf8) { forms.append(text) }
            return forms
        }

        /// Whether `dump` output lists `bytes` as consecutive element lines.
        static func dumpListsBytes(_ text: String, _ bytes: [UInt8]) -> Bool {
            let values = text.split(separator: "\n").compactMap { line -> Int? in
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard trimmed.hasPrefix("- ") else { return nil }
                return Int(trimmed.dropFirst(2))
            }
            let target = bytes.map(Int.init)
            guard !target.isEmpty, values.count >= target.count else { return false }
            return (0...(values.count - target.count)).contains { Array(values[$0..<($0 + target.count)]) == target }
        }

        /// Labels of every needle found in `text`.
        func hits(inText text: String) -> [String] {
            var found: [String] = []
            for needle in secrets {
                if Self.encodings(needle.bytes).contains(where: { text.contains($0) }) || Self.dumpListsBytes(text, needle.bytes) {
                    found.append(needle.label)
                }
            }
            for needle in texts where text.contains(needle.text) {
                found.append(needle.label)
            }
            return found
        }

        /// Labels of every needle found in raw file bytes.
        func hits(inData data: Data) -> [String] {
            var found: [String] = []
            for needle in secrets {
                let forms = [needle.bytes] + Self.encodings(needle.bytes).map { Array($0.utf8) }
                if forms.contains(where: { data.range(of: Data($0)) != nil }) { found.append(needle.label) }
            }
            for needle in texts where data.range(of: Data(needle.text.utf8)) != nil {
                found.append(needle.label)
            }
            return found
        }

        /// Every textual rendering a log, diagnostic, or UI might use.
        static func renderings(_ value: Any) -> [String] {
            var dumped = ""
            dump(value, to: &dumped)
            return [String(describing: value), String(reflecting: value), dumped]
        }
    }

    /// Lines of Swift source that call a forbidden API.
    static func forbiddenCalls(in source: String, tokens: [String]) -> [String] {
        source.split(separator: "\n").compactMap { line in
            let code = line.trimmingCharacters(in: .whitespaces)
            guard !code.hasPrefix("//"), !code.hasPrefix("///") else { return nil }
            return tokens.contains(where: { code.contains($0) }) ? String(line) : nil
        }
    }

    /// Declarations that adopt an engine protocol (as opposed to declaring it).
    static func engineConformances(in source: String) -> [String] {
        let pattern = #"^\s*(?:(?:public|internal|private|fileprivate|package|open|final)\s+)*(?:class|struct|actor|enum|extension)\s+[A-Za-z_][A-Za-z0-9_.]*[^{]*:[^{]*\b(?:EngineAdapter|EngineSession)\b"#
        let regex = try! NSRegularExpression(pattern: pattern)
        return source.split(separator: "\n").map(String.init).filter { line in
            regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) != nil
        }
    }
}

/// The render boundary for stored text such as profile names and slot labels.
enum DisplayText {
    /// Replaces line and paragraph separators, controls, and format characters
    /// with U+FFFD, so a stored value cannot insert a line break or an explicit
    /// direction control. Strongly right-to-left letters pass through and
    /// still follow the bidirectional algorithm.
    static func sanitize(_ text: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .lineSeparator, .paragraphSeparator, .control, .format:
                scalars.append("\u{FFFD}")
            default:
                scalars.append(scalar)
            }
        }
        return String(scalars)
    }
}

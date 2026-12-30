/// The short text that stands for a profile in the menu bar.
public enum ProfileLabel {
    static let maximumCharacters = 2
    static let maximumBytes = 16

    /// The label `text` stands for: uppercase letters and digits, at most two
    /// characters and 16 bytes. Nil when nothing usable is left. Stored values
    /// go through this too, so a file edited by hand cannot widen the icon.
    public static func normalized(_ text: String) -> String? {
        var label = ""
        for character in text.uppercased() where isUsable(character) {
            guard label.count < maximumCharacters else { break }
            let longer = label + String(character)
            // Two characters can join into one. That is a new character, which
            // a second normalization would judge as a whole.
            guard longer.count == label.count + 1, longer.utf8.count <= maximumBytes else { break }
            label = longer
        }
        return label.isEmpty ? nil : label
    }

    /// Some invisible characters and some emoji count as letters. They would
    /// draw an empty box or a filled square.
    private static func isUsable(_ character: Character) -> Bool {
        guard let first = character.unicodeScalars.first, !first.properties.isDefaultIgnorableCodePoint,
              first.isASCII || !first.properties.isEmoji else { return false }
        return character.isLetter
            // Alone: a keycap emoji is a digit with marks.
            || (character.unicodeScalars.count == 1 && first.properties.generalCategory == .decimalNumber)
    }
}

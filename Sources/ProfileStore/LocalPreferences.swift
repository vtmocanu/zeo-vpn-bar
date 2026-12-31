import Foundation
import StrictJSON
import VPNCore

/// Why a change to the local preferences was refused.
public enum LocalPreferencesError: Error, Equatable, Sendable {
    /// A newer app version wrote the file. It is left as it is.
    case newerVersion
    /// The change would make the file larger than this version reads.
    case tooLarge
    /// Another profile already has this menu bar label.
    case labelInUse(by: ProfileID)
    /// The text has no letter or digit to use as a menu bar label.
    case invalidLabel
}

/// Settings of this Mac that are not part of a profile. A snapshot: it does
/// not follow later changes.
public struct LocalPreferences: Equatable, Sendable {
    public enum Condition: Equatable, Sendable {
        case ready
        /// The file could not be read. Every value is its default, and the
        /// file is kept aside before the first change replaces it.
        case unreadable
        /// Written by a newer app version. Every value is its default and
        /// changes are refused.
        case newerVersion
    }

    public let condition: Condition
    private let tree: LocalPreferencesTree

    init(condition: Condition, tree: LocalPreferencesTree) {
        self.condition = condition
        self.tree = tree
    }

    /// Whether a new connection starts by itself after this profile's
    /// connection drops. Off by default.
    public func reconnectAutomatically(_ profileID: ProfileID) -> Bool {
        tree.automaticFlag(.reconnectAutomatically, of: profileID)
    }

    /// Whether the menu bar popup leaves this profile out while it is idle.
    /// Off by default.
    public func isHiddenInPopup(_ profileID: ProfileID) -> Bool {
        tree.isHiddenInPopup(profileID)
    }

    /// The digest of the shared addresses for which the user turned off the
    /// line about these two profiles, in either order.
    public func dismissedOverlap(_ a: ProfileID, _ b: ProfileID) -> String? {
        tree.dismissedOverlap(a, b)
    }

    /// The share of all public addresses, in percent, at which the user turned
    /// off the warning about this profile.
    public func dismissedShare(of profileID: ProfileID) -> Int? {
        tree.dismissedShare(of: profileID)
    }

    public func isOn(_ preference: AppPreference) -> Bool {
        tree.appPreference(preference)
    }

    /// The schedule that the form of a new check starts with. Nil, the
    /// default, runs a check only when asked.
    public var newCheckSchedule: CheckDefinition.Schedule? { tree.newCheckSchedule }

    /// The last notice the user got about this profile's certificate, which
    /// can be one that has been replaced since.
    public func certificateNotice(of profileID: ProfileID) -> CertificateNotice? {
        tree.certificateNotice(of: profileID)
    }

    /// The menu bar labels the user chose, normalized. If two of these
    /// profiles have the same one, the first in the given order keeps it and
    /// the others count as having none.
    public func menuBarLabels(for profileIDs: [ProfileID]) -> [ProfileID: String] {
        var labels: [ProfileID: String] = [:]
        var taken: Set<String> = []
        for profileID in profileIDs {
            guard let label = tree.menuBarLabel(of: profileID).flatMap(ProfileLabel.normalized),
                  taken.insert(label).inserted else { continue }
            labels[profileID] = label
        }
        return labels
    }
}

/// The parsed file. Keys this build does not know are kept, so they survive
/// an edit.
struct LocalPreferencesTree: Equatable, Sendable {
    static let schemaVersion = 1
    static let maximumFileBytes = 256 * 1024

    /// Flags that make the app act by itself. They share one object, so a
    /// restore clears all of them, including any this build does not know.
    enum AutomaticFlag: String {
        case reconnectAutomatically
    }

    private enum Key {
        static let schemaVersion = "schemaVersion"
        static let profiles = "profiles"
        static let app = "app"
        static let automatic = "automatic"
        static let newCheckSchedule = "newCheckSchedule"
        static let menuBarLabel = "menuBarLabel"
        static let hiddenInPopup = "hiddenInPopup"
        static let dismissedOverlaps = "dismissedOverlaps"
        static let dismissedShare = "dismissedShare"
        static let certificateNotice = "certificateNotice"
        static let certificate = "certificate"
        static let stage = "stage"
    }

    enum Decoded: Equatable {
        case tree(LocalPreferencesTree)
        case newerVersion
        case invalid
    }

    private var root: [String: JSONValue]

    init() {
        root = [
            Key.schemaVersion: .number(String(Self.schemaVersion)),
            Key.app: .object([:]),
            Key.profiles: .object([:]),
        ]
    }

    static func decode(_ data: Data) -> Decoded {
        guard case .object(let root)? = try? JSONScanner.parse(
            data, maxDepth: ProfileStoreLimits.maximumNestingDepth
        ), case .number(let token)? = root[Key.schemaVersion], let version = integerValue(from: token) else {
            return .invalid
        }
        if version > schemaVersion { return .newerVersion }
        guard version == schemaVersion, isObjectOrAbsent(root[Key.app]), isObjectOrAbsent(root[Key.profiles]) else {
            return .invalid
        }
        var tree = LocalPreferencesTree()
        tree.root = root
        return .tree(tree)
    }

    func encoded() -> Data {
        var bytes: [UInt8] = []
        Self.append(.object(root), to: &bytes)
        return Data(bytes)
    }

    /// A value of the wrong type reads as the default.
    func automaticFlag(_ flag: AutomaticFlag, of profileID: ProfileID) -> Bool {
        guard case .object(let entry)? = profiles[profileID.rawValue],
              case .object(let automatic)? = entry[Key.automatic],
              case .bool(let value)? = automatic[flag.rawValue]
        else { return false }
        return value
    }

    mutating func setAutomaticFlag(_ flag: AutomaticFlag, of profileID: ProfileID, to value: Bool) {
        var entry = Self.object(profiles[profileID.rawValue])
        var automatic = Self.object(entry[Key.automatic])
        automatic[flag.rawValue] = .bool(value)
        entry[Key.automatic] = .object(automatic)
        profiles[profileID.rawValue] = .object(entry)
    }

    /// A value of the wrong type reads as the default.
    func appPreference(_ preference: AppPreference) -> Bool {
        guard case .bool(let value)? = Self.object(root[Key.app])[preference.rawValue] else {
            return preference.defaultValue
        }
        return value
    }

    mutating func setAppPreference(_ preference: AppPreference, to value: Bool) {
        var app = Self.object(root[Key.app])
        app[preference.rawValue] = .bool(value)
        root[Key.app] = .object(app)
    }

    /// In minutes. A value that this build does not know reads as absent.
    var newCheckSchedule: CheckDefinition.Schedule? {
        get {
            guard case .number(let token)? = Self.object(root[Key.app])[Key.newCheckSchedule] else { return nil }
            return integerValue(from: token).flatMap { CheckDefinition.Schedule(rawValue: $0) }
        }
        set {
            var app = Self.object(root[Key.app])
            app[Key.newCheckSchedule] = newValue.map { .number(String($0.rawValue)) }
            root[Key.app] = .object(app)
        }
    }

    /// As it is in the file. A value of the wrong type reads as absent.
    func menuBarLabel(of profileID: ProfileID) -> String? {
        guard case .object(let entry)? = profiles[profileID.rawValue],
              case .string(let label)? = entry[Key.menuBarLabel] else { return nil }
        return label
    }

    mutating func setMenuBarLabel(_ label: String?, of profileID: ProfileID) {
        var entry = Self.object(profiles[profileID.rawValue])
        entry[Key.menuBarLabel] = label.map { .string($0) }
        profiles[profileID.rawValue] = .object(entry)
    }

    /// A value of the wrong type reads as the default.
    func isHiddenInPopup(_ profileID: ProfileID) -> Bool {
        guard case .object(let entry)? = profiles[profileID.rawValue],
              case .bool(let value)? = entry[Key.hiddenInPopup] else { return false }
        return value
    }

    mutating func setHiddenInPopup(_ value: Bool, of profileID: ProfileID) {
        var entry = Self.object(profiles[profileID.rawValue])
        entry[Key.hiddenInPopup] = .bool(value)
        profiles[profileID.rawValue] = .object(entry)
    }

    /// Kept once per pair, with the profile whose ID sorts first. A value of
    /// the wrong type reads as absent.
    func dismissedOverlap(_ a: ProfileID, _ b: ProfileID) -> String? {
        let (holder, other) = Self.ordered(a, b)
        guard case .object(let entry)? = profiles[holder],
              case .string(let digest)? = Self.object(entry[Key.dismissedOverlaps])[other] else { return nil }
        return digest
    }

    mutating func setDismissedOverlap(_ digest: String, _ a: ProfileID, _ b: ProfileID) {
        let (holder, other) = Self.ordered(a, b)
        var entry = Self.object(profiles[holder])
        var dismissed = Self.object(entry[Key.dismissedOverlaps])
        dismissed[other] = .string(digest)
        entry[Key.dismissedOverlaps] = .object(dismissed)
        profiles[holder] = .object(entry)
    }

    /// A value of the wrong type reads as absent.
    func dismissedShare(of profileID: ProfileID) -> Int? {
        guard case .object(let entry)? = profiles[profileID.rawValue],
              case .number(let token)? = entry[Key.dismissedShare], let percent = integerValue(from: token),
              (0...100).contains(percent) else { return nil }
        return percent
    }

    mutating func setDismissedShare(_ percent: Int, of profileID: ProfileID) {
        var entry = Self.object(profiles[profileID.rawValue])
        entry[Key.dismissedShare] = .number(String(percent))
        profiles[profileID.rawValue] = .object(entry)
    }

    private static func ordered(_ a: ProfileID, _ b: ProfileID) -> (holder: String, other: String) {
        a.rawValue < b.rawValue ? (a.rawValue, b.rawValue) : (b.rawValue, a.rawValue)
    }

    /// An entry that this build does not understand reads as absent.
    func certificateNotice(of profileID: ProfileID) -> CertificateNotice? {
        guard case .object(let entry)? = profiles[profileID.rawValue],
              case .object(let notice)? = entry[Key.certificateNotice],
              case .string(let certificate)? = notice[Key.certificate], let id = ClientIdentityID(rawValue: certificate),
              case .string(let name)? = notice[Key.stage], let stage = CertificateNotice.Stage(rawValue: name)
        else { return nil }
        return CertificateNotice(certificate: id, stage: stage)
    }

    mutating func setCertificateNotice(_ notice: CertificateNotice, of profileID: ProfileID) {
        var entry = Self.object(profiles[profileID.rawValue])
        entry[Key.certificateNotice] = .object([
            Key.certificate: .string(notice.certificate.rawValue), Key.stage: .string(notice.stage.rawValue),
        ])
        profiles[profileID.rawValue] = .object(entry)
    }

    mutating func removeAutomaticActions() {
        profiles = profiles.mapValues { value in
            guard case .object(var entry) = value else { return value }
            entry[Key.automatic] = nil
            return .object(entry)
        }
    }

    mutating func removeProfiles(except known: Set<String>) {
        profiles = profiles.filter { known.contains($0.key) }.mapValues { value in
            guard case .object(var entry) = value, case .object(let dismissed)? = entry[Key.dismissedOverlaps] else { return value }
            entry[Key.dismissedOverlaps] = .object(dismissed.filter { known.contains($0.key) })
            return .object(entry)
        }
    }

    private var profiles: [String: JSONValue] {
        get { Self.object(root[Key.profiles]) }
        set { root[Key.profiles] = .object(newValue) }
    }

    private static func object(_ value: JSONValue?) -> [String: JSONValue] {
        if case .object(let members)? = value { return members }
        return [:]
    }

    private static func isObjectOrAbsent(_ value: JSONValue?) -> Bool {
        switch value {
        case nil, .object?: return true
        default: return false
        }
    }

    // MARK: Encoding

    /// Compact, with sorted keys. Number tokens are written as they were read.
    private static func append(_ value: JSONValue, to out: inout [UInt8]) {
        switch value {
        case .null: out += Array("null".utf8)
        case .bool(let flag): out += Array((flag ? "true" : "false").utf8)
        case .number(let token): out += Array(token.utf8)
        case .string(let text): append(string: text, to: &out)
        case .array(let elements):
            out.append(UInt8(ascii: "["))
            for (index, element) in elements.enumerated() {
                if index > 0 { out.append(UInt8(ascii: ",")) }
                append(element, to: &out)
            }
            out.append(UInt8(ascii: "]"))
        case .object(let members):
            out.append(UInt8(ascii: "{"))
            for (index, member) in members.sorted(by: { $0.key < $1.key }).enumerated() {
                if index > 0 { out.append(UInt8(ascii: ",")) }
                append(string: member.key, to: &out)
                out.append(UInt8(ascii: ":"))
                append(member.value, to: &out)
            }
            out.append(UInt8(ascii: "}"))
        }
    }

    private static func append(string: String, to out: inout [UInt8]) {
        out.append(UInt8(ascii: "\""))
        for byte in string.utf8 {
            switch byte {
            case UInt8(ascii: "\""): out += Array(#"\""#.utf8)
            case UInt8(ascii: "\\"): out += Array(#"\\"#.utf8)
            case 0x08: out += Array(#"\b"#.utf8)
            case 0x09: out += Array(#"\t"#.utf8)
            case 0x0A: out += Array(#"\n"#.utf8)
            case 0x0C: out += Array(#"\f"#.utf8)
            case 0x0D: out += Array(#"\r"#.utf8)
            case 0..<0x20: out += Array(#"\u00"#.utf8) + (byte < 0x10 ? [UInt8(ascii: "0")] : []) + Array(String(byte, radix: 16).utf8)
            default: out.append(byte)
            }
        }
        out.append(UInt8(ascii: "\""))
    }
}

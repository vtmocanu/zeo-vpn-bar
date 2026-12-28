import CryptoKit
import Foundation
import SessionBrokerCore

/// An `NSKeyedArchiver` archive read as plain data: objects are reached by
/// their `uid` references, and no class is ever instantiated.
public struct KeyedArchive: Sendable {
    let objects: [PlistValue]
    public let top: [String: PlistValue]

    public init(_ root: PlistValue) throws {
        guard case .dictionary(let fields) = root,
              case .string("NSKeyedArchiver")? = fields["$archiver"],
              case .integer(100_000)? = fields["$version"],
              case .array(let objects)? = fields["$objects"], !objects.isEmpty,
              case .string("$null") = objects[0],
              case .dictionary(let top)? = fields["$top"] else {
            throw BinaryPlistFailure.malformed("not a keyed archive")
        }
        self.objects = objects
        self.top = top
    }

    /// The referenced object, `.null` for the archive's nil, or nil for a
    /// reference past the object table. A value that is not a reference is
    /// returned as it is.
    func resolve(_ value: PlistValue?) -> PlistValue? {
        guard let value else { return nil }
        guard case .uid(let index) = value else { return value }
        guard index < UInt64(objects.count) else { return nil }
        return index == 0 ? .null : objects[Int(index)]
    }

    /// An archived object: its fields and class name, or nil when it is not one.
    func instance(_ value: PlistValue?) -> (fields: [String: PlistValue], className: String)? {
        guard case .dictionary(let fields)? = resolve(value),
              case .dictionary(let classInfo)? = resolve(fields["$class"]),
              case .string(let name)? = classInfo["$classname"] else { return nil }
        return (fields, name)
    }

    func bool(_ value: PlistValue?) -> Bool? {
        if case .bool(let flag)? = resolve(value) { return flag }
        return nil
    }

    func integer(_ value: PlistValue?) -> Int64? {
        if case .integer(let number)? = resolve(value) { return number }
        return nil
    }

    /// A non-empty string; nil for the archive's nil or anything else.
    func string(_ value: PlistValue?) -> String? {
        if case .string(let text)? = resolve(value), !text.isEmpty { return text }
        return nil
    }

    func isNull(_ value: PlistValue?) -> Bool {
        if case .null? = resolve(value) { return true }
        return false
    }

    /// Why a canonical encoding could not be made.
    public enum CanonicalFailure: Error, Equatable, CustomStringConvertible, Sendable {
        case depth
        case danglingReference
        case workBudget(Int)
        case outputCap(Int)

        public var description: String {
            switch self {
            case .depth: return "nested too deeply (or a reference cycle)"
            case .danglingReference: return "a reference past the object table"
            case .workBudget(let nodes): return "canonical encoding exceeds its work budget of \(nodes) nodes"
            case .outputCap(let bytes): return "canonical encoding exceeds \(bytes) bytes"
            }
        }
    }

    /// Limits on one canonical encoding: shared references are followed
    /// each time they appear, so a compact archive could otherwise expand
    /// into a huge output.
    public struct CanonicalLimits: Sendable {
        public var depth = 32
        public var nodes = 65_536
        public var bytes = 1 << 20
        public init() {}
    }

    /// A canonical byte encoding of the object graph below `value`, with
    /// references followed, dictionary keys sorted and class references
    /// replaced by class names. Throws past the depth (which also ends a
    /// cycle), on a dangling reference, or when the nodes visited or the
    /// bytes produced pass their limits.
    public func canonical(_ value: PlistValue?, limits: CanonicalLimits = CanonicalLimits()) throws -> [UInt8] {
        var nodesLeft = limits.nodes
        return try encode(value, depth: limits.depth, nodesLeft: &nodesLeft, limits: limits)
    }

    private func encode(_ value: PlistValue?, depth: Int, nodesLeft: inout Int, limits: CanonicalLimits) throws -> [UInt8] {
        guard depth > 0 else { throw CanonicalFailure.depth }
        guard let resolved = resolve(value) else { throw CanonicalFailure.danglingReference }
        nodesLeft -= 1
        guard nodesLeft >= 0 else { throw CanonicalFailure.workBudget(limits.nodes) }
        func tagged(_ tag: UInt8, _ body: [UInt8]) throws -> [UInt8] {
            guard body.count + 9 <= limits.bytes else { throw CanonicalFailure.outputCap(limits.bytes) }
            return [tag] + withUnsafeBytes(of: UInt64(body.count).bigEndian, Array.init) + body
        }
        // Checked on every append, not only in `tagged`: one part within the
        // cap can be referenced many times, and only this keeps the body
        // itself (memory) under the cap before its own `tagged` check.
        func append(_ part: [UInt8], to body: inout [UInt8]) throws {
            guard body.count + part.count <= limits.bytes else { throw CanonicalFailure.outputCap(limits.bytes) }
            body += part
        }
        switch resolved {
        case .null: return [0]
        case .bool(let flag): return try tagged(1, [flag ? 1 : 0])
        case .integer(let number): return try tagged(2, withUnsafeBytes(of: number.bigEndian, Array.init))
        case .unsignedInteger(let number): return try tagged(9, withUnsafeBytes(of: number.bigEndian, Array.init))
        case .real(let number): return try tagged(3, withUnsafeBytes(of: number.bitPattern.bigEndian, Array.init))
        case .date(let number): return try tagged(4, withUnsafeBytes(of: number.bitPattern.bigEndian, Array.init))
        case .data(let bytes): return try tagged(5, bytes)
        case .string(let text): return try tagged(6, Array(text.utf8))
        case .uid: throw CanonicalFailure.danglingReference
        case .array(let items):
            var body: [UInt8] = []
            for item in items {
                try append(try encode(item, depth: depth - 1, nodesLeft: &nodesLeft, limits: limits), to: &body)
            }
            return try tagged(7, body)
        case .dictionary(let fields):
            var body: [UInt8] = []
            for key in fields.keys.sorted() {
                let encoded: [UInt8]
                if key == "$class" {
                    guard case .dictionary(let info)? = resolve(fields[key]), case .string(let name)? = info["$classname"] else {
                        throw CanonicalFailure.danglingReference
                    }
                    encoded = try tagged(6, Array(name.utf8))
                } else {
                    encoded = try encode(fields[key], depth: depth - 1, nodesLeft: &nodesLeft, limits: limits)
                }
                try append(try tagged(6, Array(key.utf8)), to: &body)
                try append(encoded, to: &body)
            }
            return try tagged(8, body)
        }
    }
}

/// An enabled, allowlisted content filter whose active providers still have
/// to be matched against the installed, signed system extensions.
public struct FilterCandidate: Equatable, Sendable {
    public let configuration: String
    public let providers: [FilterIdentity]
    /// SHA-256 of the filter configuration's canonical encoding.
    public let fingerprint: String
}

/// An enabled packet tunnel, app-layer proxy or untyped tunnel without on demand: a
/// configuration that could run, which passes only when the check proves it
/// idle (`SystemQuiescence.tunnelBlockers`).
public struct TunnelCandidate: Equatable, Sendable {
    public enum Kind: String, Sendable { case packetTunnel = "packet tunnel", appProxy = "app-layer proxy"
        /// Stored with type 0, as seen for an installed client's idle entry:
        /// which of the two it is stays unknown.
        case untyped = "tunnel of unset type"
    }
    public let configuration: String
    public let provider: String
    public let kind: Kind

    public init(configuration: String, provider: String, kind: Kind = .packetTunnel) {
        self.configuration = configuration
        self.provider = provider
        self.kind = kind
    }
}

public struct StoreClassification: Equatable, Sendable {
    public var blockers: [String] = []
    public var filters: [FilterCandidate] = []
    public var tunnels: [TunnelCandidate] = []
    /// False when the store as a whole could not be read or decoded, so an
    /// enabled configuration may be missing from the lists above.
    public var readable = true
}

/// The provisional classification of the Network Extension configuration
/// store (see the PRD's quiescence rules). Anything it cannot read or
/// classify blocks.
public enum NetworkExtensionStore {
    public static let path = "/Library/Preferences/com.apple.networkextension.plist"

    /// Store-level entries that are not configurations.
    static let metadataKeys: Set<String> = ["Index", "Generation", "Version", "SCPreferencesSignature2"]
    /// Configuration fields that describe it rather than configure a kind.
    static let descriptiveKeys: Set<String> = [
        "$class", "Name", "Identifier", "Grade", "Application", "ApplicationName", "ExternalIdentifierString",
        "IsDDMSystemScope", "ProfileInfo",
    ]
    /// Kinds that block whenever enabled.
    static let blockingKinds = ["DNSProxy", "AppVPN", "AlwaysOnVPN", "Relay", "URLFilter", "DNSSettings"]
    /// The built-in VPN protocol classes known on the development host; any
    /// other protocol class (besides a tunnel provider's) blocks.
    static let builtInVPNProtocols: Set<String> = ["NEVPNProtocolIKEv2", "NEVPNProtocolIPSec"]
    /// The system's own kind, ignored.
    static let ignoredKinds: Set<String> = ["PathController"]

    public static func classify(_ bytes: [UInt8], allowlist: Set<FilterIdentity>) -> StoreClassification {
        var result = StoreClassification()
        let archive: KeyedArchive
        do {
            archive = try KeyedArchive(try BinaryPlist.parse(bytes))
        } catch {
            result.blockers.append("network extension store unreadable: \(error)")
            result.readable = false
            return result
        }
        for key in archive.top.keys.sorted() where !metadataKeys.contains(key) {
            guard isUUID(key) else {
                result.blockers.append("network extension store: unrecognized entry \(key)")
                continue
            }
            guard let configuration = archive.instance(archive.top[key]), configuration.className == "NEConfiguration" else {
                result.blockers.append("configuration \(key): unreadable")
                continue
            }
            classify(configuration: key, configuration.fields, archive: archive, allowlist: allowlist, into: &result)
        }
        return result
    }

    static func classify(configuration id: String, _ fields: [String: PlistValue], archive: KeyedArchive,
                         allowlist: Set<FilterIdentity>, into result: inout StoreClassification) {
        for kind in fields.keys.sorted() where !descriptiveKeys.contains(kind) {
            let value = fields[kind]
            if archive.isNull(value) || ignoredKinds.contains(kind) { continue }
            guard let section = archive.instance(value) else {
                result.blockers.append("configuration \(id): \(kind) unreadable")
                continue
            }
            guard let enabled = archive.bool(section.fields["Enabled"]) else {
                result.blockers.append("configuration \(id): \(kind) has no readable Enabled value")
                continue
            }
            guard enabled else { continue }
            switch kind {
            case _ where blockingKinds.contains(kind):
                result.blockers.append("configuration \(id): enabled \(kind)\(providerNote(kind, section.fields, archive))")
            case "VPN":
                classifyVPN(id, section.fields, archive: archive, into: &result)
            case "ContentFilter":
                classifyFilter(id, section.fields, archive: archive, allowlist: allowlist, into: &result)
            default:
                result.blockers.append("configuration \(id): enabled \(kind) is not classified")
            }
        }
    }

    static func providerNote(_ kind: String, _ fields: [String: PlistValue], _ archive: KeyedArchive) -> String {
        guard kind == "DNSProxy", let proto = archive.instance(fields["Protocol"]),
              let bundle = archive.string(proto.fields["ProviderBundleIdentifier"]) else { return "" }
        return " (\(bundle))"
    }

    static func classifyVPN(_ id: String, _ fields: [String: PlistValue], archive: KeyedArchive,
                            into result: inout StoreClassification) {
        guard let tunnelType = archive.integer(fields["TunnelType"]),
              let onDemand = archive.bool(fields["OnDemandEnabled"]),
              let proto = archive.instance(fields["Protocol"]) else {
            result.blockers.append("configuration \(id): enabled VPN unreadable")
            return
        }
        let provider: String
        if proto.className == "NETunnelProviderProtocol" {
            guard let bundle = archive.string(proto.fields["NEProviderBundleIdentifier"]) else {
                result.blockers.append("configuration \(id): enabled VPN provider unreadable")
                return
            }
            provider = bundle
        } else if builtInVPNProtocols.contains(proto.className) {
            provider = "built-in \(proto.className)"
        } else {
            result.blockers.append("configuration \(id): enabled VPN with unrecognized protocol \(proto.className)")
            return
        }
        switch tunnelType {
        case 2 where onDemand:
            result.blockers.append("configuration \(id): enabled on-demand app-layer proxy (\(provider))")
        case 2:
            result.tunnels.append(TunnelCandidate(configuration: id, provider: provider, kind: .appProxy))
        case 1 where onDemand:
            result.blockers.append("configuration \(id): enabled on-demand packet tunnel (\(provider))")
        case 1:
            result.tunnels.append(TunnelCandidate(configuration: id, provider: provider))
        case 0 where onDemand:
            result.blockers.append("configuration \(id): enabled on-demand tunnel of unset type (\(provider))")
        case 0:
            result.tunnels.append(TunnelCandidate(configuration: id, provider: provider, kind: .untyped))
        default:
            result.blockers.append("configuration \(id): enabled VPN with unknown tunnel type \(tunnelType) (\(provider))")
        }
    }

    static func classifyFilter(_ id: String, _ fields: [String: PlistValue], archive: KeyedArchive,
                               allowlist: Set<FilterIdentity>, into result: inout StoreClassification) {
        guard let provider = archive.instance(fields["Provider"]), provider.className == "NEFilterProviderConfiguration",
              let sockets = archive.bool(provider.fields["FilterSockets"]),
              let packets = archive.bool(provider.fields["FilterPackets"]) else {
            result.blockers.append("configuration \(id): enabled content filter unreadable")
            return
        }
        var roles: [(bundleKey: String, requirementKey: String)] = []
        if sockets { roles.append(("DataProviderBundleIdentifier", "DataProviderDesignatedRequirement")) }
        if packets { roles.append(("PacketProviderBundleIdentifier", "PacketProviderDesignatedRequirement")) }
        guard !roles.isEmpty else {
            result.blockers.append("configuration \(id): enabled content filter with no active provider")
            return
        }
        var providers: [FilterIdentity] = []
        for role in roles {
            guard let bundle = archive.string(provider.fields[role.bundleKey]),
                  let requirement = archive.string(provider.fields[role.requirementKey]),
                  let identity = identity(fromRequirement: requirement), identity.bundle == bundle else {
                result.blockers.append("configuration \(id): content filter provider identity unreadable")
                return
            }
            providers.append(identity)
        }
        let unlisted = providers.filter { !allowlist.contains($0) }
        guard unlisted.isEmpty else {
            for identity in unlisted {
                result.blockers.append("configuration \(id): content filter \(identity.bundle) (team \(identity.team)) is not allowlisted")
            }
            return
        }
        let encoded: [UInt8]
        do { encoded = try archive.canonical(.dictionary(fields)) } catch {
            result.blockers.append("configuration \(id): content filter configuration unreadable: \(error)")
            return
        }
        let digest = SHA256.hash(data: Data(encoded)).map { String(format: "%02x", $0) }.joined()
        result.filters.append(FilterCandidate(configuration: id, providers: providers, fingerprint: digest))
    }

    /// The identity a designated requirement names: its single `identifier`
    /// clause and its single `certificate leaf[subject.OU]` team clause.
    /// Nil when either is missing, repeated with different values, or the
    /// team ID is not ten uppercase letters and digits.
    public static func identity(fromRequirement requirement: String) -> FilterIdentity? {
        let teams = Set(clauseValues(in: requirement, after: "certificate leaf[subject.OU]", separator: "="))
        let identifiers = Set(clauseValues(in: requirement, after: "identifier", separator: nil))
        guard teams.count == 1, identifiers.count == 1, let team = teams.first, let bundle = identifiers.first,
              team.utf8.count == 10, team.utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) }),
              !bundle.isEmpty else { return nil }
        return FilterIdentity(bundle: bundle, team: team)
    }

    /// The values that follow each standalone occurrence of `keyword`
    /// (optionally followed by `separator`): a double-quoted string, or a bare
    /// run of letters, digits, dots and hyphens. An occurrence with no value
    /// yields an empty string, so it never matches an identity.
    static func clauseValues(in text: String, after keyword: String, separator: Character?) -> [String] {
        let characters = Array(text)
        let word = Array(keyword)
        var values: [String] = []
        var index = 0
        while index + word.count <= characters.count {
            let precededBySpace = index == 0 || characters[index - 1] == " " || characters[index - 1] == "("
            guard precededBySpace, Array(characters[index..<(index + word.count)]) == word else {
                index += 1
                continue
            }
            var cursor = index + word.count
            // The keyword must end here: `identifier` must not match `identifiers`.
            if cursor < characters.count, characters[cursor] != " " && characters[cursor] != separator {
                index += 1
                continue
            }
            while cursor < characters.count, characters[cursor] == " " { cursor += 1 }
            if let separator {
                guard cursor < characters.count, characters[cursor] == separator else {
                    values.append("")
                    index = cursor
                    continue
                }
                cursor += 1
                while cursor < characters.count, characters[cursor] == " " { cursor += 1 }
            }
            var value = ""
            if cursor < characters.count, characters[cursor] == "\"" {
                cursor += 1
                var closed = false
                while cursor < characters.count {
                    if characters[cursor] == "\"" { closed = true; cursor += 1; break }
                    value.append(characters[cursor])
                    cursor += 1
                }
                if !closed { value = "" }
            } else {
                while cursor < characters.count,
                      characters[cursor].isASCII, characters[cursor].isLetter || characters[cursor].isNumber
                        || characters[cursor] == "." || characters[cursor] == "-" {
                    value.append(characters[cursor])
                    cursor += 1
                }
            }
            values.append(value)
            index = max(cursor, index + 1)
        }
        return values
    }

    static func isUUID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36 else { return false }
        for (offset, byte) in bytes.enumerated() {
            if [8, 13, 18, 23].contains(offset) {
                guard byte == UInt8(ascii: "-") else { return false }
            } else {
                guard (0x30...0x39).contains(byte) || (0x41...0x46).contains(byte) else { return false }
            }
        }
        return true
    }
}

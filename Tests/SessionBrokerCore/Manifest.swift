import Foundation
import StrictJSON

/// Which runner phases the session covers. `rootHelper` has no fixture phase,
/// so its itinerary has no fixture wait point.
public enum SessionPhases: String, Sendable {
    case all
    case rootHelper = "root,helper"
}

/// One file the session stages: where the runner built it, and its size and
/// SHA-256 at the moment the runner wrote the manifest.
public struct ManifestEntry: Equatable, Sendable {
    public let path: String
    public let size: Int
    /// 64 lowercase hex digits.
    public let sha256: String

    public init(path: String, size: Int, sha256: String) {
        self.path = path
        self.size = size
        self.sha256 = sha256
    }
}

/// A content filter provider identity: an exact bundle ID and signing team ID.
public struct FilterIdentity: Hashable, Sendable {
    public let bundle: String
    public let team: String

    public init(bundle: String, team: String) {
        self.bundle = bundle
        self.team = team
    }

    /// 1 to 255 bytes of letters, digits, dots and hyphens, with no empty
    /// dot-separated part.
    public static func isValidBundle(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard (1...255).contains(bytes.count), bytes.allSatisfy({ isAlphanumeric($0) || $0 == 0x2E || $0 == 0x2D }) else {
            return false
        }
        return text.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty }
    }

    /// Exactly ten uppercase letters and digits.
    public static func isValidTeam(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return bytes.count == 10 && bytes.allSatisfy { (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) }
    }
}

/// The private quiescence data the runner reads from the desktop user's
/// private file and embeds in the manifest, so it is covered by the digest
/// shown before the password and the broker never opens a user path as root.
/// Data only. Absent, it is empty: any active content filter then blocks.
public struct ManifestQuiescence: Equatable, Sendable {
    public static let maximumFilters = 16
    public static let maximumAgents = 64
    public static let maximumAgentBytes = 255

    public let filters: Set<FilterIdentity>
    /// Exact executable basenames.
    public let agents: Set<String>

    public init(filters: Set<FilterIdentity> = [], agents: Set<String> = []) {
        self.filters = filters
        self.agents = agents
    }

    /// A plain process name: 1 to 255 bytes, no slash, no control byte, not
    /// `.` or `..`.
    public static func isValidAgent(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return (1...maximumAgentBytes).contains(bytes.count) && !bytes.contains { $0 < 0x20 || $0 == 0x7F || $0 == 0x2F }
            && text != "." && text != ".."
    }
}

/// The default-off scoped-DNS fixture case (PRD #4 M3 D2c-3): the desktop
/// user's fixture state directory and the two fixture profile IDs, bound by
/// the digest shown before the password. Data only; the broker checks the
/// directory and the IDs against the state file when the fixture starts.
public struct ManifestFixtureDNS: Equatable, Sendable {
    public let stateDirectory: String
    /// Canonical lowercase UUIDs, distinct.
    public let profileA: String
    public let profileB: String

    public init(stateDirectory: String, profileA: String, profileB: String) {
        self.stateDirectory = stateDirectory
        self.profileA = profileA
        self.profileB = profileB
    }

    /// 8-4-4-4-12 lowercase hex digits, not the nil UUID: the form profile
    /// IDs are stored in.
    public static func isCanonicalProfileID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            if [8, 13, 18, 23].contains(index) {
                guard byte == UInt8(ascii: "-") else { return false }
            } else {
                guard isLowerHex(byte) else { return false }
            }
        }
        return text != "00000000-0000-0000-0000-000000000000"
    }
}

/// The runner's description of one session's build. It comes from the
/// user-writable tree, so it can only choose among compiled-in invocations and
/// gives copy integrity, never trust in the build.
///
/// Wire form (one JSON object, at most 64 KiB, duplicate keys refused):
/// `{"version":1,"sha":"<40 hex>","phases":"all"|"root,helper",
///   "lanes":["root-cases"],"files":{"<file name>":{"path":…,"size":…,"sha256":…}},
///   "quiescence":{"filters":[{"bundle":…,"team":…}],"agents":[…]},
///   "fixtureDNS":{"stateDirectory":…,"profiles":{"A":…,"B":…}}}`
/// where `quiescence` is optional and, when present, has exactly both keys,
/// and `fixtureDNS` is optional, exact, and only with phases `all`.
public struct SessionManifest: Equatable, Sendable {
    public static let version = 1
    public static let maximumBytes = 65_536
    public static let maximumFileSize = 1 << 31
    public static let maximumPathBytes = 1_024

    public let sha: String
    public let phases: SessionPhases
    /// In allowlist order.
    public let lanes: [LaneInvocation]
    public let files: [SessionFile: ManifestEntry]
    public let quiescence: ManifestQuiescence
    /// The scoped-DNS fixture case; nil (the default) leaves the session
    /// exactly as without it.
    public let fixtureDNS: ManifestFixtureDNS?
    /// The broker implements the case (PRD #4 M3 D2c-3). Only the runner's
    /// explicit `--dns-fixture` writes the key, and the person approves the
    /// manifest digest that names it before the one sudo prompt.
    public static let fixtureDNSSupported = true

    public enum Failure: Error, Equatable, Sendable {
        case oversize
        case malformed(String)
        case unsupportedVersion
        case laneNotAllowed(String)
        case laneOrder
        case missingFile(String)
        case unexpectedFile(String)
        case badEntry(String)
        case badQuiescence(String)
        case badFixtureDNS(String)
        case fixtureDNSUnsupported
    }

    /// The files the session needs: the broker and every included lane's files.
    public static func requiredFiles(for lanes: [LaneInvocation]) -> Set<SessionFile> {
        lanes.reduce(into: [SessionFile.broker]) { $0.formUnion($1.files) }
    }

    /// The private quiescence file on its own (`{"filters":[…],"agents":[…]}`),
    /// under the manifest's own rules, for a lane that receives it on its
    /// standard input from the unprivileged launcher.
    public static let maximumQuiescenceBytes = 64 * 1_024
    public static func parseQuiescencePolicy(_ bytes: [UInt8]) throws -> ManifestQuiescence {
        guard bytes.count <= maximumQuiescenceBytes else { throw Failure.oversize }
        let root: JSONValue
        do { root = try StrictJSONBridge.parse(bytes) } catch { throw Failure.malformed("json") }
        return try parseQuiescence(root)
    }

    public static func parse(_ bytes: [UInt8]) throws -> SessionManifest {
        try parse(bytes, allowFixtureDNS: fixtureDNSSupported)
    }

    /// `allowFixtureDNS` false refuses a manifest naming the case after its
    /// shape is checked. Every production path calls `parse(_:)`, which
    /// passes `fixtureDNSSupported`; tests pass either value.
    public static func parse(_ bytes: [UInt8], allowFixtureDNS: Bool) throws -> SessionManifest {
        guard bytes.count <= maximumBytes else { throw Failure.oversize }
        let root: JSONValue
        do { root = try StrictJSONBridge.parse(bytes) } catch { throw Failure.malformed("json") }
        guard case .object(let top) = root else { throw Failure.malformed("top level") }
        let keys = Set(top.keys)
        guard keys.isSuperset(of: ["version", "sha", "phases", "lanes", "files"]),
              keys.isSubset(of: ["version", "sha", "phases", "lanes", "files", "quiescence", "fixtureDNS"]) else {
            throw Failure.malformed("keys")
        }

        guard case .number(let versionToken)? = top["version"], let version = integerValue(from: versionToken) else {
            throw Failure.malformed("version")
        }
        guard version == Self.version else { throw Failure.unsupportedVersion }

        guard case .string(let sha)? = top["sha"], sha.utf8.count == 40, sha.utf8.allSatisfy(isLowerHex) else {
            throw Failure.malformed("sha")
        }
        guard case .string(let phasesText)? = top["phases"], let phases = SessionPhases(rawValue: phasesText) else {
            throw Failure.malformed("phases")
        }

        guard case .array(let laneValues)? = top["lanes"], !laneValues.isEmpty else { throw Failure.malformed("lanes") }
        var lanes: [LaneInvocation] = []
        for value in laneValues {
            guard case .string(let id) = value else { throw Failure.malformed("lanes") }
            guard let invocation = LaneAllowlist.invocation(named: id) else { throw Failure.laneNotAllowed(id) }
            lanes.append(invocation)
        }
        let order = lanes.map { lane in LaneAllowlist.invocations.firstIndex { $0.id == lane.id }! }
        guard zip(order, order.dropFirst()).allSatisfy({ $0 < $1 }) else { throw Failure.laneOrder }

        guard case .object(let fileValues)? = top["files"] else { throw Failure.malformed("files") }
        var files: [SessionFile: ManifestEntry] = [:]
        for (name, value) in fileValues {
            guard let file = SessionFile(rawValue: name) else { throw Failure.unexpectedFile(name) }
            files[file] = try parseEntry(value, name: name)
        }
        let required = requiredFiles(for: lanes)
        if let extra = Set(files.keys).subtracting(required).map(\.rawValue).sorted().first {
            throw Failure.unexpectedFile(extra)
        }
        if let missing = required.subtracting(files.keys).map(\.rawValue).sorted().first {
            throw Failure.missingFile(missing)
        }
        let quiescence = try top["quiescence"].map(parseQuiescence) ?? ManifestQuiescence()
        let fixtureDNS = try top["fixtureDNS"].map(parseFixtureDNS)
        if fixtureDNS != nil {
            guard phases == .all else { throw Failure.badFixtureDNS("phases") }
            guard allowFixtureDNS else { throw Failure.fixtureDNSUnsupported }
        }
        return SessionManifest(sha: sha, phases: phases, lanes: lanes, files: files, quiescence: quiescence,
                               fixtureDNS: fixtureDNS)
    }

    private static func parseFixtureDNS(_ value: JSONValue) throws -> ManifestFixtureDNS {
        guard case .object(let fields) = value, Set(fields.keys) == ["stateDirectory", "profiles"],
              case .string(let directory)? = fields["stateDirectory"],
              case .object(let profiles)? = fields["profiles"], Set(profiles.keys) == ["A", "B"],
              case .string(let a)? = profiles["A"], case .string(let b)? = profiles["B"] else {
            throw Failure.badFixtureDNS("shape")
        }
        guard isSafeAbsolutePath(directory) else { throw Failure.badFixtureDNS("state directory") }
        guard ManifestFixtureDNS.isCanonicalProfileID(a), ManifestFixtureDNS.isCanonicalProfileID(b) else {
            throw Failure.badFixtureDNS("profile")
        }
        guard a != b else { throw Failure.badFixtureDNS("duplicate profile") }
        return ManifestFixtureDNS(stateDirectory: directory, profileA: a, profileB: b)
    }

    private static func parseQuiescence(_ value: JSONValue) throws -> ManifestQuiescence {
        guard case .object(let fields) = value, Set(fields.keys) == ["filters", "agents"],
              case .array(let filterValues)? = fields["filters"],
              case .array(let agentValues)? = fields["agents"] else { throw Failure.badQuiescence("shape") }
        guard filterValues.count <= ManifestQuiescence.maximumFilters else { throw Failure.badQuiescence("too many filters") }
        guard agentValues.count <= ManifestQuiescence.maximumAgents else { throw Failure.badQuiescence("too many agents") }
        var filters: Set<FilterIdentity> = []
        for value in filterValues {
            guard case .object(let filter) = value, Set(filter.keys) == ["bundle", "team"],
                  case .string(let bundle)? = filter["bundle"], case .string(let team)? = filter["team"] else {
                throw Failure.badQuiescence("filter")
            }
            guard FilterIdentity.isValidBundle(bundle) else { throw Failure.badQuiescence("filter bundle") }
            guard FilterIdentity.isValidTeam(team) else { throw Failure.badQuiescence("filter team") }
            guard filters.insert(FilterIdentity(bundle: bundle, team: team)).inserted else {
                throw Failure.badQuiescence("duplicate filter")
            }
        }
        var agents: Set<String> = []
        for value in agentValues {
            guard case .string(let agent) = value, ManifestQuiescence.isValidAgent(agent) else {
                throw Failure.badQuiescence("agent")
            }
            guard agents.insert(agent).inserted else { throw Failure.badQuiescence("duplicate agent") }
        }
        return ManifestQuiescence(filters: filters, agents: agents)
    }

    private static func parseEntry(_ value: JSONValue, name: String) throws -> ManifestEntry {
        guard case .object(let fields) = value, Set(fields.keys) == ["path", "size", "sha256"],
              case .string(let path)? = fields["path"],
              case .number(let sizeToken)? = fields["size"],
              case .string(let digest)? = fields["sha256"] else { throw Failure.badEntry(name) }
        guard isSafeAbsolutePath(path) else { throw Failure.badEntry(name) }
        guard let size = integerValue(from: sizeToken), size > 0, size <= maximumFileSize else { throw Failure.badEntry(name) }
        guard digest.utf8.count == 64, digest.utf8.allSatisfy(isLowerHex) else { throw Failure.badEntry(name) }
        return ManifestEntry(path: path, size: size, sha256: digest)
    }

    /// Absolute, at most 1 KiB, no empty, `.` or `..` component, no control
    /// byte. Symlinks are refused later, when the file is opened.
    static func isSafeAbsolutePath(_ path: String) -> Bool {
        let bytes = Array(path.utf8)
        guard bytes.count >= 2, bytes.count <= maximumPathBytes, bytes.first == UInt8(ascii: "/") else { return false }
        guard !bytes.contains(where: { $0 < 0x20 || $0 == 0x7F }) else { return false }
        let components = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
        return components.allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }
}

private func isAlphanumeric(_ byte: UInt8) -> Bool {
    (0x30...0x39).contains(byte) || (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte)
}

private func isLowerHex(_ byte: UInt8) -> Bool {
    (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")) || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
}

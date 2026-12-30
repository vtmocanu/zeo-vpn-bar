import Darwin
import Foundation
import SessionBrokerCore

/// What may run beside a session: the allowlisted content filter identities
/// and the agent process names to refuse. Data only, never executed.
public struct QuiescencePolicy: Equatable, Sendable {
    public var filters: Set<FilterIdentity>
    /// Exact executable basenames.
    public var agentNames: Set<String>

    public init(filters: Set<FilterIdentity> = [], agentNames: Set<String> = []) {
        self.filters = filters
        self.agentNames = agentNames
    }

    /// The manifest's private data.
    public init(_ manifest: ManifestQuiescence) {
        self.init(filters: manifest.filters, agentNames: manifest.agents)
    }

    /// The generic agent names kept in the repository: the open-source VPN
    /// engines. Machine-specific names come from the private data.
    public static let genericAgentNames: Set<String> = ["openconnect", "openvpn", "wireguard-go"]
}

// MARK: systemextensionsctl

public struct SystemExtensionRow: Equatable, Sendable {
    public let category: String
    public let enabled: Bool
    public let active: Bool
    public let team: String
    public let bundle: String
    public let state: [String]

    /// Activated and enabled, with both columns marked.
    public var isRunning: Bool { enabled && active && state == ["activated", "enabled"] }
    /// Any sign of being in use; anything that is not plainly inactive.
    public var isInUse: Bool { enabled || active || state.contains("activated") || state.contains("enabled") }
}

public enum SystemExtensionList {
    public static let networkCategory = "com.apple.system_extension.network_extension"
    static let header = "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]"

    /// Parses `systemextensionsctl list`. Nil unless every line is understood
    /// and the row count matches the stated total.
    public static func parse(_ text: String) -> [SystemExtensionRow]? {
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.last == "" else { return nil }
        lines.removeLast()
        guard let first = lines.first, first.hasSuffix(" extension(s)"),
              let total = Int(first.dropLast(" extension(s)".count)), total >= 0 else { return nil }
        var rows: [SystemExtensionRow] = []
        var category: String?
        var expectHeader = false
        for line in lines.dropFirst() {
            if line.hasPrefix("--- ") {
                guard !expectHeader, let name = line.dropFirst(4).split(separator: " ").first else { return nil }
                category = String(name)
                expectHeader = true
                continue
            }
            if expectHeader {
                guard line == header else { return nil }
                expectHeader = false
                continue
            }
            guard let category else { return nil }
            let fields = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard fields.count == 6, fields[0] == "*" || fields[0] == "", fields[1] == "*" || fields[1] == "",
                  !fields[2].isEmpty, fields[2].allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }),
                  let open = fields[3].range(of: " ("), fields[3].hasSuffix(")"),
                  fields[5].hasPrefix("["), fields[5].hasSuffix("]") else { return nil }
            let bundle = String(fields[3][..<open.lowerBound])
            guard !bundle.isEmpty, !bundle.contains(" ") else { return nil }
            let state = fields[5].dropFirst().dropLast().split(separator: " ").map(String.init)
            guard !state.isEmpty else { return nil }
            rows.append(SystemExtensionRow(category: category, enabled: fields[0] == "*", active: fields[1] == "*",
                                           team: fields[2], bundle: bundle, state: state))
        }
        guard !expectHeader, rows.count == total else { return nil }
        return rows
    }
}

// MARK: Network services (scutil --nc)

public enum NetworkServiceStatus {
    /// Parses `scutil --nc list` into each service's state by configuration
    /// ID. Nil unless every service line is understood and no ID repeats.
    public static func parseList(_ text: String) -> [String: String]? {
        var lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.last == "" else { return nil }
        lines.removeLast()
        guard let first = lines.first, first.hasPrefix("Available network connection services") else { return nil }
        var states: [String: String] = [:]
        for line in lines.dropFirst() {
            // "* (Disconnected)   <UUID> VPN (...) ..." or with a leading space when not enabled.
            let characters = Array(line)
            guard characters.count > 4, characters[0] == "*" || characters[0] == " ", characters[1] == " ",
                  characters[2] == "(", let close = characters.firstIndex(of: ")") else { return nil }
            let state = String(characters[3..<close])
            let rest = String(characters[(close + 1)...]).drop(while: { $0 == " " })
            guard let id = rest.split(separator: " ").first.map(String.init), NetworkExtensionStore.isUUID(id),
                  !state.isEmpty, states[id] == nil else { return nil }
            states[id] = state
        }
        return states
    }

    /// Whether `scutil --nc status <id>` shows the service disconnected with
    /// no interface: the first line is exactly `Disconnected` and no line
    /// names an interface. Nil when the output is not understood.
    public static func isDisconnected(status text: String) -> Bool? {
        let lines = text.split(separator: "\n").map(String.init)
        guard let first = lines.first else { return nil }
        let namesInterface = lines.contains { $0.contains("InterfaceName") }
        return first == "Disconnected" && !namesInterface
    }
}

// MARK: Sources

/// Everything the check reads from the host, injected so tests can supply
/// fixtures. A throw or nil means the input could not be read.
public protocol QuiescenceSources: Sendable {
    func networkExtensionStore() throws -> [UInt8]
    func systemExtensionList() throws -> String
    func networkServiceList() throws -> String
    func networkServiceStatus(_ id: String) throws -> String
    /// Every installed bundle of the system extension with this bundle ID.
    func extensionBundles(_ bundle: String) throws -> [String]
    /// Whether the bundle's signature is valid and satisfies exactly this
    /// bundle ID and team ID.
    func signatureMatches(path: String, identity: FilterIdentity) throws -> Bool
    /// Every app extension with this bundle ID inside an app in
    /// `/Applications`; throws when any candidate cannot be read.
    func appExtensionBundles(_ bundle: String) throws -> [String]
    /// Whether the bundle's Apple-issued signature is valid and names exactly
    /// this identifier: the identity the kernel then holds for its process.
    func signatureNames(path: String, identifier: String) throws -> Bool
    /// Every live process; nil if the list or any one of them cannot be read.
    func processes() -> [RunningProcess]?
    /// The session manager's record for a VPN or app proxy configuration.
    func networkSession(_ id: String) throws -> NetworkSessionRecord
    /// Every process with a TCP or UDP socket bound to local port 53; nil if
    /// any process's sockets cannot be read.
    func port53Owners() -> [(pid: pid_t, path: String)]?
    /// Tunnel interfaces holding an address other than a link-local one;
    /// nil when the interfaces cannot be read.
    func addressedTunnelInterfaces() -> [String]?
}

public struct RunningProcess: Equatable, Sendable {
    public let pid: pid_t
    /// Nil when its executable was deleted or replaced while it runs.
    public let path: String?
    /// The signing identity the kernel holds; empty when unsigned, nil when unreadable.
    public let identity: String?
    /// Without a path only: the kernel's name for it, cut to 15 bytes.
    public let command: String?

    public init(pid: pid_t, path: String?, identity: String? = "", command: String? = nil) {
        self.pid = pid
        self.path = path
        self.identity = identity
        self.command = command
    }

    var label: String { "\(pid) \(path ?? command ?? "(unnamed)")" }

    /// Whether it may be a program with this name; a cut name may match more.
    func mayBeNamed(_ name: String) -> Bool {
        if let path { return (path as NSString).lastPathComponent == name }
        guard let command else { return true }
        return command == name || (command.utf8.count >= 15 && name.hasPrefix(command))
    }
}

public struct QuiescenceFailure: Error, CustomStringConvertible, Sendable {
    public let description: String
    public init(_ description: String) { self.description = description }
}

// MARK: The check

/// The independent quiescence check. Every part runs, so a blocked result
/// lists everything found, and anything unreadable blocks.
public struct SystemQuiescence: QuiescenceChecking {
    let policy: QuiescencePolicy
    let sources: QuiescenceSources

    public init(policy: QuiescencePolicy, sources: QuiescenceSources = SystemQuiescenceSources()) {
        self.policy = policy
        self.sources = sources
    }

    public func check(_ point: QuiescencePoint) -> QuiescenceResult {
        var blockers: [String] = []
        var allowed: [QuiescenceFilter] = []

        // The configuration store.
        var store = StoreClassification()
        do {
            store = NetworkExtensionStore.classify(try sources.networkExtensionStore(), allowlist: policy.filters)
        } catch {
            store.blockers.append("network extension store unreadable: \(error)")
            store.readable = false
        }
        blockers += store.blockers

        // Installed network system extensions.
        var rows: [SystemExtensionRow] = []
        do {
            if let parsed = SystemExtensionList.parse(try sources.systemExtensionList()) {
                rows = parsed.filter { $0.category == SystemExtensionList.networkCategory }
            } else {
                blockers.append("system extension list not understood")
            }
        } catch {
            blockers.append("system extension list unreadable: \(error)")
        }
        let allowedProviders = Set(store.filters.flatMap(\.providers))
        for row in rows where row.isInUse {
            let identity = FilterIdentity(bundle: row.bundle, team: row.team)
            if allowedProviders.contains(identity) && row.isRunning { continue }
            // Installed and switched on is not in use: an extension sees
            // traffic only through an enabled configuration. The store lists
            // them all; each enabled filter or proxy blocks there, and each
            // enabled tunnel must be proven idle below. Without a readable
            // store nothing shows it idle.
            if row.isRunning && store.readable { continue }
            blockers.append("network system extension \(row.bundle) (team \(row.team)) is \(row.state.joined(separator: " "))")
        }

        // Each allowlisted filter's providers against the installed, signed extensions.
        var verifiedBundles: [String] = []
        for filter in store.filters {
            var matched = true
            for provider in filter.providers {
                switch verify(provider, rows: rows) {
                case .success(let path): verifiedBundles.append(path)
                case .failure(let reason):
                    matched = false
                    blockers.append("content filter \(provider.bundle) (team \(provider.team)): \(reason)")
                }
            }
            if matched {
                allowed.append(QuiescenceFilter(configuration: filter.configuration, providers: filter.providers,
                                                fingerprint: filter.fingerprint))
            }
        }

        let running = sources.processes()
        if !store.tunnels.isEmpty {
            blockers += tunnelBlockers(store.tunnels, rows: rows, processes: running)
        }

        // Agent processes, apart from the verified filter's own.
        let names = QuiescencePolicy.genericAgentNames.union(policy.agentNames)
        if let processes = running {
            for process in processes {
                guard names.contains(where: process.mayBeNamed) else { continue }
                if let path = process.path,
                   verifiedBundles.contains(where: { path.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }) { continue }
                blockers.append("agent process \(process.label)")
            }
        } else {
            blockers.append("process list unreadable")
        }

        // Anything serving DNS on port 53.
        if let owners = sources.port53Owners() {
            for owner in owners { blockers.append("port 53 socket held by \(owner.pid) \(owner.path)") }
        } else {
            blockers.append("port 53 sockets unreadable")
        }

        if !blockers.isEmpty { return .blocked(blockers) }
        return allowed.isEmpty ? .quiet : .filtered(allowed)
    }

    func verify(_ provider: FilterIdentity, rows: [SystemExtensionRow]) -> Result<String, QuiescenceFailure> {
        let installed = rows.filter { $0.bundle == provider.bundle }
        guard installed.count == 1, let row = installed.first else {
            return .failure(QuiescenceFailure("expected exactly one installed system extension, found \(installed.count)"))
        }
        guard row.team == provider.team else { return .failure(QuiescenceFailure("installed extension has team \(row.team)")) }
        guard row.isRunning else {
            return .failure(QuiescenceFailure("installed extension is \(row.state.joined(separator: " "))"))
        }
        let bundles: [String]
        do { bundles = try sources.extensionBundles(provider.bundle) } catch {
            return .failure(QuiescenceFailure("extension bundle unreadable: \(error)"))
        }
        guard bundles.count == 1, let path = bundles.first else {
            return .failure(QuiescenceFailure("expected exactly one extension bundle on disk, found \(bundles.count)"))
        }
        do {
            guard try sources.signatureMatches(path: path, identity: provider) else {
                return .failure(QuiescenceFailure("code signature does not match"))
            }
        } catch {
            return .failure(QuiescenceFailure("code signature unreadable: \(error)"))
        }
        return .success(path)
    }

    /// Why each enabled tunnel is not proven idle. All of these must hold:
    /// - the session manager has a record for it, reading disconnected;
    /// - no process runs its provider: neither by the signing identity the
    ///   kernel holds (a system extension's is its bundle ID) nor by path;
    /// - a packet tunnel, or one of unset type: no tunnel interface on the host holds a routable
    ///   address, so no packet tunnel is up, whoever owns it;
    /// - an app-layer proxy, which needs no interface: its provider is an
    ///   installed system extension, so the process evidence covers it;
    /// - one of unset type may be either, and a proxy shows no interface: its
    ///   provider is an installed system extension, or one app extension whose
    ///   signature carries the identity the process evidence looks for;
    /// - if the service list names it, that reads disconnected too. A
    ///   missing entry says nothing (the list does not cover every kind),
    ///   except for one of unset type, which must be listed.
    func tunnelBlockers(_ tunnels: [TunnelCandidate], rows: [SystemExtensionRow], processes: [RunningProcess]?) -> [String] {
        let states: [String: String]
        do {
            guard let parsed = NetworkServiceStatus.parseList(try sources.networkServiceList()) else {
                return ["network service list not understood; \(tunnels.count) enabled tunnel(s) unverified"]
            }
            states = parsed
        } catch {
            return ["network service list unreadable: \(error)"]
        }
        var blockers: [String] = []
        if tunnels.contains(where: { $0.kind != .appProxy }) {
            if let interfaces = sources.addressedTunnelInterfaces() {
                blockers += interfaces.map { "tunnel interface \($0) holds an address" }
            } else {
                blockers.append("tunnel interfaces unreadable")
            }
        }
        for process in processes ?? [] where process.identity == nil {
            blockers.append("process \(process.label): signing identity unreadable")
        }
        for tunnel in tunnels {
            let label = "enabled \(tunnel.kind.rawValue) \(tunnel.configuration) (\(tunnel.provider))"
            do {
                if !(try sources.networkSession(tunnel.configuration)).isDisconnected {
                    blockers.append("\(label): its session does not read disconnected")
                }
            } catch {
                blockers.append("\(label): session unreadable: \(error)")
            }
            if let processes {
                // A system extension's bundle is named by its bundle ID.
                let component = "/" + tunnel.provider + ".systemextension/"
                for process in processes where process.identity == tunnel.provider || process.path?.contains(component) == true {
                    blockers.append("\(label): its provider runs as \(process.pid)")
                }
            } else {
                blockers.append("\(label): process list unreadable")
            }
            if tunnel.kind == .appProxy, !rows.contains(where: { $0.bundle == tunnel.provider }) {
                blockers.append("\(label): its provider is not an installed system extension")
            }
            if tunnel.kind == .untyped, let reason = unverifiedProvider(tunnel.provider, rows: rows) {
                blockers.append("\(label): \(reason)")
            }
            guard let state = states[tunnel.configuration] else {
                if tunnel.kind == .untyped { blockers.append("\(label): not in the network service list") }
                continue
            }
            guard state == "Disconnected" else {
                blockers.append("\(label): \(state)")
                continue
            }
            do {
                switch NetworkServiceStatus.isDisconnected(status: try sources.networkServiceStatus(tunnel.configuration)) {
                case true?: break
                case false?: blockers.append("\(label): status shows it in use")
                case nil: blockers.append("\(label): status not understood")
                }
            } catch {
                blockers.append("\(label): status unreadable: \(error)")
            }
        }
        return blockers
    }

    /// Why this provider's process could run under another identity; nil when
    /// what is installed proves it could not.
    private func unverifiedProvider(_ provider: String, rows: [SystemExtensionRow]) -> String? {
        if rows.contains(where: { $0.bundle == provider }) { return nil }
        do {
            let bundles = try sources.appExtensionBundles(provider)
            guard bundles.count == 1, let path = bundles.first else {
                return "expected its provider as one installed extension, found \(bundles.count)"
            }
            return try sources.signatureNames(path: path, identifier: provider) ? nil : "its provider's code signature does not match"
        } catch {
            return "its provider is unreadable: \(error)"
        }
    }
}

// MARK: Host sources

/// Reads the real host. Tools run through `ToolCommand` with fixed arguments.
public struct SystemQuiescenceSources: QuiescenceSources {
    static let systemExtensionsRoot = "/Library/SystemExtensions"

    /// Reading other users' sockets needs root. Without it (the desktop
    /// user's preview, which decides nothing) they are not looked at.
    let readsSockets: Bool

    public init(readsSockets: Bool = true) { self.readsSockets = readsSockets }

    public func networkExtensionStore() throws -> [UInt8] {
        try Self.readRootFile(NetworkExtensionStore.path, limit: BinaryPlist.maximumBytes)
    }

    public func systemExtensionList() throws -> String {
        try Self.tool("/usr/bin/systemextensionsctl", ["list"])
    }

    public func networkServiceList() throws -> String {
        try Self.tool("/usr/sbin/scutil", ["--nc", "list"])
    }

    public func networkServiceStatus(_ id: String) throws -> String {
        guard NetworkExtensionStore.isUUID(id) else { throw QuiescenceFailure("invalid service ID") }
        return try Self.tool("/usr/sbin/scutil", ["--nc", "status", id])
    }

    /// Installed system extension bundles live at
    /// `/Library/SystemExtensions/<UUID>/<name>.systemextension`; a bundle
    /// matches when its `Info.plist` names the bundle ID.
    public func extensionBundles(_ bundle: String) throws -> [String] {
        let manager = FileManager.default
        var matches: [String] = []
        for directory in try manager.contentsOfDirectory(atPath: Self.systemExtensionsRoot).sorted()
        where NetworkExtensionStore.isUUID(directory) {
            let parent = Self.systemExtensionsRoot + "/" + directory
            for entry in try manager.contentsOfDirectory(atPath: parent).sorted() where entry.hasSuffix(".systemextension") {
                let path = parent + "/" + entry
                let info = try Self.readRootFile(path + "/Contents/Info.plist", limit: 1 << 20)
                guard let plist = try PropertyListSerialization.propertyList(from: Data(info), format: nil) as? [String: Any],
                      let identifier = plist["CFBundleIdentifier"] as? String else {
                    throw QuiescenceFailure("unreadable Info.plist in \(path)")
                }
                if identifier == bundle { matches.append(path) }
            }
        }
        return matches
    }

    public func appExtensionBundles(_ bundle: String) throws -> [String] {
        try Self.appExtensionBundles(bundle, under: "/Applications", owner: 0)
    }

    /// Only an app without a `PlugIns` directory has no extensions. Any other
    /// directory or `Info.plist` that cannot be read might be a match, so it
    /// throws; so does a match someone other than `owner` could change.
    static func appExtensionBundles(_ bundle: String, under root: String, owner: uid_t) throws -> [String] {
        let manager = FileManager.default
        var matches: [String] = []
        for app in try manager.contentsOfDirectory(atPath: root).sorted() where app.hasSuffix(".app") {
            let parent = root + "/" + app + "/Contents/PlugIns"
            var info = stat()
            if stat(parent, &info) != 0 {
                guard errno == ENOENT || errno == ENOTDIR else { throw QuiescenceFailure("cannot stat \(parent): errno \(errno)") }
                continue
            }
            for entry in try manager.contentsOfDirectory(atPath: parent).sorted() where entry.hasSuffix(".appex") {
                let path = parent + "/" + entry, plistPath = path + "/Contents/Info.plist"
                let bytes = try readFile(plistPath, limit: 1 << 20, owner: nil)
                guard let plist = (try? PropertyListSerialization.propertyList(from: Data(bytes), format: nil)) as? [String: Any],
                      let identifier = plist["CFBundleIdentifier"] as? String else {
                    throw QuiescenceFailure("unreadable Info.plist in \(path)")
                }
                guard identifier == bundle else { continue }
                _ = try readFile(plistPath, limit: 1 << 20, owner: owner)
                matches.append(path)
            }
        }
        return matches
    }

    public func signatureNames(path: String, identifier: String) throws -> Bool {
        guard Self.isSafeToken(identifier) else { throw QuiescenceFailure("identity not usable in a requirement") }
        return try Self.satisfies(path, "=anchor apple generic and identifier \"\(identifier)\"")
    }

    public func signatureMatches(path: String, identity: FilterIdentity) throws -> Bool {
        guard Self.isSafeToken(identity.bundle), identity.team.utf8.count == 10, Self.isSafeToken(identity.team) else {
            throw QuiescenceFailure("identity not usable in a requirement")
        }
        let requirement = "=anchor apple generic and identifier \"\(identity.bundle)\" "
            + "and certificate leaf[subject.OU] = \"\(identity.team)\""
        return try Self.satisfies(path, requirement)
    }

    private static func satisfies(_ path: String, _ requirement: String) throws -> Bool {
        let output = try ToolCommand.run("/usr/bin/codesign", ["--verify", "--strict", "-R", requirement, path],
                                         timeout: .seconds(60))
        switch output.status {
        case .exited(0): return true
        case .exited: return false
        default: throw QuiescenceFailure("codesign did not exit normally")
        }
    }

    public func processes() -> [RunningProcess]? {
        guard let pids = SystemProcessScanner.allPIDs() else { return nil }
        var result: [RunningProcess] = []
        for pid in pids where pid > 0 {
            var identity = ProcessFacts.signingIdentity(pid)
            // An exit during the reads is no unreadable identity.
            if identity == nil, ProcessPath.read(pid) == .gone { identity = "" }
            switch ProcessPath.read(pid) {
            case .path(let path): result.append(RunningProcess(pid: pid, path: path, identity: identity))
            case .replaced:
                result.append(RunningProcess(pid: pid, path: nil, identity: identity, command: ProcessFacts.commandName(pid)))
            case .gone: continue
            case .unreadable: return nil
            }
        }
        return result
    }

    public func networkSession(_ id: String) throws -> NetworkSessionRecord { try NetworkSessions.record(id) }

    public func addressedTunnelInterfaces() -> [String]? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return nil }
        defer { freeifaddrs(list) }
        var names: Set<String> = []
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let name = String(cString: entry.pointee.ifa_name)
            guard Self.isTunnelName(name), let address = entry.pointee.ifa_addr else { continue }
            switch Int32(address.pointee.sa_family) {
            case AF_INET: names.insert(name)
            case AF_INET6:
                let bytes = UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in6.self).sin6_addr.__u6_addr.__u6_addr8
                // Link-local: macOS keeps idle utuns with only such an address.
                if !(bytes.0 == 0xFE && bytes.1 & 0xC0 == 0x80) { names.insert(name) }
            default: continue
            }
        }
        return names.sorted()
    }

    static func isTunnelName(_ name: String) -> Bool {
        ["utun", "ppp", "ipsec", "tun", "tap"].contains { prefix in
            name.hasPrefix(prefix) && name.count > prefix.count && name.dropFirst(prefix.count).allSatisfy { $0.isASCII && $0.isNumber }
        }
    }

    public func port53Owners() -> [(pid: pid_t, path: String)]? {
        guard readsSockets else { return [] }
        guard let pids = SystemProcessScanner.allPIDs() else { return nil }
        var owners: [(pid: pid_t, path: String)] = []
        for pid in pids where pid > 0 {
            switch HostSockets.holdsPort53(pid) {
            case .some(true):
                switch ProcessPath.read(pid) {
                case .path(let path): owners.append((pid, path))
                case .gone: continue
                case .replaced, .unreadable: owners.append((pid, "(path unreadable)"))
                }
            case .some(false): continue
            case .none: return nil
            }
        }
        return owners
    }

    // MARK: Helpers

    static func tool(_ path: String, _ arguments: [String]) throws -> String {
        let output = try ToolCommand.run(path, arguments, timeout: .seconds(30), maximumBytes: 1 << 20)
        guard output.status == .exited(0) else { throw QuiescenceFailure("\(path) exited \(output.status)") }
        return String(decoding: output.stdout, as: UTF8.self)
    }

    static func isSafeToken(_ text: String) -> Bool {
        !text.isEmpty && text.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x41...0x5A).contains($0) || (0x61...0x7A).contains($0) || $0 == 0x2E || $0 == 0x2D
        }
    }

    /// A regular, root-owned file that only root can write.
    static func readRootFile(_ path: String, limit: Int) throws -> [UInt8] {
        try readFile(path, limit: limit, owner: 0)
    }

    /// A regular file, read without following a symlink or blocking, up to
    /// `limit` bytes; with an `owner`, only one that nobody else can write.
    static func readFile(_ path: String, limit: Int, owner: uid_t?) throws -> [UInt8] {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw QuiescenceFailure("cannot open \(path): errno \(errno)") }
        defer { close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw QuiescenceFailure("cannot stat \(path): errno \(errno)") }
        guard info.st_mode & S_IFMT == S_IFREG else { throw QuiescenceFailure("\(path) is not a regular file") }
        if let owner, info.st_uid != owner || info.st_mode & (S_IWGRP | S_IWOTH) != 0 {
            throw QuiescenceFailure(owner == 0 ? "\(path) is not root-owned and root-only writable" : "\(path) is writable by others")
        }
        guard info.st_size >= 0, Int(info.st_size) <= limit else { throw QuiescenceFailure("\(path) is too large") }
        var bytes: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let got = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            guard let count = IOCount.checked(got, offered: chunk.count) else {
                throw QuiescenceFailure("cannot read \(path): errno \(errno)")
            }
            if count == 0 { break }
            bytes += chunk[..<count]
            guard bytes.count <= limit else { throw QuiescenceFailure("\(path) is too large") }
        }
        return bytes
    }
}

// MARK: Sockets

enum HostSockets {
    /// Whether the process holds a TCP or UDP socket bound to local port 53.
    /// Nil when its descriptors or a socket cannot be read; a process that
    /// exits meanwhile, or a descriptor closed meanwhile, holds nothing.
    static func holdsPort53(_ pid: pid_t) -> Bool? {
        guard let descriptors = socketDescriptors(pid) else { return nil }
        for fd in descriptors {
            var info = socket_fdinfo()
            let size = Int32(MemoryLayout<socket_fdinfo>.stride)
            errno = 0
            let got = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, size)
            if got != size {
                if errno == EBADF || errno == ESRCH { continue }
                return nil
            }
            let socket = info.psi
            let localPort: Int32
            switch Int(socket.soi_kind) {
            case Int(SOCKINFO_TCP): localPort = socket.soi_proto.pri_tcp.tcpsi_ini.insi_lport
            case Int(SOCKINFO_IN): localPort = socket.soi_proto.pri_in.insi_lport
            default: continue
            }
            guard socket.soi_protocol == IPPROTO_TCP || socket.soi_protocol == IPPROTO_UDP else { continue }
            // The port is stored in network byte order.
            if UInt16(bigEndian: UInt16(truncatingIfNeeded: localPort)) == 53 { return true }
        }
        return false
    }

    /// The process's socket descriptors; empty when it has exited.
    static func socketDescriptors(_ pid: pid_t) -> [Int32]? {
        let size = MemoryLayout<proc_fdinfo>.stride
        var capacity = 256
        while capacity <= 1 << 18 {
            var entries = [proc_fdinfo](repeating: proc_fdinfo(), count: capacity)
            errno = 0
            let bytes = entries.withUnsafeMutableBytes {
                proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count))
            }
            if bytes == 0 {
                // Zero with ESRCH is an exited process. Any other zero is
                // unreadable unless the process is gone or a zombie by now:
                // a live process with no descriptors at all is suspicious.
                if errno == ESRCH { return [] }
                switch LaneRun.processState(pid) {
                case .gone, .zombie: return []
                case .running, .unknown: return nil
                }
            }
            guard let filled = IOCount.checked(Int(bytes), offered: capacity * size), filled % size == 0 else { return nil }
            let count = filled / size
            if count < capacity {
                return entries.prefix(count).filter { $0.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) }.map(\.proc_fd)
            }
            capacity *= 4
        }
        return nil
    }
}

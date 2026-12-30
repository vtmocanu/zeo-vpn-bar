import CryptoKit
import Darwin
import Foundation
import SessionBrokerCore

/// The app's privileged helper launchd label (`PeerCodeSigningRequirements
/// .helperIdentifier`; a test keeps them equal). Snapshots record whether it
/// is registered.
public enum SessionHelper {
    public static let label = "io.github.vtmocanu.zeo-vpn-bar.helper"
}

/// One routing-table row, as compared between snapshots.
public struct RouteRow: Hashable, Comparable, Sendable, CustomStringConvertible {
    public let family: String
    public let destination: String
    public let gateway: String
    public let flags: String
    public let interface: String

    public static func < (lhs: RouteRow, rhs: RouteRow) -> Bool { lhs.description < rhs.description }
    public var description: String { "\(family) \(destination) \(gateway) \(flags) \(interface)" }
}

public enum HelperRegistration: String, Sendable {
    case registered
    case absent
}

/// The host state a lane or the app must leave as it found it.
///
/// Routes and resolver blocks are multisets, kept as sorted arrays: a
/// duplicate is a difference, while the table's row order and the resolver
/// block numbering are not.
public struct HostSnapshot: Equatable, Sendable {
    public let routes: [RouteRow]
    public let tunnels: Set<String>
    /// Normalized resolver blocks from `scutil --dns` (lines in their own
    /// order), plus one entry per file in the resolver directory with its
    /// digest.
    public let resolvers: [String]
    public let helper: HelperRegistration

    public init(routes: [RouteRow], tunnels: Set<String>, resolvers: [String], helper: HelperRegistration) {
        self.routes = routes.sorted()
        self.tunnels = tunnels
        self.resolvers = resolvers.sorted()
        self.helper = helper
    }
}

public enum SnapshotDifference: Hashable, Sendable {
    case routeAdded(RouteRow)
    case routeRemoved(RouteRow)
    case tunnelAdded(String)
    case tunnelRemoved(String)
    case resolverAdded(String)
    case resolverRemoved(String)
    case helper(from: HelperRegistration, to: HelperRegistration)
}

extension HostSnapshot {
    /// Every way `current` differs from this baseline. Empty means restored.
    public func differences(to current: HostSnapshot) -> [SnapshotDifference] {
        var out: [SnapshotDifference] = []
        out += multisetMinus(current.routes, routes).map { .routeAdded($0) }
        out += multisetMinus(routes, current.routes).map { .routeRemoved($0) }
        out += current.tunnels.subtracting(tunnels).sorted().map { .tunnelAdded($0) }
        out += tunnels.subtracting(current.tunnels).sorted().map { .tunnelRemoved($0) }
        out += multisetMinus(current.resolvers, resolvers).map { .resolverAdded($0) }
        out += multisetMinus(resolvers, current.resolvers).map { .resolverRemoved($0) }
        if helper != current.helper { out.append(.helper(from: helper, to: current.helper)) }
        return out
    }
}

/// Each element of `left` beyond its count in `right`, sorted.
func multisetMinus<T: Hashable & Comparable>(_ left: [T], _ right: [T]) -> [T] {
    var remaining = Dictionary(right.map { ($0, 1) }, uniquingKeysWith: +)
    var out: [T] = []
    for item in left {
        if let count = remaining[item], count > 0 { remaining[item] = count - 1 } else { out.append(item) }
    }
    return out.sorted()
}

public enum SnapshotFailure: Error, Equatable, Sendable {
    case routeTable(String)
    case resolvers(String)
    case interfaces(Int32)
    case helper(String)
    case tool(ToolFailure)
}

/// Parsers for the tools' text. The noise rules are provisional until the
/// first live session confirms them on a real host.
public enum SnapshotParsers {
    /// `netstat -rn`: both families, each a complete section (its family
    /// line, the column header and at least one row), IPv4 first; the text
    /// must end with a newline, so a truncated table fails. Expire and other
    /// trailing columns are dropped. Rows the kernel adds and ages by itself
    /// are excluded: cloned (flag `W`) and link-layer (flag `L`) rows, unless
    /// they are static (flag `S`), which are always kept. Duplicates are kept.
    /// `keepingKernelRows` keeps those rows too: a check for leftovers must
    /// see every row.
    public static func routes(_ text: String, keepingKernelRows: Bool = false) throws -> [RouteRow] {
        guard text.hasSuffix("\n") else { throw SnapshotFailure.routeTable("truncated (no final newline)") }
        var rows: [RouteRow] = []
        var families: [String] = []
        var family: String?
        var sawHeader = false
        var rawRows = 0
        func closeSection() throws {
            guard family != nil else { return }
            guard sawHeader else { throw SnapshotFailure.routeTable("section without a header") }
            guard rawRows > 0 else { throw SnapshotFailure.routeTable("section without rows") }
        }
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line == "Routing tables" { continue }
            if line == "Internet:" || line == "Internet6:" {
                try closeSection()
                family = line == "Internet:" ? "inet" : "inet6"
                families.append(family!)
                sawHeader = false
                rawRows = 0
                continue
            }
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let family else { throw SnapshotFailure.routeTable("row before a section") }
            if !sawHeader {
                guard Array(fields.prefix(4)) == ["Destination", "Gateway", "Flags", "Netif"] else {
                    throw SnapshotFailure.routeTable("header")
                }
                sawHeader = true
                continue
            }
            guard fields.count >= 4, fields.count <= 5 else { throw SnapshotFailure.routeTable("row width") }
            rawRows += 1
            let flags = fields[2]
            guard flags.allSatisfy({ $0.isLetter || $0.isNumber }) else { throw SnapshotFailure.routeTable("flags") }
            if !keepingKernelRows && (flags.contains("W") || flags.contains("L")) && !flags.contains("S") { continue }
            rows.append(RouteRow(family: family, destination: fields[0], gateway: fields[1], flags: flags, interface: fields[3]))
        }
        try closeSection()
        guard families == ["inet", "inet6"] else { throw SnapshotFailure.routeTable("sections \(families)") }
        return rows.sorted()
    }

    /// `scutil --dns`. Each resolver block becomes one string of its lines in
    /// their own order, indices kept (nameserver and search order matter);
    /// only the block numbering (`resolver #N`) is removed. Reachability and
    /// request-flag lines follow the network, not the session, so they are
    /// dropped; `if_index` keeps only the interface name. Blocks are a
    /// multiset: a duplicate block is a difference.
    public static func resolvers(_ text: String) throws -> [String] {
        var blocks: [String] = []
        var section: String?
        var current: [String]?
        func finish() {
            if let lines = current, let section { blocks.append(section + " | " + lines.joined(separator: " | ")) }
            current = nil
        }
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { finish(); continue }
            if line.hasPrefix("DNS configuration") { finish(); section = line; continue }
            if line.hasPrefix("resolver #") {
                finish()
                guard section != nil, line.dropFirst("resolver #".count).allSatisfy(\.isNumber) else {
                    throw SnapshotFailure.resolvers("resolver header")
                }
                current = []
                continue
            }
            guard current != nil, let colon = line.firstIndex(of: ":") else { throw SnapshotFailure.resolvers("line outside a block") }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces)
            var value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            let name = key.firstIndex(of: "[").map { String(key[..<$0]) } ?? key
            if name == "reach" || name == "flags" { continue }
            if name == "if_index", let open = value.firstIndex(of: "(") { value = String(value[open...]) }
            current!.append(key + ": " + value)
        }
        finish()
        guard section != nil else { throw SnapshotFailure.resolvers("no configuration") }
        return blocks.sorted()
    }

    /// `launchctl print system/<label>`: 0 registered, 113 not found (the
    /// status measured on the development host). Anything else is unreadable.
    public static func helper(_ status: LaneTermination) throws -> HelperRegistration {
        switch status {
        case .exited(0): return .registered
        case .exited(113): return .absent
        default: throw SnapshotFailure.helper("launchctl status \(status)")
        }
    }
}

public protocol HostSnapshotting: Sendable {
    /// Synchronous and blocking: call from a dedicated thread.
    func capture() throws -> HostSnapshot
}

/// Captures a snapshot from the system tools. Paths are injectable so tests
/// can substitute stubs that print recorded output.
public struct SystemSnapshotter: HostSnapshotting {
    public var netstat = "/usr/sbin/netstat"
    public var scutil = "/usr/sbin/scutil"
    public var launchctl = "/bin/launchctl"
    public var resolverDirectory = "/etc/resolver"
    public var helperLabel: String
    public var interfaces: @Sendable () throws -> Set<String> = SystemSnapshotter.tunnelInterfaces

    public init(helperLabel: String) { self.helperLabel = helperLabel }

    public func capture() throws -> HostSnapshot {
        let routes = try SnapshotParsers.routes(try text(netstat, ["-rn"]))
        let scoped = try SnapshotParsers.resolvers(try text(scutil, ["--dns"]))
        let files = try resolverFiles()
        let helperStatus: ToolOutput
        do { helperStatus = try ToolCommand.run(launchctl, ["print", "system/" + helperLabel]) } catch let failure as ToolFailure {
            throw SnapshotFailure.tool(failure)
        }
        return HostSnapshot(routes: routes, tunnels: try interfaces(), resolvers: scoped + files,
                            helper: try SnapshotParsers.helper(helperStatus.status))
    }

    private func text(_ path: String, _ arguments: [String]) throws -> String {
        let output: ToolOutput
        do { output = try ToolCommand.run(path, arguments) } catch let failure as ToolFailure { throw SnapshotFailure.tool(failure) }
        guard output.status == .exited(0) else { throw SnapshotFailure.tool(.spawn(path, -1)) }
        guard let text = String(bytes: output.stdout, encoding: .utf8) else { throw SnapshotFailure.tool(.read(path, EILSEQ)) }
        return text
    }

    /// One entry per regular file in the resolver directory: name and digest.
    /// A missing directory is empty; anything unreadable fails.
    func resolverFiles() throws -> [String] {
        let fd = open(resolverDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return [] }
            throw SnapshotFailure.resolvers("directory errno \(errno)")
        }
        defer { close(fd) }
        var out: [String] = []
        let names: [String]
        do { names = try DirectoryTree.names(fd, label: resolverDirectory) } catch { throw SnapshotFailure.resolvers("listing") }
        guard names.count <= 1_000 else { throw SnapshotFailure.resolvers("too many files") }
        for name in names {
            let file = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard file >= 0 else { throw SnapshotFailure.resolvers("\(name) errno \(errno)") }
            defer { close(file) }
            var info = stat()
            guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size <= 64 * 1024 else {
                throw SnapshotFailure.resolvers("\(name) not a small regular file")
            }
            let (digest, _) = try FileDigest.sha256(descriptor: file, limit: 64 * 1024)
            out.append("resolver-file \(name) \(digest)")
        }
        return out
    }

    /// Every `utun` interface, from the kernel's interface index.
    public static func tunnelInterfaces() throws -> Set<String> {
        guard let list = if_nameindex() else { throw SnapshotFailure.interfaces(errno) }
        defer { if_freenameindex(list) }
        var names = Set<String>()
        var entry = list
        while entry.pointee.if_index != 0, let name = entry.pointee.if_name {
            let text = String(cString: name)
            if text.hasPrefix("utun") { names.insert(text) }
            entry = entry.advanced(by: 1)
        }
        return names
    }
}

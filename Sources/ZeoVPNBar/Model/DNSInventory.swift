#if ZEOVPN_ROUTE_SLICE
import Darwin
import Foundation
import SystemConfiguration
import VPNCore

/// The DNS settings of this Mac that did not come from Zeo (PRD #4, M7): what
/// the network services and the files in `/etc/resolver` list. It only reads.
///
/// It says what is configured, not which entry a lookup uses: that also
/// depends on the interface and the order, which only macOS knows.
struct DNSInventory: Equatable, Sendable {
    /// One configuration that answers for certain names.
    struct Entry: Equatable, Sendable {
        let domains: [DNSDomain]
        /// Each an address, for some with a port or an interface.
        let servers: [String]

        init(domains: [DNSDomain], servers: [String]) {
            self.domains = domains
            self.servers = servers
        }
    }

    struct Overlap: Hashable, Sendable {
        let domain: DNSDomain
        let servers: [String]
    }

    let entries: [Entry]
    /// The DNS servers for all other names.
    let systemServers: [IPAddressLiteral]
    /// False when something could not be read or was too much.
    let isComplete: Bool

    init(entries: [Entry], systemServers: [IPAddressLiteral], isComplete: Bool) {
        self.entries = entries
        self.systemServers = systemServers
        self.isComplete = isComplete
    }

    /// The entries for one of `names` or for a name below it, each once.
    func overlaps(_ names: some Sequence<DNSDomain>) -> [Overlap] {
        let names = Array(names)
        var seen: Set<Overlap> = []
        var found: [Overlap] = []
        for entry in entries {
            for domain in entry.domains where names.contains(where: { domain == $0 || domain.rawValue.hasSuffix("." + $0.rawValue) }) {
                let overlap = Overlap(domain: domain, servers: entry.servers)
                if seen.insert(overlap).inserted { found.append(overlap) }
            }
        }
        return found
    }

    /// The system's DNS servers with a loopback address.
    var localServers: [IPAddressLiteral] {
        systemServers.filter { $0.family == .ipv4 ? $0.bytes[0] == 127 : $0.bytes == [UInt8](repeating: 0, count: 15) + [1] }
    }
}

// MARK: Reading

extension DNSInventory {
    static let maximumEntries = 256
    static let maximumDomainsPerEntry = 64
    static let maximumServersPerEntry = 8
    static let maximumFiles = 64
    static let maximumFileBytes = 4_096
    static let globalKey = "State:/Network/Global/DNS"
    static let servicePattern = "State:/Network/Service/[^/]+/DNS"

    /// Reads now. It can block for a moment, so not on the main thread.
    static func read() -> DNSInventory {
        let store = SCDynamicStoreCreate(nil, "zeovpn-dns-inventory" as CFString, nil, nil)
        let values = store.flatMap { SCDynamicStoreCopyMultiple($0, [globalKey] as CFArray, [servicePattern] as CFArray) }
        let folder = resolverFiles(in: "/etc/resolver")
        return DNSInventory(store: values as? [String: Any], files: folder.files, isEveryFile: folder.isComplete)
    }

    /// `store` is nil when it could not be read; a file's text likewise.
    init(store: [String: Any]?, files: [(name: String, text: String?)], isEveryFile: Bool = true) {
        var entries: [Entry] = []
        var isComplete = store != nil && isEveryFile
        for (key, value) in (store ?? [:]).sorted(by: { $0.key < $1.key }) where key != Self.globalKey && !key.hasPrefix(ZeoResolverKeys.prefix) {
            guard let value = value as? [String: Any], let names = Self.strings(value["SupplementalMatchDomains"]),
                  let servers = Self.strings(value["ServerAddresses"]) else {
                isComplete = false
                continue
            }
            // An empty name stands for all names, which no VPN of Zeo has.
            Self.add(names.filter { !$0.isEmpty }, servers, to: &entries, &isComplete)
        }
        for file in files {
            guard let text = file.text else {
                isComplete = false
                continue
            }
            let (domain, servers) = Self.resolverFile(text)
            Self.add([domain ?? file.name], servers, to: &entries, &isComplete)
        }
        self.entries = entries

        var addresses: [IPAddressLiteral] = []
        if let value = store?[Self.globalKey] {
            if let value = value as? [String: Any], let servers = Self.strings(value["ServerAddresses"]) {
                addresses = servers.prefix(Self.maximumServersPerEntry).compactMap { Self.server($0)?.address }
                if addresses.count < servers.count { isComplete = false }
            } else {
                isComplete = false
            }
        }
        systemServers = addresses
        self.isComplete = isComplete
    }

    private static func add(_ names: [String], _ servers: [String], to entries: inout [Entry], _ isComplete: inout Bool) {
        guard !names.isEmpty else { return }
        let domains = names.prefix(maximumDomainsPerEntry).compactMap(domain)
        let known = servers.prefix(maximumServersPerEntry).compactMap { server($0)?.text }
        if domains.count < names.count || known.count < servers.count { isComplete = false }
        guard !domains.isEmpty else { return }
        guard entries.count < maximumEntries else {
            isComplete = false
            return
        }
        entries.append(Entry(domains: domains, servers: known))
    }

    /// Empty for an absent value, nil for one of another type.
    private static func strings(_ value: Any?) -> [String]? {
        guard let value else { return [] }
        return value as? [String]
    }

    /// Other programs also write capitals and a dot at the end.
    private static func domain(_ text: String) -> DNSDomain? {
        let text = text.lowercased()
        return DNSDomain(rawValue: text.hasSuffix(".") ? String(text.dropLast()) : text)
    }

    /// An address, an IPv4 address with ".port" as resolver files have it, or a
    /// link-local IPv6 address with its interface. Nil for anything else.
    private static func server(_ text: String) -> (text: String, address: IPAddressLiteral)? {
        guard text.count <= 64 else { return nil }
        if let address = IPAddressLiteral(rawValue: text) { return (address.rawValue, address) }
        let zoned = text.split(separator: "%", omittingEmptySubsequences: false)
        if zoned.count == 2 {
            guard let address = IPAddressLiteral(rawValue: String(zoned[0])), address.family == .ipv6,
                  address.bytes[0] == 0xfe, address.bytes[1] & 0xc0 == 0x80,
                  (1...Int(IFNAMSIZ)).contains(zoned[1].count), zoned[1].allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) })
            else { return nil }
            return (address.rawValue + "%" + zoned[1], address)
        }
        guard let dot = text.lastIndex(of: "."), let port = UInt16(text[text.index(after: dot)...]), port > 0,
              let address = IPAddressLiteral(rawValue: String(text[..<dot])), address.family == .ipv4 else { return nil }
        return ("\(address.rawValue) port \(port)", address)
    }

    /// The two keywords that count here (`man 5 resolver`): the file's name is
    /// the domain unless `domain` gives another; the last one counts.
    private static func resolverFile(_ text: String) -> (domain: String?, servers: [String]) {
        var domain: String?
        var servers: [String] = []
        // Only a line feed ends a line; one before it can be a carriage return.
        for line in text.unicodeScalars.split(separator: "\n").map(String.init) {
            let words = line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\r" })
            guard words.count >= 2, line.first == words[0].first else { continue }
            switch words[0] {
            case "domain": domain = String(words[1])
            case "nameserver": servers.append(String(words[1]))
            default: break
            }
        }
        return (domain, servers)
    }

    /// The files of a folder, at most ``maximumFiles``; `text` is nil for one
    /// that could not be read. Not complete when the folder could not be read
    /// or has more. A missing folder has no files.
    static func resolverFiles(in folder: String) -> (files: [(name: String, text: String?)], isComplete: Bool) {
        guard let directory = opendir(folder) else { return ([], errno == ENOENT) }
        defer { closedir(directory) }
        var names: [String] = []
        var isComplete = true
        errno = 0
        while let entry = readdir(directory) {
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(cString: $0) }
            }
            // Hidden files, such as those of the Finder.
            if name.hasPrefix(".") { continue }
            guard names.count < maximumFiles else {
                isComplete = false
                break
            }
            names.append(name)
            errno = 0
        }
        if errno != 0 { isComplete = false }
        let descriptor = dirfd(directory)
        return (names.sorted().map { ($0, text(of: $0, in: descriptor)) }, isComplete)
    }

    /// Only a regular file of the folder itself, read as Latin-1: whatever
    /// matters in it is ASCII, and comments can be anything. A link is not followed: it can
    /// lead anywhere. Never waits for a pipe.
    private static func text(of name: String, in folder: Int32) -> String? {
        let descriptor = openat(folder, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return nil }
        var bytes: [UInt8] = []
        var buffer = [UInt8](repeating: 0, count: maximumFileBytes + 1)
        while bytes.count <= maximumFileBytes {
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count == 0 { return String(bytes: bytes, encoding: .isoLatin1) }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            bytes += buffer.prefix(count)
        }
        return nil
    }
}
#endif

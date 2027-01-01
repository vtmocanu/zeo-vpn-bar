import COpenConnect
import Darwin
import Foundation
import VPNCore

/// Called only synchronously inside the library's setup/reconnected handlers.
/// Returned value types own all text; no pointer survives the callback.
enum NetworkMetadataMapper {
    static func copy(
        _ info: oc_ip_info, gateway: IPAddressLiteral,
        options: UnsafePointer<oc_vpn_option>? = nil,
        engineProtocol: OpenConnectProtocol = .anyConnect
    ) throws -> EngineNetworkMetadata {
        if let reported = info.gateway_addr {
            guard try address(reported) == gateway else { throw EngineNetworkMetadataError.addressEqualsGateway }
        }
        var ipv4: IPv4Assignment?
        if let value = info.addr {
            guard let mask = info.netmask else { throw EngineNetworkMetadataError.invalidIPv4Assignment }
            ipv4 = try IPv4Assignment(address: address(value), netmask: address(mask))
        }
        var ipv6: IPv6Assignment?
        if let value = info.netmask6 {
            let parts = try text(value, limit: 96).split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count == 2, let bits = UInt8(parts[1]), (1...128).contains(bits) else {
                throw EngineNetworkMetadataError.invalidIPv6Assignment
            }
            let pushed = try String(parts[0]).withCString { try address($0) }
            let host = try info.addr6.map { try address($0) } ?? pushed
            guard host.family == .ipv6, pushed.family == .ipv6 else { throw EngineNetworkMetadataError.invalidIPv6Assignment }
            ipv6 = try IPv6Assignment(address: host, prefixLength: bits)
        } else if let value = info.addr6 {
            ipv6 = try IPv6Assignment(address: address(value), prefixLength: 128)
        }
        guard let mtu = UInt16(exactly: info.mtu) else { throw EngineNetworkMetadataError.invalidMTU }
        let dns = try [info.dns.0, info.dns.1, info.dns.2].compactMap { pointer in
            try pointer.map { try address($0) }
        }
        var overflow: EngineNetworkOverflow = []
        // ip_info stores only three DNS slots; the option list retains the
        // excess pushed headers, so inspect it to preserve overflow evidence.
        // The scan counts only DNS headers: hitting its bound means the DNS
        // count is unknown, never that routes are missing.
        var option = options
        var dnsCount = 0
        var scannedOptions = 0
        var routeHeaders = RouteHeaders(areAllSeen: options != nil)
        while let current = option {
            guard scannedOptions < 1_024 else { overflow.insert(.dnsServers); routeHeaders.areAllSeen = false; break }
            scannedOptions += 1
            if let name = current.pointee.option,
               strcmp(name, "X-CSTP-DNS") == 0 || strcmp(name, "X-CSTP-DNS-IP6") == 0 {
                dnsCount += 1
            }
            if let name = current.pointee.option { routeHeaders.see(name) }
            option = current.pointee.next.map { UnsafePointer($0) }
        }
        if dnsCount > EngineNetworkMetadata.maximumDNSServers { overflow.insert(.dnsServers) }
        let domains = try domainList(info.split_dns, overflow: &overflow)
        let include = try prefixes(info.split_includes, overflow: &overflow)
        let exclude = try prefixes(info.split_excludes, overflow: &overflow)
        let defaultDomain: DNSDomain?
        var unused: [DNSDomain] = [], moreUnused = false
        if let pushed = info.domain, engineProtocol == .globalProtect {
            // OpenConnect 9.21 gpst.c:509-518 joins search suffixes with spaces.
            // A4 uses the first, validates every extra, and reports the loss;
            // search suffixes are not split DNS. The extras are only shown. Bound the source text before
            // creating Swift values. gpst.c:489-502 silently discards DNS
            // servers beyond three, which its public API cannot expose.
            let suffixes = try text(pushed, limit: 32_768).split(separator: " ")
            guard !suffixes.isEmpty else { throw EngineNetworkMetadataError.invalidDNSServer }
            var first: DNSDomain?
            var seen = Set(domains)
            for suffix in suffixes {
                guard let validated = DNSDomain(rawValue: String(suffix)) else {
                    throw EngineNetworkMetadataError.invalidDNSServer
                }
                if first == nil { first = validated }
                // The first comes before the others, so it is never among them.
                guard seen.insert(validated).inserted, validated != first else { continue }
                let hasRoom = EngineNetworkMetadata.hasRoom(for: validated.rawValue.utf8.count, beside: unused)
                if hasRoom { unused.append(validated) } else { moreUnused = true }
            }
            defaultDomain = first
            // Not for one that is sent twice or is a split name too: nothing is left out then.
            if !unused.isEmpty { overflow.insert(.searchDomains) }
        } else { defaultDomain = try info.domain.map { try domain($0) } }
        func offer(_ family: IPAddressLiteral.Family, hasAddress: Bool) -> AllTrafficOffer {
            guard hasAddress else { return .none }
            guard engineProtocol == .anyConnect, !overflow.contains(.routePrefixes) else { return .unclear }
            guard routeHeaders.includes == count(info.split_includes), routeHeaders.excludes == count(info.split_excludes) else { return .unclear }
            return routeHeaders.offer(of: include, family)
        }
        return try EngineNetworkMetadata(
            ipv4: ipv4, ipv6: ipv6, mtu: mtu, dnsServers: dns,
            defaultDomain: defaultDomain, splitDNSDomains: domains,
            ipv4SplitInclude: include.filter { $0.address.family == .ipv4 },
            ipv4SplitExclude: exclude.filter { $0.address.family == .ipv4 },
            ipv6SplitInclude: include.filter { $0.address.family == .ipv6 },
            ipv6SplitExclude: exclude.filter { $0.address.family == .ipv6 },
            gatewayAddress: gateway, overflow: overflow,
            unusedSearchDomains: unused, moreUnusedSearchDomains: moreUnused,
            allTrafficIPv4: offer(.ipv4, hasAddress: ipv4 != nil), allTrafficIPv6: offer(.ipv6, hasAddress: ipv6 != nil)
        )
    }

    /// What the headers of an AnyConnect server say about its route lists. The
    /// library reads their names with exact letters (OpenConnect 9.21
    /// cstp.c:621-641) and skips others without a word, so a list can be lost
    /// that only the options still show. So can one entry, for lack of memory:
    /// each header must have its entry. A name that does not begin with
    /// `X-CSTP-` in these letters leaves no trace at all. A server or proxy
    /// that changes the letters of all names brings no connection, as the
    /// library then finds no MTU; one that changes only those of a route is
    /// not noticed here. GlobalProtect has no such headers, and
    /// the library repairs a configuration that was cut off (gpst.c:242), so
    /// nothing tells there whether a list is whole.
    private struct RouteHeaders {
        private static let prefix = "X-CSTP-Split-", list = "X-CSTP-Split-Include"
        var areAllSeen: Bool
        private(set) var includes = 0
        private(set) var excludes = 0
        private var hasList = false
        private var hasUnread = false

        init(areAllSeen: Bool) { self.areAllSeen = areAllSeen }

        mutating func see(_ name: UnsafePointer<CChar>) {
            guard strncasecmp(name, Self.prefix, Self.prefix.utf8.count) == 0 else { return }
            if strncasecmp(name, Self.list, Self.list.utf8.count) == 0 { hasList = true }
            switch String(cString: name) {
            case "X-CSTP-Split-Include", "X-CSTP-Split-Include-IP6": includes += 1
            case "X-CSTP-Split-Exclude", "X-CSTP-Split-Exclude-IP6": excludes += 1
            case "X-CSTP-Split-DNS": break
            default: hasUnread = true
            }
        }

        /// By the protocol (draft-mavrogiannopoulos-openconnect, 2.2.5) no
        /// list at all means everything. It does not say what a list for only
        /// the other family means.
        func offer(of routes: [IPPrefix], _ family: IPAddressLiteral.Family) -> AllTrafficOffer {
            guard areAllSeen, !hasUnread else { return .unclear }
            if AllTrafficOffer.coversEverything(routes, family) { return .explicit }
            if routes.contains(where: { $0.address.family == family }) { return .none }
            return hasList || !routes.isEmpty ? .unclear : .byProtocol
        }
    }

    /// As far as the scan of the options goes.
    private static func count(_ first: UnsafeMutablePointer<oc_split_include>?) -> Int {
        var (entry, count) = (first, 0)
        while let current = entry, count <= 1_024 { (entry, count) = (current.pointee.next, count + 1) }
        return count
    }

    private static func text(_ pointer: UnsafePointer<CChar>, limit: Int) throws -> String {
        guard strnlen(pointer, limit + 1) <= limit, let value = String(validatingCString: pointer) else {
            throw EngineNetworkMetadataError.familyMismatch
        }
        return value
    }

    private static func address(_ pointer: UnsafePointer<CChar>) throws -> IPAddressLiteral {
        let raw = try text(pointer, limit: 47)
        for family in [AF_INET, AF_INET6] {
            var bytes = [UInt8](repeating: 0, count: 16)
            let parsed = raw.withCString { source in bytes.withUnsafeMutableBytes { inet_pton(family, source, $0.baseAddress) } }
            if parsed != 1 { continue }
            var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            let result = bytes.withUnsafeBytes { inet_ntop(family, $0.baseAddress, &output, socklen_t(output.count)) }
            let formatted = String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if result != nil, let value = IPAddressLiteral(rawValue: formatted) { return value }
        }
        throw EngineNetworkMetadataError.familyMismatch
    }

    private static func domain(_ pointer: UnsafePointer<CChar>) throws -> DNSDomain {
        guard let value = DNSDomain(rawValue: try text(pointer, limit: DNSDomain.maximumBytes)) else {
            throw EngineNetworkMetadataError.invalidDNSServer
        }
        return value
    }

    private static func prefix(_ pointer: UnsafePointer<CChar>) throws -> IPPrefix {
        let raw = try text(pointer, limit: 96)
        if let value = IPPrefix(rawValue: raw) { return value }
        let parts = raw.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2 else { throw EngineNetworkMetadataError.familyMismatch }
        let normalized = try String(parts[0]).withCString { try address($0) }
        let bits: Int
        if let number = Int(parts[1]) { bits = number }
        else {
            let mask = try String(parts[1]).withCString { try address($0) }
            guard mask.family == .ipv4 else { throw EngineNetworkMetadataError.familyMismatch }
            let word = mask.bytes.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            let inverted = ~word
            guard inverted & (inverted &+ 1) == 0 else { throw EngineNetworkMetadataError.familyMismatch }
            bits = word.nonzeroBitCount
        }
        guard let value = IPPrefix(rawValue: "\(normalized.rawValue)/\(bits)") else { throw EngineNetworkMetadataError.familyMismatch }
        return value
    }

    private static func domainList(_ first: UnsafeMutablePointer<oc_split_include>?, overflow: inout EngineNetworkOverflow) throws -> [DNSDomain] {
        var values: [DNSDomain] = []
        var current = first
        while let entry = current {
            guard values.count < EngineNetworkMetadata.maximumSplitDNSDomains else { overflow.insert(.splitDNSDomains); break }
            guard let route = entry.pointee.route else { throw EngineNetworkMetadataError.invalidDNSServer }
            values.append(try domain(route))
            current = entry.pointee.next
        }
        return values
    }

    private static func prefixes(_ first: UnsafeMutablePointer<oc_split_include>?, overflow: inout EngineNetworkOverflow) throws -> [IPPrefix] {
        var values: [IPPrefix] = []
        var counts = [0, 0]
        var current = first
        var scanned = 0
        while let entry = current {
            // At most two bounded family lists plus the first overflow entry.
            guard scanned < 2 * EngineNetworkMetadata.maximumPrefixesPerList + 1 else { overflow.insert(.routePrefixes); break }
            scanned += 1
            guard let route = entry.pointee.route else { throw EngineNetworkMetadataError.familyMismatch }
            let value = try prefix(route)
            let family = value.address.family == .ipv4 ? 0 : 1
            if counts[family] < EngineNetworkMetadata.maximumPrefixesPerList {
                values.append(value); counts[family] += 1
            } else { overflow.insert(.routePrefixes) }
            current = entry.pointee.next
        }
        return values
    }
}

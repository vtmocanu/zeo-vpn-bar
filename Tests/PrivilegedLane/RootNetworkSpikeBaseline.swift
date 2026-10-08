#if DEBUG
import CryptoKit
import Darwin
import Foundation
import PrivilegedLaneProtocol
import SystemConfiguration

enum RootNetworkSpikeBaseline {
    static func capture(nonce: NetworkSpikeNonce) throws -> NetworkSpikeBaseline {
        guard getuid() == 0, geteuid() == 0 else { throw GuardFailure.rootRequired }
        let rows = try LaneRoutes.capture(interface: nil)
        let marked = rows.filter { row in
            let fields = row.split(separator: " ")
            return fields.count >= 3 && fields[2].contains("1")
        }
        let defaults = rows.filter { $0.split(separator: " ").first == "default" }
        guard let store = SCDynamicStoreCreate(nil, "network-spike-baseline" as CFString, nil, nil) else {
            throw RootNetworkSpikeFailure.baseline
        }
        var primary: [String: String] = [:]
        for family in ["IPv4", "IPv6"] {
            let key = "State:/Network/Global/" + family
            if let raw = SCDynamicStoreCopyValue(store, key as CFString) {
                guard let dictionary = raw as? [String: Any] else { throw RootNetworkSpikeFailure.baseline }
                for property in ["PrimaryService", "PrimaryInterface"] {
                    if let value = dictionary[property] {
                        guard let value = value as? String else { throw RootNetworkSpikeFailure.baseline }
                        primary[family + property] = value
                    }
                }
            } else if SCError() != kSCStatusNoKey { throw RootNetworkSpikeFailure.baseline }
        }
        let expression = "^" + NSRegularExpression.escapedPattern(for: NetworkSpikeStoreIdentity.prefix(nonce: nonce)) + "[0-7]/(DNS|IPv4)$"
        guard let keys = SCDynamicStoreCopyKeyList(store, expression as CFString) as? [String], keys.count <= 128 else {
            throw RootNetworkSpikeFailure.baseline
        }
        let physical = Set(defaults.compactMap { row -> String? in
            let fields = row.split(separator: " ")
            return fields.count >= 4 ? String(fields[3]) : nil
        })
        return try NetworkSpikeBaseline(
            markedRoutes: digest(marked.sorted()), defaultRoutes: digest(defaults.sorted()),
            primaryIdentity: digest(primary), physicalInterfaces: digest(physical.sorted()),
            ownedStoreKeyCount: UInt32(keys.count),
            resolverConfiguration: digest([try RootNetworkSpikeRead.output("/usr/sbin/scutil", ["--dns"])])
        )
    }

    /// A conservative set for stability checks. Capture setup will narrow to
    /// physical egress and exclude explicitly owned fixtures; identifiers
    /// remain in memory and never enter reports or the manifest.
    static func physicalInterfaceNames(excluding ownedInterfaces: Set<String> = []) throws -> Set<String> {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { throw RootNetworkSpikeFailure.baseline }
        defer { if let list { freeifaddrs(list) } }
        var names: Set<String> = []
        var cursor = list
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let flags = entry.pointee.ifa_flags
            guard flags & UInt32(IFF_UP | IFF_RUNNING) == UInt32(IFF_UP | IFF_RUNNING),
                  flags & UInt32(IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                  let address = entry.pointee.ifa_addr,
                  Int32(address.pointee.sa_family) == AF_INET || Int32(address.pointee.sa_family) == AF_INET6 else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            if !ownedInterfaces.contains(name) { names.insert(name) }
        }
        return names
    }

    private static func digest(_ object: Any) throws -> NetworkSpikeDigest {
        let data = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        let hex = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
        return try NetworkSpikeDigest(hex)
    }
}
#endif

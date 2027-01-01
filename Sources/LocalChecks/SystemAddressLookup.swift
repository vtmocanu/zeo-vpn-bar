import VPNCore

/// The system's lookup for a caller that only needs a server's addresses.
public enum SystemAddressLookup {
    /// IPv4 only, in the order in which the system names them. An address is its
    /// own answer, and an IPv6 one has none. Empty when there is none. Nil when
    /// the task was cancelled before the system had answered. The lookup is over
    /// when this returns, so one that gets no answer leaves nothing behind.
    @Sendable public static func ipv4Addresses(of name: String) async -> [IPAddressLiteral]? {
        if let address = IPAddressLiteral(rawValue: name) { return address.family == .ipv4 ? [address] : [] }
        return await addresses(from: SystemHostLookup(name, families: [.ipv4]))
    }

    static func addresses(from lookup: any HostLookup) async -> [IPAddressLiteral]? {
        // More than there can be: it waits until the system has said all.
        let last = await lookup.progress(beyond: .max)
        // What arrives between the two came too late.
        _ = await lookup.finish()
        return last.addresses.isEmpty && last.state == .open ? nil : last.addresses
    }
}

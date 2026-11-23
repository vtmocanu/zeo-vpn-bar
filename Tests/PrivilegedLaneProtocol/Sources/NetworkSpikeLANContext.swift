import Foundation

/// Diagnostics for one equal-LAN-prefix observation window (measurement 7).
/// Every value comes from the same window; read failures stay unknown (nil)
/// rather than becoming false or zero. Only documentation-prefix routes are
/// summarized, as kinds and native flag letters, never raw output.
public struct NetworkSpikeLANContext: Codable, Equatable, Sendable {
    public enum InterfaceKind: String, Codable, Sendable { case tunnel, lan, peer, other }
    public enum Lookup: String, Codable, Sendable {
        /// The kernel returned a route; `interface` names its kind.
        case selected
        /// The kernel answered ESRCH: no route.
        case notInTable
        /// Any other failure; proves nothing.
        case failed
    }
    public struct RouteGet: Codable, Equatable, Sendable {
        public let lookup: Lookup
        public let interface: InterfaceKind?
        public let errnoCode: Int32?
        public init(lookup: Lookup, interface: InterfaceKind?, errnoCode: Int32?) {
            self.lookup = lookup; self.interface = interface; self.errnoCode = errnoCode
        }
    }
    public struct InterfaceState: Codable, Equatable, Sendable {
        public let up: Bool
        public let running: Bool
        /// Nil when no IPv4 address is assigned; -2 for a non-contiguous mask.
        public let maskLength: Int8?
        public init(up: Bool, running: Bool, maskLength: Int8?) { self.up = up; self.running = running; self.maskLength = maskLength }
    }
    public struct Row: Codable, Equatable, Sendable {
        /// A host inside the prefix, or the prefix itself.
        public let host: Bool
        public let interface: InterfaceKind
        /// Native netstat flag letters in the fixed alphabet.
        public let flags: String
        /// The row carried flag characters outside the alphabet.
        public let unknownFlags: Bool
        public init(host: Bool, interface: InterfaceKind, flags: String, unknownFlags: Bool = false) {
            self.host = host; self.interface = interface; self.flags = flags; self.unknownFlags = unknownFlags
        }
    }
    /// One parse of a table dump: the summary and the connected-route answer
    /// come from the same rows.
    public struct Summary: Equatable, Sendable {
        public let count: UInt16
        public let rows: [Row]
        /// The prefix itself on the LAN interface without the spike's marker.
        public let connected: Bool
    }
    /// The fixture LAN address on the LAN interface, by `getifaddrs`.
    public enum AddressState: String, Codable, Sendable {
        /// 192.0.2.20/24.
        case expected
        /// 192.0.2.20 under another mask.
        case changed
        case absent
        case unreadable
    }
    public static let maximumRows = 8
    public static let flagAlphabet = Set("123ABbCcDGHIiLlMmnRrSsUWXY")

    public let variant: NetworkSpikeVariant
    /// The errno of the address mutation that preceded this window (0 for
    /// success), when there was one in it.
    public let addressStatus: Int32?
    /// The errno of the reassignment's delete, for the reassignment window.
    public let removalStatus: Int32?
    /// The address after the delete, for the reassignment window.
    public let afterRemoval: AddressState?
    public let lanState: InterfaceState?
    public let peerState: InterfaceState?
    /// Nil when the table could not be read or parsed.
    public let matchingRows: UInt16?
    /// Up to `maximumRows` of the matching rows, from the same snapshot.
    public let rows: [Row]
    public let unscoped: RouteGet
    public let scoped: RouteGet

    public init?(variant: NetworkSpikeVariant, addressStatus: Int32?, removalStatus: Int32?, afterRemoval: AddressState? = nil,
                 lanState: InterfaceState?, peerState: InterfaceState?,
                 matchingRows: UInt16?, rows: [Row], unscoped: RouteGet, scoped: RouteGet) {
        let windows: [NetworkSpikeVariant] = [.beforeRemoval, .afterRemoval, .afterReassign]
        let counted: Bool = if let matchingRows { Int(matchingRows) >= rows.count } else { rows.isEmpty }
        let flagsValid = rows.allSatisfy { row in
            row.flags.count <= 16 && (!row.flags.isEmpty || row.unknownFlags) && row.flags.allSatisfy { Self.flagAlphabet.contains($0) }
        }
        let errno = 0...106 as ClosedRange<Int32>
        let lookupsValid = [unscoped, scoped].allSatisfy { get in
            let selected: Bool = get.lookup == .selected, failed: Bool = get.lookup == .failed
            return selected == (get.interface != nil) && failed == (get.errnoCode != nil) && (get.errnoCode.map { $0 > 0 && errno.contains($0) } ?? true)
        }
        let statusesValid = [addressStatus, removalStatus].allSatisfy { $0.map(errno.contains) ?? true }
        let masksValid = [lanState, peerState].allSatisfy { state in state?.maskLength.map { (-2...32).contains($0) && $0 != -1 } ?? true }
        let reassignment = variant == .afterReassign || (removalStatus == nil && afterRemoval == nil)
        guard windows.contains(variant), rows.count <= Self.maximumRows, counted, flagsValid, lookupsValid, statusesValid, masksValid,
              reassignment else { return nil }
        self.variant = variant; self.addressStatus = addressStatus; self.removalStatus = removalStatus; self.afterRemoval = afterRemoval
        self.lanState = lanState; self.peerState = peerState; self.matchingRows = matchingRows; self.rows = rows
        self.unscoped = unscoped; self.scoped = scoped
    }

    private enum CodingKeys: String, CodingKey {
        case variant, addressStatus, removalStatus, afterRemoval, lanState, peerState, matchingRows, rows, unscoped, scoped
    }
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        guard let value = Self(
            variant: try c.decode(NetworkSpikeVariant.self, forKey: .variant),
            addressStatus: try c.decodeIfPresent(Int32.self, forKey: .addressStatus),
            removalStatus: try c.decodeIfPresent(Int32.self, forKey: .removalStatus),
            afterRemoval: try c.decodeIfPresent(AddressState.self, forKey: .afterRemoval),
            lanState: try c.decodeIfPresent(InterfaceState.self, forKey: .lanState), peerState: try c.decodeIfPresent(InterfaceState.self, forKey: .peerState),
            matchingRows: try c.decodeIfPresent(UInt16.self, forKey: .matchingRows), rows: try c.decode([Row].self, forKey: .rows),
            unscoped: try c.decode(RouteGet.self, forKey: .unscoped), scoped: try c.decode(RouteGet.self, forKey: .scoped))
        else { throw DecodingError.dataCorruptedError(forKey: .rows, in: c, debugDescription: "invalid LAN context") }
        self = value
    }

    /// Rows of a `netstat -rn -f inet` dump inside the fixture LAN prefix,
    /// with native flags. Nil (unknown) when the dump has no valid header or
    /// any row that names the prefix cannot be parsed.
    public static func summarize(_ dump: String, tunnel: String, lan: String, peer: String) -> Summary? {
        let lines = dump.split(separator: "\n").map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init) }
        let headers = lines.filter { $0.first == "Destination" }
        guard !headers.isEmpty, headers.allSatisfy({ Array($0.prefix(4)) == ["Destination", "Gateway", "Flags", "Netif"] }) else { return nil }
        var count = 0, rows: [Row] = [], connected = false
        for fields in lines where fields.first != "Destination" {
            guard let first = fields.first, first == "192.0.2" || first.hasPrefix("192.0.2/") || first.hasPrefix("192.0.2.")
                || first.hasPrefix("192.0.2%") else { continue }
            guard fields.count >= 4 else { return nil }
            let destination = first.split(separator: "%", omittingEmptySubsequences: false).first.map(String.init) ?? first
            let network = ["192.0.2", "192.0.2/24", "192.0.2.0/24"].contains(destination)
            let bare = destination.hasSuffix("/32") ? String(destination.dropLast(3)) : destination
            let parts = bare.split(separator: ".", omittingEmptySubsequences: false)
            let host = !network && parts.count == 4 && Array(parts.prefix(3)) == ["192", "0", "2"]
                && !parts[3].isEmpty && parts[3].count <= 3 && parts[3].allSatisfy { ("0"..."9").contains($0) }
                && UInt8(parts[3]) != nil && (parts[3] == "0" || !parts[3].hasPrefix("0"))
            // A row naming the prefix in any other form is not understood.
            guard network || host else { return nil }
            count += 1
            let kind: InterfaceKind = fields[3] == tunnel ? .tunnel : fields[3] == lan ? .lan : fields[3] == peer ? .peer : .other
            let known = String(fields[2].filter { flagAlphabet.contains($0) }.prefix(16))
            let unknown = known.count != fields[2].count
            if network && kind == .lan && !fields[2].contains("1") { connected = true }
            if rows.count < maximumRows { rows.append(.init(host: host, interface: kind, flags: known, unknownFlags: unknown)) }
        }
        return Summary(count: UInt16(min(count, Int(UInt16.max))), rows: rows, connected: connected)
    }
}

/// The parent's stdout form of a LAN context.
public struct NetworkSpikeLANContextRecord: Encodable, Equatable, Sendable {
    public let schemaVersion = 1
    public let scope = "lanContext"
    public let caseID: NetworkSpikeCase
    public let method: NetworkSpikeMethod
    public let context: NetworkSpikeLANContext
    public init(caseID: NetworkSpikeCase, method: NetworkSpikeMethod, context: NetworkSpikeLANContext) {
        self.caseID = caseID; self.method = method; self.context = context
    }
}

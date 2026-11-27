import Foundation

/// Diagnostics for one equal-LAN-prefix observation window (measurement 7),
/// or one sample of a measurement 7b collision window (`collision` present).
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
        /// An interface exactly when selected, an errno (1-106) exactly when failed.
        public var valid: Bool {
            (lookup == .selected) == (interface != nil) && (lookup == .failed) == (errnoCode != nil)
                && (errnoCode.map { (1...106).contains($0) } ?? true)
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
        /// A network row's prefix length: 24 for 192.0.2.0/24, 25 for
        /// 192.0.2.0/25. Nil for a host row, and for records written before
        /// the field existed (all of which were /24 network rows or hosts).
        public let prefixLength: UInt8?
        public init(host: Bool, interface: InterfaceKind, flags: String, unknownFlags: Bool = false, prefixLength: UInt8? = nil) {
            self.host = host; self.interface = interface; self.flags = flags; self.unknownFlags = unknownFlags; self.prefixLength = prefixLength
        }
    }
    /// Source selection of a connected UDP socket to a fixture LAN host: what
    /// the stack would send from, with no packet sent (UDP connect only).
    public struct Source: Codable, Equatable, Sendable {
        public enum Kind: String, Codable, Sendable {
            /// The fixture LAN address, 192.0.2.20.
            case lan
            /// The fixture tunnel's host address.
            case tunnel
            case other
            /// connect or getsockname failed; `errnoCode` says how.
            case failed
        }
        public let kind: Kind
        public let errnoCode: Int32?
        public init?(kind: Kind, errnoCode: Int32?) {
            guard (kind == .failed) == (errnoCode != nil), errnoCode.map({ (1...106).contains($0) }) ?? true else { return nil }
            self.kind = kind; self.errnoCode = errnoCode
        }
        /// Pure classification of a probe result: an errno, or the bound
        /// source address's four octets.
        public static func classify(errnoCode: Int32?, source: [UInt8]?, tunnel: [UInt8]) -> Source? {
            if let errnoCode { return Source(kind: .failed, errnoCode: errnoCode) }
            guard let source, source.count == 4 else { return nil }
            return Source(kind: source == [192, 0, 2, 20] ? .lan : source == tunnel ? .tunnel : .other, errnoCode: nil)
        }
        private enum CodingKeys: String, CodingKey { case kind, errnoCode }
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            guard let value = Self(kind: try c.decode(Kind.self, forKey: .kind), errnoCode: try c.decodeIfPresent(Int32.self, forKey: .errnoCode)) else {
                throw DecodingError.dataCorruptedError(forKey: .kind, in: c, debugDescription: "invalid source")
            }
            self = value
        }
    }
    /// Measurement 7b's per-sample facts. The inside host is 192.0.2.30 (the
    /// lower /25, inside every tested prefix); the outside host is 192.0.2.130
    /// (inside the /24, outside the /25).
    public struct Collision: Codable, Equatable, Sendable {
        /// The settle offset the sample was scheduled at, from the window's transition.
        public let scheduledMilliseconds: UInt32
        /// The monotonic offset the sample actually started at.
        public let measuredMilliseconds: UInt32
        /// The errno of the tunnel route add (0 for success), in the window whose transition made it.
        public let routeStatus: Int32?
        public let outsideUnscoped: RouteGet
        public let outsideScoped: RouteGet
        public let source: Source
        public let outsideSource: Source
        public init?(scheduledMilliseconds: UInt32, measuredMilliseconds: UInt32, routeStatus: Int32?,
                     outsideUnscoped: RouteGet, outsideScoped: RouteGet, source: Source, outsideSource: Source) {
            guard scheduledMilliseconds <= NetworkSpikeLANCollisionPlan.maximumSettleMilliseconds,
                  measuredMilliseconds >= scheduledMilliseconds, measuredMilliseconds <= 600_000,
                  routeStatus.map({ (0...106).contains($0) }) ?? true,
                  [outsideUnscoped, outsideScoped].allSatisfy(\.valid) else { return nil }
            self.scheduledMilliseconds = scheduledMilliseconds; self.measuredMilliseconds = measuredMilliseconds
            self.routeStatus = routeStatus; self.outsideUnscoped = outsideUnscoped; self.outsideScoped = outsideScoped
            self.source = source; self.outsideSource = outsideSource
        }
        private enum CodingKeys: String, CodingKey {
            case scheduledMilliseconds, measuredMilliseconds, routeStatus, outsideUnscoped, outsideScoped, source, outsideSource
        }
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            guard let value = Self(
                scheduledMilliseconds: try c.decode(UInt32.self, forKey: .scheduledMilliseconds),
                measuredMilliseconds: try c.decode(UInt32.self, forKey: .measuredMilliseconds),
                routeStatus: try c.decodeIfPresent(Int32.self, forKey: .routeStatus),
                outsideUnscoped: try c.decode(RouteGet.self, forKey: .outsideUnscoped),
                outsideScoped: try c.decode(RouteGet.self, forKey: .outsideScoped),
                source: try c.decode(Source.self, forKey: .source), outsideSource: try c.decode(Source.self, forKey: .outsideSource))
            else { throw DecodingError.dataCorruptedError(forKey: .scheduledMilliseconds, in: c, debugDescription: "invalid collision sample") }
            self = value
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
    /// Measurement 7b only; absent from measurement 7 records.
    public let collision: Collision?

    public init?(variant: NetworkSpikeVariant, addressStatus: Int32?, removalStatus: Int32?, afterRemoval: AddressState? = nil,
                 lanState: InterfaceState?, peerState: InterfaceState?,
                 matchingRows: UInt16?, rows: [Row], unscoped: RouteGet, scoped: RouteGet, collision: Collision? = nil) {
        let windows: [NetworkSpikeVariant] = collision == nil ? [.beforeRemoval, .afterRemoval, .afterReassign]
            : [.beforeCollision, .afterCollision, .afterWithdrawal, .afterReassign]
        let counted: Bool = if let matchingRows { Int(matchingRows) >= rows.count } else { rows.isEmpty }
        let flagsValid = rows.allSatisfy { row in
            row.flags.count <= 16 && (!row.flags.isEmpty || row.unknownFlags) && row.flags.allSatisfy { Self.flagAlphabet.contains($0) }
                && (row.host ? row.prefixLength == nil : row.prefixLength.map { $0 == 24 || $0 == 25 } ?? true)
        }
        let errno = 0...106 as ClosedRange<Int32>
        let lookupsValid = [unscoped, scoped].allSatisfy(\.valid)
        let statusesValid = [addressStatus, removalStatus].allSatisfy { $0.map(errno.contains) ?? true }
        let masksValid = [lanState, peerState].allSatisfy { state in state?.maskLength.map { (-2...32).contains($0) && $0 != -1 } ?? true }
        let reassignment = variant == .afterReassign || (removalStatus == nil && afterRemoval == nil)
        guard windows.contains(variant), rows.count <= Self.maximumRows, counted, flagsValid, lookupsValid, statusesValid, masksValid,
              reassignment else { return nil }
        self.variant = variant; self.addressStatus = addressStatus; self.removalStatus = removalStatus; self.afterRemoval = afterRemoval
        self.lanState = lanState; self.peerState = peerState; self.matchingRows = matchingRows; self.rows = rows
        self.unscoped = unscoped; self.scoped = scoped; self.collision = collision
    }

    private enum CodingKeys: String, CodingKey {
        case variant, addressStatus, removalStatus, afterRemoval, lanState, peerState, matchingRows, rows, unscoped, scoped, collision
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
            unscoped: try c.decode(RouteGet.self, forKey: .unscoped), scoped: try c.decode(RouteGet.self, forKey: .scoped),
            collision: try c.decodeIfPresent(Collision.self, forKey: .collision))
        else { throw DecodingError.dataCorruptedError(forKey: .rows, in: c, debugDescription: "invalid LAN context") }
        self = value
    }

    /// Rows of a `netstat -rn -f inet` dump inside the fixture LAN prefix,
    /// with native flags. Nil (unknown) when the dump has no valid header or
    /// any row that names the prefix cannot be parsed. Network rows are
    /// 192.0.2.0/24 and 192.0.2.0/25; the connected route is the LAN
    /// interface's unmarked row with `lanPrefixLength` (24 or 25).
    public static func summarize(_ dump: String, tunnel: String, lan: String, peer: String, lanPrefixLength: UInt8 = 24) -> Summary? {
        guard lanPrefixLength == 24 || lanPrefixLength == 25 else { return nil }
        let lines = dump.split(separator: "\n").map { $0.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init) }
        let headers = lines.filter { $0.first == "Destination" }
        guard !headers.isEmpty, headers.allSatisfy({ Array($0.prefix(4)) == ["Destination", "Gateway", "Flags", "Netif"] }) else { return nil }
        var count = 0, rows: [Row] = [], connected = false
        for fields in lines where fields.first != "Destination" {
            guard let first = fields.first, first == "192.0.2" || first.hasPrefix("192.0.2/") || first.hasPrefix("192.0.2.")
                || first.hasPrefix("192.0.2%") else { continue }
            guard fields.count >= 4 else { return nil }
            let destination = first.split(separator: "%", omittingEmptySubsequences: false).first.map(String.init) ?? first
            let length: UInt8? = ["192.0.2", "192.0.2/24", "192.0.2.0/24"].contains(destination) ? 24
                : ["192.0.2/25", "192.0.2.0/25"].contains(destination) ? 25 : nil
            let network = length != nil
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
            if length == lanPrefixLength && kind == .lan && !fields[2].contains("1") { connected = true }
            if rows.count < maximumRows { rows.append(.init(host: host, interface: kind, flags: known, unknownFlags: unknown, prefixLength: length)) }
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

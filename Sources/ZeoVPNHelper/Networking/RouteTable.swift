import Darwin
import Foundation
import VPNCore
import ZeoVPNHelperLaunch

/// One kernel route as the routing client parsed it.
struct KernelRoute: Equatable, Sendable {
    enum Gateway: Equatable, Sendable {
        case none
        case link(index: UInt32)
        /// `scope` is nonzero only for an IPv6 link-local next hop.
        case address(IPAddressLiteral, scope: UInt32)
    }

    let prefix: IPPrefix
    let gateway: Gateway
    let interfaceIndex: UInt32
    let flags: UInt32

    var isUp: Bool { flags & UInt32(RTF_UP) != 0 }
    var isScoped: Bool { flags & UInt32(RTF_IFSCOPE) != 0 }
    var isReject: Bool { flags & UInt32(RTF_REJECT) != 0 }
    var isBlackhole: Bool { flags & UInt32(RTF_BLACKHOLE) != 0 }
    /// A marker only: it never proves the helper created the route.
    var hasProtocolMarker: Bool { flags & UInt32(RTF_PROTO1) != 0 }
}

/// A route the helper asks the kernel for. Every write is marked with
/// RTF_PROTO1 and RTF_STATIC by the native client.
struct RouteRequest: Hashable, Sendable {
    enum Gateway: Hashable, Sendable {
        /// An interface route on a tunnel.
        case link(index: UInt32)
        case address(IPAddressLiteral, scope: UInt32 = 0)
    }

    let prefix: IPPrefix
    let gateway: Gateway
    /// The outgoing interface; also the scope when `scoped`.
    let interfaceIndex: UInt32
    let scoped: Bool
}

enum RouteTableError: Error, Equatable {
    /// `EEXIST`: a route with this key exists and was not replaced.
    case exists
    /// `ESRCH`: no route with this key.
    case notFound
    case timedOut
    /// A request the native client refused before any kernel call.
    case invalidRequest
    /// The kernel's reply or dump could not be parsed.
    case malformed
    case unavailable(errno: Int32)
}

/// The helper's only path to the routing table. Requests are serialized by
/// the caller (the network actor); each call is one kernel round trip.
protocol RouteTable: Sendable {
    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute]
    /// The route the kernel selects for `prefix`, optionally within one
    /// interface's scope; nil when there is none.
    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute?
    func add(_ request: RouteRequest) throws
    func change(_ request: RouteRequest) throws
    func delete(_ request: RouteRequest) throws
}

enum KernelRouteMapping {
    /// Rows outside AF_INET/AF_INET6 are not routes the helper reasons about;
    /// the caller decides whether a skipped row matters.
    static func route(from row: zeovpn_route_row) throws -> KernelRoute {
        let family: IPAddressLiteral.Family
        switch row.family {
        case AF_INET: family = .ipv4
        case AF_INET6: family = .ipv6
        default: throw RouteTableError.malformed
        }
        let width = family == .ipv4 ? 4 : 16
        let destination = withUnsafeBytes(of: row.destination) { Array($0.prefix(width)) }
        let prefix: IPPrefix
        do { prefix = try RoutePrefixArithmetic.prefix(bytes: destination, length: Int(row.prefix_length), family: family) }
        catch { throw RouteTableError.malformed }
        let gateway: KernelRoute.Gateway
        switch row.gateway_kind {
        case Int32(ZEOVPN_ROUTE_GATEWAY_LINK): gateway = .link(index: row.gateway_index)
        case Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS):
            let bytes = withUnsafeBytes(of: row.gateway) { Array($0.prefix(width)) }
            guard let address = literal(bytes, family: family) else { throw RouteTableError.malformed }
            gateway = .address(address, scope: row.gateway_scope)
        default: gateway = .none
        }
        return KernelRoute(prefix: prefix, gateway: gateway, interfaceIndex: row.interface_index, flags: row.flags)
    }

    static func spec(for request: RouteRequest) throws -> zeovpn_route_spec {
        var spec = try spec(prefix: request.prefix)
        switch request.gateway {
        case .link(let index):
            spec.gateway_kind = Int32(ZEOVPN_ROUTE_GATEWAY_LINK)
            spec.gateway_index = index
        case .address(let address, let scope):
            guard address.family == request.prefix.address.family else { throw RouteTableError.invalidRequest }
            // Only an IPv6 link-local next hop has a scope, it must have one,
            // and it must name the outgoing interface when one is given.
            let linkLocal = address.family == .ipv6 && address.bytes.count == 16
                && address.bytes[0] == 0xfe && address.bytes[1] & 0xc0 == 0x80
            guard linkLocal ? scope != 0 && (request.interfaceIndex == 0 || request.interfaceIndex == scope) : scope == 0 else {
                throw RouteTableError.invalidRequest
            }
            spec.gateway_kind = Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS)
            withUnsafeMutableBytes(of: &spec.gateway) { $0.copyBytes(from: address.bytes) }
            spec.gateway_scope = scope
        }
        spec.interface_index = request.interfaceIndex
        spec.scoped = request.scoped ? 1 : 0
        return spec
    }

    static func spec(prefix: IPPrefix) throws -> zeovpn_route_spec {
        var spec = zeovpn_route_spec()
        spec.family = prefix.address.family == .ipv4 ? AF_INET : AF_INET6
        let bytes = prefix.address.bytes
        guard bytes.count == (prefix.address.family == .ipv4 ? 4 : 16) else { throw RouteTableError.invalidRequest }
        withUnsafeMutableBytes(of: &spec.destination) { $0.copyBytes(from: bytes) }
        spec.prefix_length = UInt32(prefix.length)
        return spec
    }

    static func error(_ code: Int32) -> RouteTableError {
        switch code {
        case EEXIST: .exists
        case ESRCH: .notFound
        case ETIMEDOUT: .timedOut
        case EINVAL, EMSGSIZE: .invalidRequest
        case EPROTO: .malformed
        default: .unavailable(errno: code)
        }
    }

    private static func literal(_ bytes: [UInt8], family: IPAddressLiteral.Family) -> IPAddressLiteral? {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        let formatted = bytes.withUnsafeBytes {
            inet_ntop(family == .ipv4 ? AF_INET : AF_INET6, $0.baseAddress, &text, socklen_t(text.count)) != nil
        }
        guard formatted, let end = text.firstIndex(of: 0) else { return nil }
        return IPAddressLiteral(rawValue: String(decoding: text[..<end].map { UInt8(bitPattern: $0) }, as: UTF8.self))
    }
}

/// The production routing table over the native client. A reply is matched
/// by this process's pid and a sequence number, so sequencing and the round
/// trips themselves are process-wide: every instance shares one counter and
/// one lock held for the whole request and reply.
final class POSIXRouteTable: RouteTable, @unchecked Sendable {
    static let timeoutMilliseconds: Int32 = 2_000
    private static let roundTrip = NSLock()
    nonisolated(unsafe) private static var sequence: Int32 = 0

    /// Runs one native round trip with a fresh process-wide sequence number.
    private func exchange<T>(_ body: (Int32) throws -> T) rethrows -> T {
        try Self.roundTrip.withLock {
            Self.sequence = Self.sequence == Int32.max ? 1 : Self.sequence + 1
            return try body(Self.sequence)
        }
    }

    func routes(of family: IPAddressLiteral.Family) throws -> [KernelRoute] {
        var buffer: UnsafeMutablePointer<UInt8>?
        var length = 0
        guard zeovpn_route_dump(family == .ipv4 ? AF_INET : AF_INET6, &buffer, &length) == 0 else {
            throw KernelRouteMapping.error(errno)
        }
        defer { free(buffer) }
        var routes: [KernelRoute] = []
        var offset = 0
        while true {
            let next = zeovpn_route_dump_next(buffer, length, offset)
            guard next >= 0 else { throw RouteTableError.malformed }
            if next == 0 { return routes }
            var row = zeovpn_route_row()
            guard let base = buffer, zeovpn_route_parse(base + offset, Int(next), &row) == 0 else { throw RouteTableError.malformed }
            routes.append(try KernelRouteMapping.route(from: row))
            offset += Int(next)
        }
    }

    func get(_ prefix: IPPrefix, scope: UInt32?) throws -> KernelRoute? {
        var spec = try KernelRouteMapping.spec(prefix: prefix)
        if let scope { spec.interface_index = scope; spec.scoped = 1 }
        var reply = zeovpn_route_row()
        let code: Int32 = exchange { seq in
            zeovpn_route_send(&spec, Int32(ZEOVPN_ROUTE_GET), seq, Self.timeoutMilliseconds, &reply) == 0 ? 0 : errno
        }
        if code == ESRCH { return nil }
        if code != 0 { throw KernelRouteMapping.error(code) }
        return try KernelRouteMapping.route(from: reply)
    }

    func add(_ request: RouteRequest) throws { try send(request, Int32(ZEOVPN_ROUTE_ADD)) }
    func change(_ request: RouteRequest) throws { try send(request, Int32(ZEOVPN_ROUTE_CHANGE)) }
    func delete(_ request: RouteRequest) throws { try send(request, Int32(ZEOVPN_ROUTE_DELETE)) }

    /// One request with the failure's provenance (`ZEOVPN_ROUTE_PROVENANCE_*`),
    /// sharing this table's process-wide sequence. Code 0 on success.
    static func sendDetailed(_ spec: zeovpn_route_spec, type: Int32) -> (code: Int32, provenance: Int32) {
        var spec = spec
        var provenance = Int32(ZEOVPN_ROUTE_PROVENANCE_UNKNOWN)
        let code: Int32 = POSIXRouteTable().exchange { seq in
            zeovpn_route_send_detailed(&spec, type, seq, timeoutMilliseconds, nil, &provenance) == 0 ? 0 : errno
        }
        return (code, provenance)
    }

    private func send(_ request: RouteRequest, _ type: Int32) throws {
        var spec = try KernelRouteMapping.spec(for: request)
        let code: Int32 = exchange { seq in zeovpn_route_send(&spec, type, seq, Self.timeoutMilliseconds, nil) == 0 ? 0 : errno }
        if code != 0 { throw KernelRouteMapping.error(code) }
    }
}

import Darwin
import Foundation
import Testing
import ZeoVPNHelperLaunch

/// The routing-socket client's pure encoder and parser, and read-only kernel
/// calls a desktop user may make (a family dump and an RTM_GET).
struct RouteMessageTests {
    private func spec(family: Int32 = AF_INET, destination: [UInt8] = [198, 51, 100, 0], prefix: UInt32 = 24,
                      gatewayKind: Int32 = Int32(ZEOVPN_ROUTE_GATEWAY_LINK), gateway: [UInt8] = [], gatewayIndex: UInt32 = 7,
                      gatewayScope: UInt32 = 0, interfaceIndex: UInt32 = 0, scoped: Bool = false) -> zeovpn_route_spec {
        var value = zeovpn_route_spec()
        value.family = family
        withUnsafeMutableBytes(of: &value.destination) { $0.copyBytes(from: destination) }
        value.prefix_length = prefix
        value.gateway_kind = gatewayKind
        withUnsafeMutableBytes(of: &value.gateway) { $0.copyBytes(from: gateway) }
        value.gateway_index = gatewayIndex
        value.gateway_scope = gatewayScope
        value.interface_index = interfaceIndex
        value.scoped = scoped ? 1 : 0
        return value
    }
    private func encode(_ value: zeovpn_route_spec, _ type: Int32) -> [UInt8]? {
        var copy = value
        var out = [UInt8](repeating: 0, count: Int(ZEOVPN_ROUTE_MESSAGE_MAX))
        var length = 0
        guard zeovpn_route_encode(&copy, type, 4242, 9, &out, out.count, &length) == 0 else { return nil }
        return Array(out.prefix(length))
    }
    private func parse(_ bytes: [UInt8]) -> zeovpn_route_row? {
        var row = zeovpn_route_row()
        return zeovpn_route_parse(bytes, bytes.count, &row) == 0 ? row : nil
    }
    private func bytes<T>(_ tuple: T, _ count: Int) -> [UInt8] { withUnsafeBytes(of: tuple) { Array($0.prefix(count)) } }

    @Test("an interface route on a tunnel round-trips with the helper's marks and no gateway flag")
    func tunnelRoute() throws {
        let message = try #require(encode(spec(), Int32(ZEOVPN_ROUTE_ADD)))
        let row = try #require(parse(message))
        #expect(row.type == Int32(RTM_ADD) && row.family == AF_INET && row.prefix_length == 24)
        #expect(bytes(row.destination, 4) == [198, 51, 100, 0])
        #expect(row.gateway_kind == Int32(ZEOVPN_ROUTE_GATEWAY_LINK) && row.gateway_index == 7 && row.interface_index == 7)
        #expect(row.flags & UInt32(RTF_PROTO1 | RTF_STATIC | RTF_UP) == UInt32(RTF_PROTO1 | RTF_STATIC | RTF_UP))
        #expect(row.flags & UInt32(RTF_GATEWAY | RTF_HOST | RTF_IFSCOPE) == 0)
        #expect(row.pid == 4242 && row.seq == 9)
    }

    @Test("a scoped protection host route through an address gateway round-trips")
    func protectionRoute() throws {
        let value = spec(destination: [203, 0, 113, 53], prefix: 32, gatewayKind: Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS),
                         gateway: [192, 0, 2, 1], gatewayIndex: 0, interfaceIndex: 4, scoped: true)
        let message = try #require(encode(value, Int32(ZEOVPN_ROUTE_ADD)))
        let row = try #require(parse(message))
        #expect(row.prefix_length == 32 && row.flags & UInt32(RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE) == UInt32(RTF_HOST | RTF_GATEWAY | RTF_IFSCOPE))
        #expect(row.gateway_kind == Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS) && bytes(row.gateway, 4) == [192, 0, 2, 1])
        #expect(row.interface_index == 4)
    }

    @Test("an IPv6 link-local gateway needs a scope, which round-trips")
    func linkLocalGateway() throws {
        let gateway: [UInt8] = [0xfe, 0x80] + Array(repeating: 0, count: 13) + [1]
        let destination: [UInt8] = [0x20, 0x01, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [0x53]
        #expect(encode(spec(family: AF_INET6, destination: destination, prefix: 128, gatewayKind: Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS),
                            gateway: gateway, gatewayIndex: 0, interfaceIndex: 4), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        let message = try #require(encode(spec(family: AF_INET6, destination: destination, prefix: 128,
            gatewayKind: Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS), gateway: gateway, gatewayIndex: 0, gatewayScope: 4, interfaceIndex: 4),
            Int32(ZEOVPN_ROUTE_ADD)))
        let row = try #require(parse(message))
        #expect(row.family == AF_INET6 && row.prefix_length == 128 && row.gateway_scope == 4 && bytes(row.gateway, 16) == gateway)
        // A KAME-embedded scope in the address bytes is moved out.
        var embedded = message
        let gatewayOffset = MemoryLayout<rt_msghdr>.size + 28
        embedded[gatewayOffset + 8 + 3] = 9
        embedded[gatewayOffset + 24] = 0
        let moved = try #require(parse(embedded))
        #expect(moved.gateway_scope == 9 && bytes(moved.gateway, 16) == gateway)
    }

    @Test("a GET carries only destination, mask and scope")
    func getRequest() throws {
        let message = try #require(encode(spec(gatewayKind: 0, gatewayIndex: 0), Int32(ZEOVPN_ROUTE_GET)))
        var header = rt_msghdr()
        withUnsafeMutableBytes(of: &header) { $0.copyBytes(from: message.prefix(MemoryLayout<rt_msghdr>.size)) }
        #expect(header.rtm_type == UInt8(RTM_GET) && header.rtm_addrs == Int32(RTA_DST | RTA_NETMASK))
        #expect(header.rtm_flags & Int32(RTF_PROTO1 | RTF_STATIC) == 0)
    }

    @Test("invalid requests are refused before any kernel call")
    func invalidRequests() {
        #expect(encode(spec(prefix: 33), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(family: AF_UNIX), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(scoped: true), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(gatewayIndex: 0), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(gatewayKind: 0), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(gatewayIndex: 70_000), Int32(ZEOVPN_ROUTE_ADD)) == nil)
        #expect(encode(spec(), 0) == nil && encode(spec(), 5) == nil)
        var small = [UInt8](repeating: 0, count: 8), length = 0, value = spec()
        #expect(zeovpn_route_encode(&value, Int32(ZEOVPN_ROUTE_ADD), 1, 1, &small, small.count, &length) == -1)
    }

    @Test("malformed messages, compressed and non-contiguous masks, and dump framing")
    func parserEdges() throws {
        let message = try #require(encode(spec(), Int32(ZEOVPN_ROUTE_ADD)))
        for count in [0, 10, MemoryLayout<rt_msghdr>.size - 1] { #expect(parse(Array(message.prefix(count))) == nil) }
        var wrongVersion = message; wrongVersion[2] = 0
        #expect(parse(wrongVersion) == nil)
        // Compress the /24 mask to its significant bytes (sa_len 7, padded to
        // 8), shrinking the message and its declared length to match.
        let maskOffset = MemoryLayout<rt_msghdr>.size + 16 + 20
        var compressed = Array(message.prefix(maskOffset + 8)) + Array(message.suffix(from: maskOffset + 16))
        compressed[maskOffset] = 7
        withMessageLength(&compressed)
        #expect(parse(compressed)?.prefix_length == 24)
        var gap = message
        gap[maskOffset + 4 + 2] = 0x0f
        #expect(parse(gap) == nil && errno == EINVAL)
        // Exact framing: a trailing byte, an unknown address bit, a one-byte
        // sockaddr and unconsumed bytes after the last sockaddr are refused.
        var trailing = message + [0]
        #expect(parse(trailing) == nil && errno == EPROTO)
        withMessageLength(&trailing)
        #expect(parse(trailing) == nil && errno == EPROTO)
        var unknownBit = message
        setAddresses(&unknownBit, addresses(unknownBit) | (1 << 20))
        #expect(parse(unknownBit) == nil && errno == EPROTO)
        var tiny = message
        tiny[MemoryLayout<rt_msghdr>.size] = 1
        #expect(parse(tiny) == nil && errno == EPROTO)
        let dump = message + message
        #expect(zeovpn_route_dump_next(dump, dump.count, 0) == message.count)
        #expect(zeovpn_route_dump_next(dump, dump.count, message.count) == message.count)
        #expect(zeovpn_route_dump_next(dump, dump.count, dump.count) == 0)
        #expect(zeovpn_route_dump_next(dump, dump.count - 1, message.count) == -1)
    }

    private func withMessageLength(_ message: inout [UInt8]) {
        let length = UInt16(message.count)
        withUnsafeBytes(of: length) { message.replaceSubrange(0..<2, with: $0) }
    }
    private func header(_ message: [UInt8]) -> rt_msghdr {
        var value = rt_msghdr()
        withUnsafeMutableBytes(of: &value) { $0.copyBytes(from: message.prefix(MemoryLayout<rt_msghdr>.size)) }
        return value
    }
    private func setHeader(_ message: inout [UInt8], _ value: rt_msghdr) {
        withUnsafeBytes(of: value) { message.replaceSubrange(0..<MemoryLayout<rt_msghdr>.size, with: $0) }
    }
    private func addresses(_ message: [UInt8]) -> Int32 { header(message).rtm_addrs }
    private func setAddresses(_ message: inout [UInt8], _ value: Int32) {
        var h = header(message); h.rtm_addrs = value; setHeader(&message, h)
    }
    private func reply(type: Int32 = Int32(ZEOVPN_ROUTE_ADD), pid: pid_t = 4242, seq: Int32 = 9, error: Int32 = 0) throws -> [UInt8] {
        var message = try #require(encode(spec(), type))
        var h = header(message); h.rtm_pid = pid; h.rtm_seq = seq; h.rtm_errno = error; setHeader(&message, h)
        return message
    }

    @Test("a reply matches only its type, pid and sequence; ours with bad type or framing is an error")
    func replyMatching() throws {
        var row = zeovpn_route_row()
        let add = Int32(ZEOVPN_ROUTE_ADD)
        #expect(zeovpn_route_reply_match(try reply(), try reply().count, add, 4242, 9, &row) == 1 && row.seq == 9)
        #expect(zeovpn_route_reply_match(try reply(pid: 1), try reply(pid: 1).count, add, 4242, 9, &row) == 0)
        #expect(zeovpn_route_reply_match(try reply(seq: 10), try reply(seq: 10).count, add, 4242, 9, &row) == 0)
        let other = try reply(type: Int32(ZEOVPN_ROUTE_DELETE))
        #expect(zeovpn_route_reply_match(other, other.count, add, 4242, 9, &row) == -1 && errno == EPROTO)
        var version = try reply(); version[2] = 0
        #expect(zeovpn_route_reply_match(version, version.count, add, 4242, 9, &row) == -1 && errno == EPROTO)
        let truncated = Array(try reply().dropLast(4))
        #expect(zeovpn_route_reply_match(truncated, truncated.count, add, 4242, 9, &row) == -1 && errno == EPROTO)
        let failed = try reply(error: EEXIST)
        #expect(zeovpn_route_reply_match(failed, failed.count, add, 4242, 9, &row) == -1 && errno == EEXIST)
        #expect(zeovpn_route_reply_match([1, 2, 3], 3, add, 4242, 9, &row) == 0)
    }

    @Test("waiting skips others' messages and stops at the reply, its error, end of file or the deadline")
    func replyAwait() throws {
        func pair() throws -> [Int32] {
            var fds: [Int32] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0)
            return fds
        }
        let add = Int32(ZEOVPN_ROUTE_ADD)
        var row = zeovpn_route_row()
        let fds = try pair()
        for message in [try reply(pid: 1), try reply(seq: 3), try reply()] { _ = message.withUnsafeBytes { write(fds[1], $0.baseAddress, $0.count) } }
        #expect(zeovpn_route_await(fds[0], add, 4242, 9, 1000, &row) == 0 && row.pid == 4242)
        let failed = try reply(error: ESRCH)
        _ = failed.withUnsafeBytes { write(fds[1], $0.baseAddress, $0.count) }
        #expect(zeovpn_route_await(fds[0], add, 4242, 9, 1000, &row) == -1 && errno == ESRCH)
        let started = ContinuousClock.now
        #expect(zeovpn_route_await(fds[0], add, 4242, 9, 50, &row) == -1 && errno == ETIMEDOUT)
        #expect(started.duration(to: .now) < .seconds(1))
        close(fds[0]); close(fds[1])
        // A closed datagram peer never reads as end of file; a stream does.
        var stream: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &stream) == 0)
        close(stream[1])
        #expect(zeovpn_route_await(stream[0], add, 4242, 9, 1000, &row) == -1 && errno == EPIPE)
        close(stream[0])
        #expect(zeovpn_route_await(-1, add, 4242, 9, 0, &row) == -1 && errno == EINVAL)
    }

    @Test("a desktop user can dump and parse every IPv4 and IPv6 route", arguments: [AF_INET, AF_INET6])
    func liveDump(family: Int32) throws {
        var dump: UnsafeMutablePointer<UInt8>?
        var length = 0
        #expect(zeovpn_route_dump(family, &dump, &length) == 0)
        defer { free(dump) }
        var offset = 0, rows = 0, unsupported = 0
        while true {
            let next = zeovpn_route_dump_next(dump, length, offset)
            try #require(next >= 0)
            if next == 0 { break }
            var row = zeovpn_route_row()
            if zeovpn_route_parse(dump! + offset, Int(next), &row) == 0 { rows += 1; #expect(row.family == family) }
            else { #expect(errno == EAFNOSUPPORT); unsupported += 1 }
            offset += Int(next)
        }
        #expect(rows > 0)
    }

    @Test("a desktop user's RTM_GET for loopback reports the loopback interface")
    func liveLoopbackGet() throws {
        var value = spec(destination: [127, 0, 0, 1], prefix: 32, gatewayKind: 0, gatewayIndex: 0)
        var reply = zeovpn_route_row()
        guard zeovpn_route_send(&value, Int32(ZEOVPN_ROUTE_GET), 31, 2000, &reply) == 0 else {
            Issue.record("RTM_GET failed with errno \(errno)"); return
        }
        #expect(reply.interface_index == if_nametoindex("lo0"))
        #expect(reply.family == AF_INET)
    }

    @Test("a desktop user cannot add a route")
    func liveAddRefused() {
        guard getuid() != 0 else { return }
        var value = spec(destination: [198, 51, 100, 0], gatewayIndex: if_nametoindex("lo0"))
        #expect(zeovpn_route_send(&value, Int32(ZEOVPN_ROUTE_ADD), 32, 2000, nil) == -1)
        #expect([EPERM, EACCES].contains(errno))
    }
}

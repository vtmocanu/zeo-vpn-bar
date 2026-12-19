import Darwin
import Foundation
import Testing
import VPNCore
import ZeoVPNHelperLaunch
@testable import ZeoVPNHelperCore

// M3 D1e: the loopback reject guard's routing message, the failure
// provenance of the detailed send, and the guard table's error mapping.
// Unprivileged: no route is written.

/// The measurement-14 lane's guard packets for target 11 (198.51.100.52/31)
/// on loopback index 1, pid 4242, seq 1, captured from the lane's own packet
/// construction.
private let laneAdd = "a40005010100000009880000170000009210000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010020000c63364340000000000000000141201000000000000000000000000000000000010020000fffffffe00000000000000001412010000000000000000000000000000000000"
private let laneDelete = "a40005020100000009880000170000009210000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010020000c63364340000000000000000141201000000000000000000000000000000000010020000fffffffe00000000000000001412010000000000000000000000000000000000"

private func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

private func guardSpec(destination: [UInt8] = [198, 51, 100, 52], prefix: UInt32 = 31, family: Int32 = AF_INET,
                       kind: Int32 = Int32(ZEOVPN_ROUTE_GATEWAY_LINK), gatewayIndex: UInt32 = 1, interfaceIndex: UInt32 = 1,
                       scoped: Bool = false) -> zeovpn_route_spec {
    var value = zeovpn_route_spec()
    value.family = family
    withUnsafeMutableBytes(of: &value.destination) { $0.copyBytes(from: destination) }
    value.prefix_length = prefix
    value.gateway_kind = kind
    if kind == Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS) {
        withUnsafeMutableBytes(of: &value.gateway) { $0.copyBytes(from: [198, 51, 100, 1] as [UInt8]) }
    }
    value.gateway_index = gatewayIndex
    value.interface_index = interfaceIndex
    value.scoped = scoped ? 1 : 0
    value.reject = 1
    return value
}

private func encode(_ value: zeovpn_route_spec, _ type: Int32, pid: pid_t = 4242, seq: Int32 = 1) -> [UInt8]? {
    var copy = value
    var out = [UInt8](repeating: 0, count: Int(ZEOVPN_ROUTE_MESSAGE_MAX))
    var length = 0
    guard zeovpn_route_encode(&copy, type, pid, seq, &out, out.count, &length) == 0 else { return nil }
    return Array(out.prefix(length))
}

@Suite("Guard route message")
struct GuardRouteMessageTests {
    @Test("the reject guard encodes byte for byte as the measurement-14 lane wrote it")
    func laneEquality() throws {
        #expect(try hex(#require(encode(guardSpec(), Int32(ZEOVPN_ROUTE_ADD))))  == laneAdd)
        #expect(try hex(#require(encode(guardSpec(), Int32(ZEOVPN_ROUTE_DELETE)))) == laneDelete)
    }

    #if ZEOVPN_ROUTE_SLICE
    @Test("the table's own request is exactly that message")
    func tableSpec() throws {
        let prefix = try #require(IPPrefix(rawValue: "198.51.100.52/31"))
        let route = try #require(GuardRoute(prefix: prefix, loopbackIndex: 1))
        let spec = try #require(SystemResolverGuardTable.spec(route))
        #expect(try hex(#require(encode(spec, Int32(ZEOVPN_ROUTE_ADD)))) == laneAdd)
    }
    #endif

    @Test("reject is refused for anything but an unscoped IPv4 /31 add or delete on its own link", arguments: [
        (guardSpec(prefix: 30), Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(destination: [198, 51, 100, 52], prefix: 32), Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(destination: [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 12), prefix: 127, family: AF_INET6),
         Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(kind: Int32(ZEOVPN_ROUTE_GATEWAY_ADDRESS), gatewayIndex: 0), Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(interfaceIndex: 2), Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(scoped: true), Int32(ZEOVPN_ROUTE_ADD)),
        (guardSpec(), Int32(ZEOVPN_ROUTE_CHANGE)),
        (guardSpec(), Int32(ZEOVPN_ROUTE_GET)),
    ])
    func refusals(_ value: zeovpn_route_spec, _ type: Int32) {
        errno = 0
        #expect(encode(value, type) == nil)
        #expect(errno == EINVAL)
    }

    @Test("without reject the same request has no RTF_REJECT and is otherwise identical")
    func nonRejectUnchanged() throws {
        var plain = guardSpec()
        plain.reject = 0
        let bytes = try #require(encode(plain, Int32(ZEOVPN_ROUTE_ADD)))
        var expected = try #require(encode(guardSpec(), Int32(ZEOVPN_ROUTE_ADD)))
        // rtm_flags is a 32-bit field at offset 8; clear RTF_REJECT in it.
        let flags = expected.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 8, as: Int32.self) } & ~Int32(RTF_REJECT)
        withUnsafeBytes(of: flags) { for (i, b) in $0.enumerated() { expected[8 + i] = b } }
        #expect(bytes == expected)
    }
}

// MARK: - Provenance at the native boundary

/// One reply the peer end has queued before the exchange reads.
private func reply(type: Int32, pid: pid_t = 4242, seq: Int32 = 1, error: Int32) throws -> [UInt8] {
    var bytes = try #require(encode(guardSpec(), type, pid: pid, seq: seq))
    let offset = MemoryLayout<rt_msghdr>.offset(of: \rt_msghdr.rtm_errno)!
    withUnsafeBytes(of: error) { for (i, b) in $0.enumerated() { bytes[offset + i] = b } }
    return bytes
}

private let failingWriter: zeovpn_route_writer = { _, _, _ in errno = EEXIST; return -1 }
/// Records that it was called; must never be reached for invalid input.
nonisolated(unsafe) private var countedWrites = 0
private let countingWriter: zeovpn_route_writer = { _, _, length in countedWrites += 1; return Int(length) }
private let passingWriter: zeovpn_route_writer = { _, _, length in Int(length) }

/// Runs one exchange on a datagram socket pair whose peer queued `queued`.
private func exchange(writer: zeovpn_route_writer, queued: [[UInt8]], type: Int32 = Int32(ZEOVPN_ROUTE_ADD),
                      requestType: Int32? = nil, timeout: Int32 = 150)
    throws -> (result: Int32, errno: Int32, provenance: Int32) {
    var fds: [Int32] = [0, 0]
    try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds) == 0)
    defer { close(fds[0]); close(fds[1]) }
    for message in queued { try #require(write(fds[1], message, message.count) == message.count) }
    let request = try #require(encode(guardSpec(), requestType ?? Int32(ZEOVPN_ROUTE_ADD)))
    var provenance: Int32 = -1
    errno = 0
    let result = zeovpn_route_exchange(fds[0], request, request.count, type, 4242, 1, timeout, nil, &provenance, writer)
    return (result, errno, provenance)
}

@Suite("Route send provenance")
struct RouteSendProvenanceTests {
    let add = Int32(ZEOVPN_ROUTE_ADD)
    let kernel = Int32(ZEOVPN_ROUTE_PROVENANCE_KERNEL)
    let unknown = Int32(ZEOVPN_ROUTE_PROVENANCE_UNKNOWN)

    @Test("a failed write followed by the kernel's valid reply is the kernel's refusal")
    func failedWriteKernelReply() throws {
        let outcome = try exchange(writer: failingWriter, queued: [try reply(type: add, error: EEXIST)])
        #expect(outcome.result == -1 && outcome.errno == EEXIST && outcome.provenance == kernel)
    }

    @Test("a failed write with no valid reply keeps the write's errno as unknown")
    func failedWriteNoReply() throws {
        let outcome = try exchange(writer: failingWriter, queued: [])
        #expect(outcome.result == -1 && outcome.errno == EEXIST && outcome.provenance == unknown)
    }

    @Test("a failed write followed by a wrong-type reply is unknown with the write's errno")
    func failedWriteWrongType() throws {
        let outcome = try exchange(writer: failingWriter, queued: [try reply(type: Int32(ZEOVPN_ROUTE_DELETE), error: EEXIST)])
        #expect(outcome.result == -1 && outcome.errno == EEXIST && outcome.provenance == unknown)
    }

    @Test("a failed write followed by another process's reply is unknown with the write's errno")
    func failedWriteForeignReply() throws {
        let outcome = try exchange(writer: failingWriter, queued: [try reply(type: add, pid: 999, error: EEXIST)])
        #expect(outcome.result == -1 && outcome.errno == EEXIST && outcome.provenance == unknown)
    }

    @Test("a malformed reply to this request is never the kernel's, whatever rtm_errno it carries", arguments: [EEXIST, EPROTO])
    func malformedReply(_ error: Int32) throws {
        var bytes = try reply(type: add, error: error)
        // Claim more bytes than the message holds: framing fails to parse.
        let length = UInt16(bytes.count + 8)
        withUnsafeBytes(of: length) { for (i, b) in $0.enumerated() { bytes[i] = b } }
        let sent = try exchange(writer: passingWriter, queued: [bytes])
        #expect(sent.result == -1 && sent.errno == EPROTO && sent.provenance == unknown)
        let failed = try exchange(writer: failingWriter, queued: [bytes])
        #expect(failed.result == -1 && failed.errno == EEXIST && failed.provenance == unknown)
    }

    @Test("a valid kernel reply whose rtm_errno is EPROTO is the kernel's EPROTO")
    func kernelEPROTO() throws {
        let sent = try exchange(writer: passingWriter, queued: [try reply(type: add, error: EPROTO)])
        #expect(sent.result == -1 && sent.errno == EPROTO && sent.provenance == kernel)
        let failed = try exchange(writer: failingWriter, queued: [try reply(type: add, error: EPROTO)])
        #expect(failed.result == -1 && failed.errno == EPROTO && failed.provenance == kernel)
    }

    @Test("an invalid operation or timeout sends nothing", .serialized, arguments: [(Int32(0), Int32(150)), (Int32(5), Int32(150)), (Int32(-1), Int32(150)),
                                                                         (Int32(ZEOVPN_ROUTE_ADD), Int32(0)), (Int32(ZEOVPN_ROUTE_ADD), Int32(10_001))])
    func invalidSendsNothing(_ type: Int32, _ timeout: Int32) throws {
        countedWrites = 0
        // A header-sized reply is queued, so a lookup by the bad type would be reached if the write ran.
        let outcome = try exchange(writer: countingWriter, queued: [try reply(type: add, error: EEXIST)], type: type, timeout: timeout)
        #expect(countedWrites == 0)
        #expect(outcome.result == -1 && outcome.errno == EINVAL && outcome.provenance == unknown)
    }

    @Test("a sent request answered with rtm_errno is the kernel's; with none it succeeds")
    func sentRequest() throws {
        let refused = try exchange(writer: passingWriter, queued: [try reply(type: Int32(ZEOVPN_ROUTE_DELETE), error: ESRCH)],
                                   type: Int32(ZEOVPN_ROUTE_DELETE), requestType: Int32(ZEOVPN_ROUTE_DELETE))
        #expect(refused.result == -1 && refused.errno == ESRCH && refused.provenance == kernel)
        let done = try exchange(writer: passingWriter, queued: [try reply(type: add, error: 0)])
        #expect(done.result == 0 && done.provenance == unknown)
    }

    @Test("a sent request with no reply times out as unknown")
    func sentNoReply() throws {
        let outcome = try exchange(writer: passingWriter, queued: [])
        #expect(outcome.result == -1 && outcome.errno == ETIMEDOUT && outcome.provenance == unknown)
    }
}

// MARK: - Table mapping

@Suite("Route slice: system guard table")
struct SystemResolverGuardTableTests {
    #if ZEOVPN_ROUTE_SLICE
    private let route = GuardRoute(prefix: IPPrefix(rawValue: "198.51.100.52/31")!, loopbackIndex: 1)!

    private func table(code: Int32, provenance: Int32, loopback: Bool = true) -> (SystemResolverGuardTable, SentLog) {
        let log = SentLog()
        let table = SystemResolverGuardTable(send: { spec, type in log.append(type, spec); return (code, provenance) },
                                             isLoopback: { _ in loopback })
        return (table, log)
    }

    private func installError(_ code: Int32, _ provenance: Int32) -> GuardTableError? {
        do { try table(code: code, provenance: provenance).0.install(route); return nil } catch { return error }
    }

    private func removeError(_ code: Int32, _ provenance: Int32) -> GuardTableError?? {
        do { try table(code: code, provenance: provenance).0.remove(route); return .some(nil) } catch { return .some(error) }
    }

    @Test("install maps the outcome by provenance")
    func installMapping() {
        let kernel = Int32(ZEOVPN_ROUTE_PROVENANCE_KERNEL), unknown = Int32(ZEOVPN_ROUTE_PROVENANCE_UNKNOWN)
        #expect(installError(0, unknown) == nil)
        #expect(installError(EEXIST, kernel) == .exists)
        #expect(installError(EPERM, kernel) == .refused)
        #expect(installError(EEXIST, unknown) == .unavailable)
        #expect(installError(ETIMEDOUT, unknown) == .unavailable)
    }

    @Test("remove: the kernel's ESRCH returns for the caller's readback; other failures do not")
    func removeMapping() {
        let kernel = Int32(ZEOVPN_ROUTE_PROVENANCE_KERNEL), unknown = Int32(ZEOVPN_ROUTE_PROVENANCE_UNKNOWN)
        #expect(removeError(0, unknown) == .some(nil))
        #expect(removeError(ESRCH, kernel) == .some(nil))
        #expect(removeError(ESRCH, unknown) == .some(.unavailable))
        #expect(removeError(EPERM, kernel) == .some(.refused))
        #expect(removeError(ENOENT, kernel) == .some(.refused))
        #expect(removeError(ETIMEDOUT, kernel) == .some(.refused))
    }

    @Test("an index that is not the loopback is refused before anything is sent")
    func loopbackRefused() {
        let (table, log) = table(code: 0, provenance: 0, loopback: false)
        #expect(throws: GuardTableError.refused) { try table.install(route) }
        #expect(throws: GuardTableError.refused) { try table.remove(route) }
        #expect(log.count == 0)
    }

    @Test("install sends an ADD and remove a DELETE of the reject guard")
    func sentRequests() throws {
        let (table, log) = table(code: 0, provenance: 0)
        try table.install(route)
        try table.remove(route)
        #expect(log.types == [Int32(ZEOVPN_ROUTE_ADD), Int32(ZEOVPN_ROUTE_DELETE)])
        #expect(log.specs.allSatisfy { $0.reject == 1 && $0.scoped == 0 && $0.gateway_index == 1 && $0.interface_index == 1 })
    }
    #endif
}

private final class SentLog: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [(Int32, zeovpn_route_spec)] = []
    func append(_ type: Int32, _ spec: zeovpn_route_spec) { lock.withLock { entries.append((type, spec)) } }
    var count: Int { lock.withLock { entries.count } }
    var types: [Int32] { lock.withLock { entries.map(\.0) } }
    var specs: [zeovpn_route_spec] { lock.withLock { entries.map(\.1) } }
}

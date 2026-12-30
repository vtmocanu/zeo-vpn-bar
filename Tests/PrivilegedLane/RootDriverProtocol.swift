#if DEBUG
import Darwin
import Foundation
import PrivilegedIPC
import PrivilegedLaneProtocol
@testable import ZeoVPNHelperCore

struct RootDriverSetup: Codable {
    let root: String
    let uid: UInt32
    let gid: UInt32
    /// The S7 crash case: the driver's runtime gets the production route
    /// seams. Absent for every other caller; only a route-slice lane accepts it.
    var routeSlice: Bool? = nil
    /// The M3 D3c crash case: the production resolver store and guard
    /// table too. Only `true`, and only beside `routeSlice`.
    var fixtureDNS: Bool? = nil
    static func decode(_ body: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["root", "uid", "gid"] || Set(fields.keys) == ["root", "uid", "gid", "routeSlice"]
                || Set(fields.keys) == ["root", "uid", "gid", "routeSlice", "fixtureDNS"] else {
            throw LaneMessageError.malformedHeader
        }
        let setup = try JSONDecoder().decode(Self.self, from: body)
        guard setup.routeSlice == nil || (setup.routeSlice == true && laneRouteSliceBuild),
              setup.fixtureDNS == nil || (setup.fixtureDNS == true && setup.routeSlice == true) else { throw LaneMessageError.malformedHeader }
        let prefix = RootLanePaths.directory + "/run."
        guard setup.root.hasPrefix(prefix), setup.root.dropFirst(prefix.count).utf8.count == 6,
              setup.root.dropFirst(prefix.count).utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) }),
              setup.uid >= 500, !EngineIdentityRange.all.contains(Int(setup.uid)), setup.gid != 0 else {
            throw LaneMessageError.malformedHeader
        }
        return setup
    }
}

struct RootDriverSnapshot: Codable {
    let p: Int32
    let u: UInt32
    let s: Int64
    let m: Int32
    let t: Int
    let l: String
    var identity: EngineProcessIdentity { .init(processID: p, startSeconds: s, startMicroseconds: m) }
    var interface: String { "utun\(t)" }
    static func decode(_ body: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["p", "u", "s", "m", "t", "l"] else { throw LaneMessageError.malformedHeader }
        let value = try JSONDecoder().decode(Self.self, from: body)
        guard value.p > 1, EngineIdentityRange.all.contains(Int(value.u)), value.s >= 0,
              (0..<1_000_000).contains(value.m), TunnelInterfaceName.unitRange.contains(value.t), LeaseID(rawValue: value.l) != nil else {
            throw LaneMessageError.malformedHeader
        }
        return value
    }
}

/// One reader/writer under a lock. Snapshot queries share the serialized RPC
/// channel; no unsolicited response or reader multiplexer is introduced.
final class RootDriverConnection: @unchecked Sendable {
    private let lock = NSLock()
    private let descriptor: Int32
    private var failed = false
    init(descriptor: Int32) { self.descriptor = descriptor }
    private func exchange(_ message: LaneMessage, replyKind: LaneMessageKind) throws -> Data {
        try lock.withLock {
            guard !failed else { throw LaneMessageError.ioFailure }
            do {
                try message.write(to: descriptor)
                let reply = try LaneMessage.read(from: descriptor, deadline: .now.advanced(by: .seconds(30)))
                guard reply.kind == replyKind else { throw LaneMessageError.unknownKind }
                return reply.body
            } catch {
                failed = true
                _ = shutdown(descriptor, SHUT_RDWR)
                throw error
            }
        }
    }
    func request(_ body: Data) throws -> Data {
        try exchange(LaneMessage(kind: .helperRequest, body: body), replyKind: .helperReply)
    }
    func snapshot() throws -> RootDriverSnapshot {
        try RootDriverSnapshot.decode(exchange(LaneMessage(kind: .setup, body: Data("snapshot".utf8)), replyKind: .progress))
    }
    func networkSpikeAddresses() throws -> RootDriverSnapshot {
        try RootDriverSnapshot.decode(exchange(LaneMessage(kind: .setup, body: Data("network-spike-addresses".utf8)), replyKind: .progress))
    }
    func invalidate() { lock.withLock { failed = true; _ = shutdown(descriptor, SHUT_RDWR) } }
}

func readOwnedLaneJournal(_ root: String) throws -> LeaseJournalSnapshot {
    try LeaseJournalCodec.decode(readOwnedLaneJournalBytes(root))
}

/// The journal's bytes, bounded and only from a root-owned regular file.
func readOwnedLaneJournalBytes(_ root: String) throws -> Data {
    let fd = Darwin.open(root + "/store/journal.json", O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC)
    guard fd >= 0 else { throw LaneFileFailure.open }
    defer { Darwin.close(fd) }
    var info = stat()
    guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0,
          info.st_size > 0, info.st_size <= 1_048_576 else { throw LaneFileFailure.unsafe }
    var data = Data()
    var bytes = [UInt8](repeating: 0, count: 16_384)
    while true {
        let count = Darwin.read(fd, &bytes, bytes.count)
        if count < 0 && errno == EINTR { continue }
        guard count >= 0 else { throw LaneFileFailure.open }
        if count == 0 { break }
        guard data.count + count <= 1_048_576 else { throw LaneFileFailure.unsafe }
        data.append(contentsOf: bytes.prefix(count))
    }
    return data
}
#endif

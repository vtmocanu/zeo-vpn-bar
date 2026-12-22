#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

func rootDriverControls() throws {
    let setup = RootDriverSetup(root: RootLanePaths.directory + "/run.ABC123", uid: 501, gid: 20)
    let setupBytes = try JSONEncoder().encode(setup)
    _ = try RootDriverSetup.decode(setupBytes)
    let fields = try JSONSerialization.jsonObject(with: setupBytes) as! [String: Any]
    for (key, value) in [("root", "/tmp/run.ABC123" as Any), ("root", setup.root + "/child"),
                         ("uid", 0), ("uid", 34000), ("gid", 0), ("extra", true)] {
        var invalid = fields; invalid[key] = value
        do { _ = try RootDriverSetup.decode(JSONSerialization.data(withJSONObject: invalid)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
    }
    // Fixture DNS (M3 D3c): only `true`, only beside the route seams.
    for extra in [["fixtureDNS": true], ["routeSlice": true, "fixtureDNS": false]] as [[String: Any]] {
        let invalid = fields.merging(extra) { $1 }
        do { _ = try RootDriverSetup.decode(JSONSerialization.data(withJSONObject: invalid)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
    }
    let dnsSetup = try JSONSerialization.data(withJSONObject: fields.merging(["routeSlice": true, "fixtureDNS": true]) { $1 })
    if laneRouteSliceBuild {
        guard try RootDriverSetup.decode(dnsSetup).fixtureDNS == true else { throw LaneMessageError.ioFailure }
    } else {
        do { _ = try RootDriverSetup.decode(dnsSetup); throw LaneMessageError.ioFailure } catch LaneMessageError.malformedHeader {}
    }
    let snapshot = RootDriverSnapshot(p: 123, u: 34000, s: 1, m: 2, t: 256, l: "00000000-0000-4000-8000-000000000009")
    let bytes = try JSONEncoder().encode(snapshot)
    guard bytes.count <= LaneMessageKind.progress.maximumBytes else { throw LaneMessageError.oversized }
    _ = try RootDriverSnapshot.decode(bytes)
    let snapshotFields = try JSONSerialization.jsonObject(with: bytes) as! [String: Any]
    // Production allocates helper tunnels; the driver accepts its whole unit range.
    for unit in [383, 463, 768, 1_023] {
        var accepted = snapshotFields; accepted["t"] = unit
        guard try RootDriverSnapshot.decode(JSONSerialization.data(withJSONObject: accepted)).interface == "utun\(unit)" else {
            throw LaneMessageError.ioFailure
        }
    }
    for (key, value) in [("p", 0 as Any), ("u", 501), ("s", -1), ("m", 1_000_000), ("t", 255), ("t", 1_024), ("l", "invalid"), ("extra", true)] {
        var invalid = snapshotFields; invalid[key] = value
        do { _ = try RootDriverSnapshot.decode(JSONSerialization.data(withJSONObject: invalid)); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
    }
    guard zeovpn_lane_spawn_root_helper("/fixture/lane", 3) == -1, errno == EPERM,
          zeovpn_lane_root_parent(3) == -1, errno == EPERM else { throw LaneMessageError.ioFailure }

    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
    defer { pair.forEach { Darwin.close($0) } }
    try pair.forEach { try LaneMessage.configureSocket($0) }
    let connection = RootDriverConnection(descriptor: pair[0])
    let done = DispatchSemaphore(value: 0)
    let peer = pair[1]
    let failed = LaneCancellation()
    let bodies = [Data(), Data((0..<65_536).map { UInt8(truncatingIfNeeded: $0) })]
    Thread {
        defer { done.signal() }
        do {
            for expected in bodies {
                let request = try LaneMessage.read(from: peer)
                guard request.kind == .helperRequest, request.body == expected else { throw LaneMessageError.ioFailure }
                try LaneMessage(kind: .helperReply, body: request.body).write(to: peer)
            }
            let query = try LaneMessage.read(from: peer)
            guard query.kind == .setup, query.body == Data("snapshot".utf8) else { throw LaneMessageError.ioFailure }
            try LaneMessage(kind: .progress, body: bytes).write(to: peer)
            _ = try LaneMessage.read(from: peer)
            try LaneMessage(kind: .progress, body: Data("wrong-reply-kind".utf8)).write(to: peer)
        } catch { failed.request(); _ = shutdown(peer, SHUT_RDWR) }
    }.start()
    for body in bodies { guard try connection.request(body) == body else { throw LaneMessageError.ioFailure } }
    guard try connection.snapshot().identity == snapshot.identity else { throw LaneMessageError.ioFailure }
    do { _ = try connection.request(Data([1])); throw LaneChildError.waitFailed }
    catch LaneMessageError.unknownKind {}
    do { _ = try connection.request(Data([2])); throw LaneChildError.waitFailed }
    catch LaneMessageError.ioFailure {}
    guard done.wait(timeout: .now() + 5) == .success, !failed.isRequested else { throw LaneMessageError.ioFailure }
}
#endif

#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneProtocol
import PrivilegedLaneSupport

struct RootRouteObservation: Decodable {
    enum Result: String, Decodable {
        case connected, addressNotAvailable, noRoute, invalid, refused, other
    }
    let unusable: Bool
    let result: Result
    static func decode(_ body: Data) throws -> Self {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["unusable", "result"] else { throw LaneMessageError.malformedHeader }
        return try JSONDecoder().decode(Self.self, from: body)
    }
}

/// Real fixed-role desktop exec and production UDP probe, without modifying
/// any route. This measures framing and a normal kernel call, not case 7.
func desktopRouteProbeControls() throws {
    var path = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    guard proc_pidpath(getpid(), &path, UInt32(path.count)) > 0 else { throw GuardFailure.buildProductMissing }
    let ownPath = String(decoding: path.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    let fixture = URL(fileURLWithPath: ownPath).deletingLastPathComponent().appendingPathComponent("ZeoVPNPrivilegedGatewayFixture")
    for valid in [true, false] {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw LaneMessageError.ioFailure }
        defer { pair.forEach { Darwin.close($0) } }
        try pair.forEach { try LaneMessage.configureSocket($0) }
        let pid = fixture.path.withCString { zeovpn_lane_spawn_desktop_route_probe($0, getuid(), getgid(), pair[1]) }
        guard pid > 0 else { throw LaneMessageError.ioFailure }
        Darwin.close(pair[1])
        pair[1] = -1
        let child = LaneChild(pid: pid)
        defer { _ = try? child.killAndReap() }
        let setup = try JSONSerialization.data(withJSONObject: ["candidate": valid ? "ipv4" : "invalid"])
        try LaneMessage(kind: .setup, body: setup).write(to: pair[0])
        if valid {
            let message = try LaneMessage.read(from: pair[0], deadline: .now.advanced(by: .seconds(15)))
            guard message.kind == .progress else { throw LaneMessageError.unknownKind }
            _ = try RootRouteObservation.decode(message.body)
            try LaneMessage.requireEnd(from: pair[0])
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while try child.poll() == nil && ContinuousClock.now < deadline { Thread.sleep(forTimeInterval: 0.01) }
        guard try child.poll() == LaneChildOutcome(forced: false, exitStatus: valid ? 0 : 70, signal: nil) else {
            throw LaneChildError.waitFailed
        }
    }
    for body in [Data("{\"unusable\":false,\"result\":\"connected\",\"extra\":true}".utf8),
                 Data("{\"unusable\":false,\"result\":\"unexpected\"}".utf8),
                 Data("{\"unusable\":0,\"result\":\"connected\"}".utf8)] {
        do { _ = try RootRouteObservation.decode(body); throw LaneMessageError.ioFailure }
        catch LaneMessageError.malformedHeader {}
        catch is DecodingError {}
    }
}
#endif

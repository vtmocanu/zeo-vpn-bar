import Darwin
import Foundation

#if DEBUG
import LiveFixtureGateway
import OpenConnectRunnerTestSupport
import PrivilegedLaneProtocol
import ProfileStore
import VPNCore
@testable import OpenConnectRunnerCore

enum FixtureFailure: Error { case configuration, gateway, protocolViolation }
enum FixtureRole: String {
    case selfTest = "--self-test", serve = "--serve", routeProbe = "--route-probe", serveLive = "--serve-live"
    case setupLive = "--setup-live"
}

func emit(_ status: String, _ reason: String) {
    // Callers supply only fixed case/status/reason identifiers.
    print("{\"caseID\":\"desktop-gateway\",\"reason\":\"\(reason)\",\"status\":\"\(status)\"}")
}

struct GatewaySetup: Decodable {
    let directory: String
    let clientCertificate: Bool
    var certificateMode: SyntheticCertificateMode? = nil
    static func decode(_ body: Data) throws -> GatewaySetup {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys).isSubset(of: ["directory", "clientCertificate", "certificateMode"]) else { throw FixtureFailure.configuration }
        let setup = try JSONDecoder().decode(Self.self, from: body)
        guard setup.directory.hasPrefix("/"), !setup.directory.contains("\0"),
              setup.certificateMode == nil || setup.clientCertificate else { throw FixtureFailure.configuration }
        var info = stat()
        guard lstat(setup.directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw FixtureFailure.configuration }
        return setup
    }
}

struct GatewayReady: Encodable {
    let host: String
    let port: UInt16
    let pin: String
    let identityFile: String?
}

func serve(_ setup: GatewaySetup) throws {
    var error: Int32 = 0
    guard let gateway = fake_gateway_new_rsa(&error) else { throw FixtureFailure.gateway }
    defer { fake_gateway_free(gateway) }
    let encrypted = URL(fileURLWithPath: setup.directory).appendingPathComponent("fixture.p12")
    defer { if setup.clientCertificate { try? FileManager.default.removeItem(at: encrypted) } }
    if setup.clientCertificate {
        let result = encrypted.path.withCString { path in
            "fixture-passphrase".withCString { fake_gateway_require_legacy_identity(gateway, path, $0) }
        }
        guard result == 0 else { throw FixtureFailure.gateway }
    }
    let ready = GatewayReady(host: String(cString: fake_gateway_host(gateway)),
        port: fake_gateway_port(gateway), pin: String(cString: fake_gateway_pin(gateway)),
        identityFile: setup.clientCertificate ? encrypted.path : nil)
    try LaneMessage(kind: .setup, body: JSONEncoder().encode(ready)).write(to: 3)
    func stop() throws {
        let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(120)))
        guard message.kind == .stop else { throw FixtureFailure.protocolViolation }
        try LaneMessage.requireEnd(from: 3)
        fake_gateway_close_connection(gateway)
    }
    if setup.certificateMode == .wrongPassphrase {
        let result = fake_gateway_read_request(gateway)
        guard result < 0, fake_gateway_client_authenticated(gateway) == 0,
              fake_gateway_request_bytes(gateway) == 0 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("certificate-rejected-at-fixture".utf8)).write(to: 3)
        try stop()
        return
    }
    let login = """
    <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <auth id="main"><form method="post" action="/">
    <input type="text" name="username" label="User"/>
    <input type="password" name="password" label="Password"/>
    </form></auth></config-auth>
    """
    let complete = """
    <config-auth client="vpn" type="complete" aggregate-auth-version="2">
    <session-token>fixture-cookie</session-token><auth id="success"/></config-auth>
    """
    for response in [login, complete] {
        guard fake_gateway_read_request(gateway) == 0,
              response.withCString({ fake_gateway_respond(gateway, $0) }) == 0 else { throw FixtureFailure.gateway }
    }
    guard fake_gateway_read_request(gateway) == 0,
          fake_gateway_request_contains(gateway, "CONNECT /CSCOSSLC/tunnel") == 1,
          fake_gateway_request_contains(gateway, "fixture-cookie") == 1 else { throw FixtureFailure.gateway }
    if setup.certificateMode == .helperCrash {
        guard fake_gateway_client_authenticated(gateway) == 1 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("cstp-connect-held".utf8)).write(to: 3)
        // Do not return the CSTP response or close TLS early: that would mask
        // the control-EOF property. AuthControl:151-179 cancels/shuts the owned
        // socket; TunnelSession:53-68 checks cancellation before tlsConnected.
        try stop()
        return
    }
    let headers = """
    X-CSTP-Version: 1\r
    X-CSTP-Address: 192.0.2.10\r
    X-CSTP-Netmask: 255.255.255.0\r
    X-CSTP-MTU: 1400\r
    X-CSTP-Keepalive: 60\r
    X-CSTP-DPD: 60\r

    """
    guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0 else { throw FixtureFailure.gateway }
    try LaneMessage(kind: .progress, body: Data("tunnel-established".utf8)).write(to: 3)
    if setup.certificateMode == .reconnect {
        let trigger = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(30)))
        guard trigger.kind == .progress, trigger.body == Data("reconnect".utf8) else { throw FixtureFailure.protocolViolation }
        fake_gateway_close_connection(gateway)
        guard fake_gateway_read_request(gateway) == 0,
              fake_gateway_client_authenticated(gateway) == 1,
              fake_gateway_request_contains(gateway, "CONNECT /CSCOSSLC/tunnel") == 1,
              fake_gateway_request_contains(gateway, "fixture-cookie") == 1 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("reconnect-authenticated".utf8)).write(to: 3)
        let finish = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(30)))
        guard finish.kind == .progress, finish.body == Data("finish-reconnect".utf8) else { throw FixtureFailure.protocolViolation }
        guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("tunnel-reconnected".utf8)).write(to: 3)
    }
    try stop()
}

func selfTest() async throws {
    try LaneMessage.selfTest()
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-lane-gateway-\(UUID())")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: directory) }
    let base: [String: Any] = ["directory": directory.path, "clientCertificate": true]
    _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: base))
    for mode in [SyntheticCertificateMode.reconnect, .wrongPassphrase, .helperCrash] {
        var configuration = base
        configuration["certificateMode"] = mode.rawValue
        _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration))
        configuration["clientCertificate"] = false
        do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration)); throw FixtureFailure.protocolViolation }
        catch FixtureFailure.configuration {}
    }
    var unknown = base
    unknown["certificateMode"] = "unknown"
    do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: unknown)); throw FixtureFailure.protocolViolation }
    catch is DecodingError {}
    var error: Int32 = 0
    guard let gateway = fake_gateway_new_rsa(&error) else { throw FixtureFailure.gateway }
    defer { fake_gateway_free(gateway) }
    let encrypted = directory.appendingPathComponent("fixture.p12")
    guard encrypted.path.withCString({ path in
        "fixture-passphrase".withCString { fake_gateway_require_legacy_identity(gateway, path, $0) }
    }) == 0 else { throw FixtureFailure.gateway }
    let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: directory.appendingPathComponent("app")))
    try await store.load()
    _ = try await store.importClientIdentity(from: encrypted,
        passphrase: SecretBytes(copying: Array("fixture-passphrase".utf8)))
    try DesktopRouteProbe.selfTest()
    try LiveGatewayMain.selfTest()
}

guard geteuid() != 0, getuid() != 0 else { emit("fail", "desktop-required"); exit(77) }
let arguments = Array(CommandLine.arguments.dropFirst())
// Slots C and D, with the arguments of --serve-live.
if arguments.first == "--serve-live-questions" {
    guard arguments.count == 2 || (arguments.count == 3 && arguments[2] == "--stop-on-eof") else {
        emit("fail", "invalid-role"); exit(64)
    }
    exit(LiveGatewayMain.serve(directoryPath: arguments[1], stopOnEndOfInput: arguments.count == 3,
                               slots: LiveSlotConfiguration.questionSlots))
}
// --serve-live takes the state directory and, optionally, --stop-on-eof;
// --setup-live takes --zeovpn PATH and the state directory; every other role
// takes no argument.
let liveArguments = arguments.first == FixtureRole.serveLive.rawValue
    && (arguments.count == 2 || (arguments.count == 3 && arguments[2] == "--stop-on-eof"))
let setupArguments = arguments.first == FixtureRole.setupLive.rawValue && arguments.count == 4
    && arguments[1] == "--zeovpn" && arguments[2].hasPrefix("/") && arguments[3].hasPrefix("/")
guard let first = arguments.first, let role = FixtureRole(rawValue: first),
      role == .serveLive ? liveArguments : role == .setupLive ? setupArguments : arguments.count == 1 else {
    emit("fail", "invalid-role"); exit(64)
}
if role == .serveLive {
    exit(LiveGatewayMain.serve(directoryPath: arguments[1], stopOnEndOfInput: arguments.count == 3))
}
if role == .setupLive {
    guard let fixture = Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
        emit("fail", "fixture-path"); exit(70)
    }
    let tools = LiveSetupProcessTools(zeovpnPath: arguments[2], fixturePath: fixture)
    exit(LiveSetup(tools: tools).run(stateDirectory: arguments[3]).rawValue)
}
do {
    switch role {
    case .selfTest:
        try await selfTest()
        emit("pass", "framing-and-real-identity-import")
    case .serve:
        try LaneMessage.configureSocket(3, timeoutSeconds: 120)
        let message = try LaneMessage.read(from: 3)
        guard message.kind == .setup else { throw FixtureFailure.protocolViolation }
        try serve(GatewaySetup.decode(message.body))
    case .serveLive, .setupLive:
        break
    case .routeProbe:
        try LaneMessage.configureSocket(3, timeoutSeconds: 15)
        let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(15)))
        guard message.kind == .setup else { throw FixtureFailure.protocolViolation }
        let result = try DesktopRouteProbe.run(message.body)
        try LaneMessage(kind: .progress, body: JSONEncoder().encode(result)).write(to: 3)
        guard shutdown(3, SHUT_WR) == 0 else { throw FixtureFailure.protocolViolation }
    }
} catch {
    // Never emit arbitrary gateway, configuration, path or framework errors.
    emit("fail", "fixture-refused"); exit(70)
}
#else
print("{\"caseID\":\"desktop-gateway\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif

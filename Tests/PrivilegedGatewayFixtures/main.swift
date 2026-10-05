import Darwin
import Foundation

#if DEBUG
import OpenConnectRunnerTestSupport
import PrivilegedLaneProtocol
import ProfileStore
import VPNCore

enum FixtureFailure: Error { case configuration, gateway, protocolViolation }
enum FixtureRole: String { case selfTest = "--self-test", serve = "--serve" }

func emit(_ status: String, _ reason: String) {
    // Callers supply only fixed case/status/reason identifiers.
    print("{\"caseID\":\"desktop-gateway\",\"reason\":\"\(reason)\",\"status\":\"\(status)\"}")
}

struct GatewaySetup: Decodable {
    let directory: String
    let clientCertificate: Bool
    static func decode(_ body: Data) throws -> GatewaySetup {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["directory", "clientCertificate"] else { throw FixtureFailure.configuration }
        let setup = try JSONDecoder().decode(Self.self, from: body)
        guard setup.directory.hasPrefix("/"), !setup.directory.contains("\0") else { throw FixtureFailure.configuration }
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
    let stop = try LaneMessage.read(from: 3)
    guard stop.kind == .stop else { throw FixtureFailure.protocolViolation }
    try LaneMessage.requireEnd(from: 3)
    fake_gateway_close_connection(gateway)
}

func selfTest() async throws {
    try LaneMessage.selfTest()
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-lane-gateway-\(UUID())")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: directory) }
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
}

guard geteuid() != 0, getuid() != 0 else { emit("fail", "desktop-required"); exit(77) }
guard CommandLine.arguments.count == 2, let role = FixtureRole(rawValue: CommandLine.arguments[1]) else {
    emit("fail", "invalid-role"); exit(64)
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
    }
} catch {
    // Never emit arbitrary gateway, configuration, path or framework errors.
    emit("fail", "fixture-refused"); exit(70)
}
#else
print("{\"caseID\":\"desktop-gateway\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif

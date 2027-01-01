@testable import EngineRunnerProtocol
import Foundation
import PrivilegedIPC
import PrivilegedIPCCodec
import Testing
import VPNCore

// The runner frame codec: golden bytes for every frame type on every stream,
// round trips, the error each malformed frame maps to, maximal frames per
// stream, and no String for any secret. Sentinel values only.

private let pinString = "pin-sha256:" + String(repeating: "A", count: 43) + "="
private let password = Array("sentinel-password".utf8)
private let passphrase = Array("sentinel-passphrase".utf8)
private let cookie = Array("sentinel-cookie".utf8)
private let answerText = Array("123456".utf8)

private func b64(_ bytes: [UInt8]) -> String { Base64URLCodec.encode(bytes) }

private func text(_ secret: borrowing SecretBytes) -> String {
    secret.withUnsafeBytes { String(decoding: $0, as: UTF8.self) }
}

private func bytes(_ secret: borrowing SecretBytes) -> [UInt8] {
    secret.withUnsafeBytes { Array($0) }
}

private func pin() throws -> ServerPin { try #require(ServerPin(rawValue: pinString)) }
/// A look refuses a digest of zeros, so it needs another pin.
private func seenPin() throws -> ServerPin { try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")) }
private func url() throws -> EngineConnectURL { try #require(EngineConnectURL(rawValue: "https://vpn.example.com/gw")) }
private func gateway() throws -> IPAddressLiteral { try #require(IPAddressLiteral(rawValue: "203.0.113.1")) }
private func field(_ name: String) throws -> GatewayAuthFieldName { try #require(GatewayAuthFieldName(rawValue: name)) }
private func prompt(_ value: UInt32) throws -> ChallengePromptID { try #require(ChallengePromptID(rawValue: value)) }

private func authStart(identity: Bool, password: [UInt8] = password) throws -> AuthStartRequest {
    try AuthStartRequest(
        engineProtocol: identity ? .anyConnect : .globalProtect,
        gpEntry: identity ? nil : .gateway,
        authGroup: identity ? OpenConnectAuthGroup(rawValue: "Staff") : nil,
        username: VPNUsername(rawValue: "user@example.com"),
        endpoints: [VPNEndpoint(host: "vpn.example.com", port: 443), VPNEndpoint(host: "203.0.113.9", port: 8443)],
        serverPins: [pin()],
        clientCertificatePath: identity ? RunnerFilePath(rawValue: "/var/folders/x/identity.p12") : nil,
        loginPassword: SecretBytes(copying: password),
        certificatePassphrase: identity ? SecretBytes(copying: passphrase) : nil
    )
}

private func response() throws -> ChallengeResponse {
    var response = ChallengeResponse(promptID: try prompt(3))
    try response.setSelection(2, for: field("realm"))
    try response.setText(SecretBytes(copying: answerText), for: field("code"))
    return response
}

private func form() throws -> GatewayAuthForm {
    try GatewayAuthForm(
        promptID: prompt(3),
        formID: #require(GatewayFormID(rawValue: "_challenge")),
        message: "Enter code",
        banner: nil,
        errorText: "Try \"again\"",
        fields: [
            GatewayAuthForm.Field(name: field("code"), label: "Code", kind: .password),
            GatewayAuthForm.Field(name: field("realm"), label: "Realm", kind: .select([
                GatewayAuthForm.Option(index: 0, label: "A"),
                GatewayAuthForm.Option(index: 2, label: "B"),
            ])),
        ]
    )
}

private func tunnelStart(identity: Bool, cookie: [UInt8] = cookie) throws -> TunnelStartCommand {
    try TunnelStartCommand(
        engineProtocol: identity ? .anyConnect : .globalProtect,
        connectURL: url(),
        gatewayAddress: gateway(),
        serverPin: pin(),
        cookie: SecretBytes(copying: cookie),
        certificatePassphrase: identity ? SecretBytes(copying: passphrase) : nil
    )
}

private func metadata() throws -> EngineNetworkMetadata {
    try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "198.51.100.2")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.0"))),
        ipv6: nil,
        mtu: 1_400,
        dnsServers: [#require(IPAddressLiteral(rawValue: "198.51.100.53"))],
        defaultDomain: nil,
        splitDNSDomains: [#require(DNSDomain(rawValue: "example.com"))],
        ipv4SplitInclude: [#require(IPPrefix(rawValue: "192.0.2.0/24"))],
        ipv4SplitExclude: [],
        ipv6SplitInclude: [],
        ipv6SplitExclude: [],
        gatewayAddress: gateway(),
        overflow: [],
        unusedSearchDomains: [#require(DNSDomain(rawValue: "other.example.com"))],
        allTrafficIPv4: .byProtocol,
        allTrafficIPv6: .none
    )
}

private let metadataJSON = """
{"allTrafficIPv4":"byProtocol","allTrafficIPv6":"none","defaultDomain":null,"dnsServers":["198.51.100.53"],"gatewayAddress":"203.0.113.1","ipv4":{"address":"198.51.100.2","netmask":"255.255.255.0"},\
"ipv4SplitExclude":[],"ipv4SplitInclude":["192.0.2.0/24"],"ipv6":null,"ipv6SplitExclude":[],"ipv6SplitInclude":[],"moreUnusedSearchDomains":false,"mtu":1400,\
"overflow":[],"splitDNSDomains":["example.com"],"unusedSearchDomains":["other.example.com"]}
"""

/// Runs `body` over the frame's bytes.
private func over<R>(_ frame: String, _ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
    try Array(frame.utf8).withUnsafeBytes(body)
}

private struct NoResult: Error {}

// `withUnsafeBytes` returns only copyable values, so the move-only decode
// results leave the closure through a local optional.
private func decodeAuthRequest(_ frame: borrowing SecretBytes) throws -> AuthRunnerRequest {
    var result: AuthRunnerRequest?
    try frame.withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthRequest($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func decodeAuthRequest(_ frame: String) throws -> AuthRunnerRequest {
    var result: AuthRunnerRequest?
    try Array(frame.utf8).withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthRequest($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func decodeAuthEvent(_ frame: borrowing SecretBytes) throws -> AuthRunnerEvent {
    var result: AuthRunnerEvent?
    try frame.withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthEvent($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func decodeAuthEvent(_ frame: String) throws -> AuthRunnerEvent {
    var result: AuthRunnerEvent?
    try Array(frame.utf8).withUnsafeBytes { result = try RunnerFrameCodec.decodeAuthEvent($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func decodeTunnelCommand(_ frame: borrowing SecretBytes) throws -> TunnelRunnerCommand {
    var result: TunnelRunnerCommand?
    try frame.withUnsafeBytes { result = try RunnerFrameCodec.decodeTunnelCommand($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func decodeTunnelCommand(_ frame: String) throws -> TunnelRunnerCommand {
    var result: TunnelRunnerCommand?
    try Array(frame.utf8).withUnsafeBytes { result = try RunnerFrameCodec.decodeTunnelCommand($0) }
    guard let decoded = result.take() else { throw NoResult() }
    return decoded
}

private func envelope(_ type: String, _ body: String) -> String {
    "{\"body\":\(body),\"frameVersion\":4,\"type\":\"\(type)\"}"
}

@Suite("Runner protocol: frame codec golden bytes and round trips")
struct RunnerFrameCodecGoldenTests {
    @Test
    func authStartWithoutIdentity() throws {
        let request = AuthRunnerRequest.authStart(try authStart(identity: false))
        let frame = try RunnerFrameCodec.encode(request)
        #expect(text(frame) == envelope("authStart", """
        {"authGroup":null,"certificatePassphrase":null,"clientCertificatePath":null,"endpoints":[{"host":"vpn.example.com","port":443},\
        {"host":"203.0.113.9","port":8443}],"gpEntry":"gateway","loginPassword":["\(b64(password))"],"protocol":"globalProtect",\
        "serverPins":["\(pinString)"],"username":"user@example.com"}
        """))
        let decoded = try decodeAuthRequest(frame)
        guard case .authStart(let start) = consume decoded else {
            Issue.record("expected authStart")
            return
        }
        #expect(start.engineProtocol == .globalProtect)
        #expect(start.gpEntry == .gateway)
        #expect(start.username?.rawValue == "user@example.com")
        #expect(start.endpoints.map(\.port) == [443, 8443])
        #expect(start.withLoginPasswordBytes { Array($0) } == password)
        #expect(start.withCertificatePassphraseBytes { Array($0) } == nil)
    }

    @Test
    func authStartWithIdentity() throws {
        let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(try authStart(identity: true)))
        #expect(text(frame) == envelope("authStart", """
        {"authGroup":"Staff","certificatePassphrase":["\(b64(passphrase))"],"clientCertificatePath":"/var/folders/x/identity.p12",\
        "endpoints":[{"host":"vpn.example.com","port":443},{"host":"203.0.113.9","port":8443}],"gpEntry":null,\
        "loginPassword":["\(b64(password))"],"protocol":"anyConnect","serverPins":["\(pinString)"],"username":"user@example.com"}
        """))
        let decoded = try decodeAuthRequest(frame)
        guard case .authStart(let start) = consume decoded else {
            Issue.record("expected authStart")
            return
        }
        #expect(start.clientCertificatePath?.rawValue == "/var/folders/x/identity.p12")
        #expect(start.withCertificatePassphraseBytes { Array($0) } == passphrase)
    }

    @Test
    func formResponseWithBothAnswerKinds() throws {
        let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(try response()))
        #expect(text(frame) == envelope("formResponse", """
        {"answers":[{"field":"code","selection":null,"text":["\(b64(answerText))"]},{"field":"realm","selection":2,"text":null}],"promptID":3}
        """))
        let decoded = try decodeAuthRequest(frame)
        guard case .formResponse(let answers) = consume decoded else {
            Issue.record("expected formResponse")
            return
        }
        #expect(answers.promptID.rawValue == 3)
        #expect(answers.answeredFields.map(\.rawValue) == ["code", "realm"])
        #expect(answers.withText(for: try field("code")) { Array($0) } == answerText)
        #expect(answers.selection(for: try field("realm")) == 2)
    }

    @Test
    func serverKeyLookCarriesOnlyHostAndPort() throws {
        let endpoint = try VPNEndpoint(host: "vpn.example.com", port: 8443)
        let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.serverKeyLook(endpoint))
        #expect(text(frame) == envelope("serverKeyLook", "{\"host\":\"vpn.example.com\",\"port\":8443}"))
        guard case .serverKeyLook(let decoded) = try decodeAuthRequest(frame) else {
            Issue.record("expected serverKeyLook")
            return
        }
        #expect(decoded == endpoint)
        for body in [
            "{\"host\":\"vpn.example.com\"}",
            "{\"host\":\"VPN.example.com\",\"port\":443}",
            "{\"host\":\"vpn.example.com\",\"port\":0}",
            "{\"host\":\"vpn.example.com\",\"port\":443,\"username\":\"a\"}",
            "{\"host\":\"vpn.example.com\",\"loginPassword\":[\"\(b64(Array("secret".utf8)))\"],\"port\":443}",
        ] {
            #expect(throws: RunnerProtocolError.invalidBody) { _ = try decodeAuthRequest(envelope("serverKeyLook", body)) }
        }
    }

    @Test
    func serverKeyAtEveryBoundFitsItsFrame() throws {
        let sizes = [8_192, 8_192] + Array(repeating: 512, count: 8)
        #expect(sizes.reduce(0, +) == ServerKeySighting.maximumChainBytes)
        let certificates = sizes.enumerated().map { index, size in [UInt8](repeating: UInt8(index + 1), count: size) }
        let sighting = try ServerKeySighting(pin: seenPin(), certificates: certificates, chainOmitted: false)
        let frame = try RunnerFrameCodec.encode(AuthRunnerEvent.serverKey(sighting))
        #expect(frame.count <= RunnerStream.authToApp.maximumFrameBytes)
        guard case .serverKey(let decoded) = try decodeAuthEvent(frame) else {
            Issue.record("expected serverKey")
            return
        }
        #expect(decoded == sighting)
    }

    @Test
    func serverKeyOutsideItsBoundsIsRefused() throws {
        let good = [UInt8](repeating: 1, count: 100)
        func make(_ certificates: [[UInt8]], omitted: Bool = false, pin value: ServerPin? = nil) throws {
            _ = try ServerKeySighting(pin: value ?? seenPin(), certificates: certificates, chainOmitted: omitted)
        }
        try make([good])
        try make([good], omitted: true)
        #expect(throws: RunnerProtocolError.invalidBody) { try make([]) }
        #expect(throws: RunnerProtocolError.invalidBody) { try make([[]]) }
        #expect(throws: RunnerProtocolError.invalidBody) { try make(Array(repeating: good, count: 11)) }
        #expect(throws: RunnerProtocolError.invalidBody) { try make([[UInt8](repeating: 1, count: 8_193)]) }
        #expect(throws: RunnerProtocolError.invalidBody) { try make(Array(repeating: [UInt8](repeating: 1, count: 8_192), count: 3)) }
        #expect(throws: RunnerProtocolError.invalidBody) { try make([good, good], omitted: true) }
        let zeros = try #require(ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "="))
        #expect(throws: RunnerProtocolError.invalidBody) { try make([good], pin: zeros) }
        // A chunk that is not the last must be full, and none may be empty.
        for chunks in ["[]", "[\"\"]", "[\"AQE\",\"AQE\"]", "\"AQE\""] {
            let body = "{\"certificates\":[\(chunks)],\"chainOmitted\":false,\"pin\":\"\(try seenPin().rawValue)\"}"
            #expect(throws: RunnerProtocolError.invalidBody) { _ = try decodeAuthEvent(envelope("serverKey", body)) }
        }
    }

    @Test
    func secretFreeFrames() throws {
        #expect(text(try RunnerFrameCodec.encode(AuthRunnerRequest.cancel)) == envelope("cancel", "{}"))
        #expect(text(try RunnerFrameCodec.encode(TunnelRunnerCommand.stop)) == envelope("stop", "{}"))
        #expect(text(try RunnerFrameCodec.encode(TunnelRunnerCommand.reconnect(deadline: .max)))
            == envelope("reconnect", "{\"deadline\":\"18446744073709551615\"}"))
        let line = try #require(EngineDiagnosticLine(rawValue: "connecting"))
        #expect(text(try RunnerFrameCodec.encode(AuthRunnerEvent.diagnostic(line))) == envelope("diagnostic", "{\"line\":\"connecting\"}"))
        #expect(text(try RunnerFrameCodec.encode(AuthRunnerEvent.failed(.samlRequired))) == envelope("failed", "{\"code\":\"samlRequired\"}"))
        let events: [(TunnelRunnerEvent, String)] = [
            (.tlsConnected, envelope("tlsConnected", "{}")),
            (.reconnecting, envelope("reconnecting", "{}")),
            (.requestedReconnect(deadline: 17), envelope("requestedReconnect", "{\"deadline\":\"17\"}")),
            (.up(try metadata()), envelope("up", "{\"metadata\":\(metadataJSON)}")),
            (.metadata(try metadata()), envelope("metadata", "{\"metadata\":\(metadataJSON)}")),
            (.diagnostic(line), envelope("diagnostic", "{\"line\":\"connecting\"}")),
            (.exited(.ipChangedOnReconnect), envelope("exited", "{\"code\":\"ipChangedOnReconnect\"}")),
        ]
        for (event, golden) in events {
            let frame = try RunnerFrameCodec.encode(event)
            #expect(text(frame) == golden)
            #expect(try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) } == event)
        }
        for code in AuthFailureCode.allCases {
            let frame = try RunnerFrameCodec.encode(AuthRunnerEvent.failed(code))
            let decoded = try decodeAuthEvent(frame)
            guard case .failed(let decodedCode) = consume decoded else {
                Issue.record("expected failed")
                continue
            }
            #expect(decodedCode == code)
        }
        for code in TunnelExitCode.allCases {
            let frame = try RunnerFrameCodec.encode(TunnelRunnerEvent.exited(code))
            #expect(try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) } == .exited(code))
        }
        let cancel = try decodeAuthRequest(envelope("cancel", "{}"))
        guard case .cancel = consume cancel else {
            Issue.record("expected cancel")
            return
        }
        let stop = try decodeTunnelCommand(envelope("stop", "{}"))
        guard case .stop = consume stop else {
            Issue.record("expected stop")
            return
        }
        let reconnect = try decodeTunnelCommand(envelope("reconnect", "{\"deadline\":\"17\"}"))
        guard case .reconnect(let deadline) = consume reconnect else {
            Issue.record("expected reconnect")
            return
        }
        #expect(deadline == 17)
        for body in ["{}", "{\"deadline\":17}", "{\"deadline\":\"017\"}", "{\"deadline\":\"-1\"}", "{\"deadline\":\"18446744073709551616\"}"] {
            #expect(throws: RunnerProtocolError.self) { _ = try decodeTunnelCommand(envelope("reconnect", body)) }
        }
    }

    @Test
    func openVPNStart() throws {
        let start = try OpenVPNStartCommand(
            server: VPNEndpoint(host: "vpn.example.com", port: 1_194), transport: .tcp,
            gatewayAddress: #require(IPAddressLiteral(rawValue: "192.0.2.10")),
            leaseID: #require(LeaseID(rawValue: "11111111-1111-4111-8111-111111111111")),
            attemptID: #require(AttemptID(rawValue: "22222222-2222-4222-8222-222222222222")),
            number: [UInt8](repeating: 0, count: 32),
            trustDigest: #require(OpenVPNTrustDigest(rawValue: "openvpn-trust-1:" + String(repeating: "0a", count: 32))))
        let good = [
            "attemptID": "\"22222222-2222-4222-8222-222222222222\"", "gatewayAddress": "\"192.0.2.10\"", "host": "\"vpn.example.com\"",
            "leaseID": "\"11111111-1111-4111-8111-111111111111\"", "number": "\"" + String(repeating: "A", count: 43) + "\"",
            "port": "1194", "transport": "\"tcp-client\"", "trustDigest": "\"openvpn-trust-1:" + String(repeating: "0a", count: 32) + "\"",
        ]
        func frame(_ members: [String: String]) -> String {
            envelope("openVPNStart", "{" + members.sorted { $0.key < $1.key }.map { "\"\($0.key)\":\($0.value)" }.joined(separator: ",") + "}")
        }
        #expect(text(try RunnerFrameCodec.encode(TunnelRunnerCommand.openVPNStart(start))) == frame(good))
        let command = try decodeTunnelCommand(frame(good))
        guard case .openVPNStart(let decoded) = consume command else {
            Issue.record("expected openVPNStart")
            return
        }
        #expect(decoded == start)

        let wrong: [(String, String)] = [
            ("attemptID", "\"x\""), ("gatewayAddress", "\"2001:db8::1\""), ("host", "\"a b\""), ("leaseID", "null"),
            ("number", "\"" + String(repeating: "A", count: 42) + "\""), ("port", "0"), ("port", "\"1194\""),
            ("transport", "\"tcp\""), ("trustDigest", "\"openvpn-trust-1:00\""), ("cookie", "\"x\""),
        ]
        for (key, value) in wrong {
            var members = good
            members[key] = value
            #expect(throws: RunnerProtocolError.invalidBody) { _ = try decodeTunnelCommand(frame(members)) }
        }
        for key in good.keys {
            var members = good
            members[key] = nil
            #expect(throws: RunnerProtocolError.invalidBody) { _ = try decodeTunnelCommand(frame(members)) }
        }
    }

    @Test
    func formWithSelectOptions() throws {
        let original = try form()
        let frame = try RunnerFrameCodec.encode(AuthRunnerEvent.form(original))
        #expect(text(frame) == envelope("form", """
        {"banner":null,"error":"Try \\"again\\"","fields":[{"kind":"password","label":"Code","name":"code","options":null},\
        {"kind":"select","label":"Realm","name":"realm","options":[{"index":0,"label":"A"},{"index":2,"label":"B"}]}],\
        "formID":"_challenge","message":"Enter code","promptID":3}
        """))
        let decoded = try decodeAuthEvent(frame)
        guard case .form(let decodedForm) = consume decoded else {
            Issue.record("expected form")
            return
        }
        #expect(decodedForm == original)
    }

    @Test
    func succeeded() throws {
        let success = try AuthSuccess(connectURL: url(), gatewayAddress: gateway(), matchedPin: pin(), cookie: SecretBytes(copying: cookie))
        let frame = try RunnerFrameCodec.encode(AuthRunnerEvent.succeeded(success))
        #expect(text(frame) == envelope("succeeded", """
        {"connectURL":"https://vpn.example.com/gw","cookie":["\(b64(cookie))"],"gatewayAddress":"203.0.113.1","matchedPin":"\(pinString)"}
        """))
        let decoded = try decodeAuthEvent(frame)
        guard case .succeeded(let result) = consume decoded else {
            Issue.record("expected succeeded")
            return
        }
        #expect(result.matchedPin.rawValue == pinString)
        #expect(bytes(result.takeCookie()) == cookie)
    }

    @Test(arguments: [false, true])
    func tunnelStartGoldenBytes(_ identity: Bool) throws {
        let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.tunnelStart(try tunnelStart(identity: identity)))
        let passphraseJSON = identity ? "[\"\(b64(passphrase))\"]" : "null"
        #expect(text(frame) == envelope("tunnelStart", """
        {"certificatePassphrase":\(passphraseJSON),"connectURL":"https://vpn.example.com/gw","cookie":["\(b64(cookie))"],\
        "gatewayAddress":"203.0.113.1","protocol":"\(identity ? "anyConnect" : "globalProtect")","serverPin":"\(pinString)"}
        """))
        let decoded = try decodeTunnelCommand(frame)
        guard case .tunnelStart(let start) = consume decoded else {
            Issue.record("expected tunnelStart")
            return
        }
        #expect(start.hasClientIdentity == identity)
        #expect(start.withCookieBytes { Array($0) } == cookie)
        #expect(start.withCertificatePassphraseBytes { Array($0) } == (identity ? passphrase : nil))
    }
}

/// The error a decode raises, or nil when it succeeds.
private func authRequestError(_ frame: String) -> RunnerProtocolError? {
    do {
        _ = try decodeAuthRequest(frame)
        return nil
    } catch let error as RunnerProtocolError {
        return error
    } catch {
        return .malformedFrame
    }
}

private func authEventError(_ frame: String) -> RunnerProtocolError? {
    do {
        _ = try decodeAuthEvent(frame)
        return nil
    } catch let error as RunnerProtocolError {
        return error
    } catch {
        return .malformedFrame
    }
}

private func tunnelCommandError(_ frame: String) -> RunnerProtocolError? {
    do {
        _ = try decodeTunnelCommand(frame)
        return nil
    } catch let error as RunnerProtocolError {
        return error
    } catch {
        return .malformedFrame
    }
}

private func tunnelEventError(_ frame: String) -> RunnerProtocolError? {
    do {
        _ = try over(frame) { try RunnerFrameCodec.decodeTunnelEvent($0) }
        return nil
    } catch let error as RunnerProtocolError {
        return error
    } catch {
        return .malformedFrame
    }
}

/// A valid tunnelStart body with `members` replaced (nil removes a key).
private func tunnelStartFrame(_ members: [String: String?] = [:]) -> String {
    var body: [String: String] = [
        "certificatePassphrase": "null",
        "connectURL": "\"https://vpn.example.com/gw\"",
        "cookie": "[\"\(b64(cookie))\"]",
        "gatewayAddress": "\"203.0.113.1\"",
        "protocol": "\"globalProtect\"",
        "serverPin": "\"\(pinString)\"",
    ]
    for (key, value) in members { body[key] = value }
    let text = "{" + body.sorted { $0.key < $1.key }.map { "\"\($0.key)\":\($0.value)" }.joined(separator: ",") + "}"
    return envelope("tunnelStart", text)
}

@Suite("Runner protocol: frame codec rejections")
struct RunnerFrameCodecRejectionTests {
    @Test
    func lengthAndEnvelopeErrors() {
        #expect(tunnelCommandError("") == .frameLengthInvalid)
        #expect(tunnelCommandError(envelope("stop", "{\"x\":\"" + String(repeating: "a", count: 16_384) + "\"}")) == .frameLengthInvalid)
        #expect(tunnelCommandError("{") == .malformedFrame)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":4}") == .malformedFrame)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":4,\"type\":\"stop\",\"x\":1}") == .malformedFrame)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":4,\"type\":7}") == .malformedFrame)
        // Version 1 carried a Boolean metadata overflow, version 2 no unused
        // names, version 3 no offers: refused, never read.
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":3,\"type\":\"stop\"}") == .unsupportedFrameVersion)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":2,\"type\":\"stop\"}") == .unsupportedFrameVersion)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":1,\"type\":\"stop\"}") == .unsupportedFrameVersion)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":5,\"type\":\"stop\"}") == .unsupportedFrameVersion)
        #expect(tunnelCommandError("{\"body\":{},\"frameVersion\":\"4\",\"type\":\"stop\"}") == .unsupportedFrameVersion)
        #expect(tunnelCommandError("{\"body\":[],\"frameVersion\":4,\"type\":\"stop\"}") == .invalidBody)
        #expect(tunnelCommandError(envelope("stop", "{\"x\":1}")) == .invalidBody)
        #expect(tunnelCommandError(String(repeating: "[", count: 9) + String(repeating: "]", count: 9)) == .limitExceeded)
        // Positive control.
        #expect(tunnelCommandError(envelope("stop", "{}")) == nil)
    }

    @Test
    func aTypeFromAnotherStreamIsUnknown() {
        #expect(tunnelCommandError(envelope("cancel", "{}")) == .unknownFrameType)
        #expect(tunnelEventError(envelope("stop", "{}")) == .unknownFrameType)
        #expect(authRequestError(envelope("stop", "{}")) == .unknownFrameType)
        #expect(authEventError(envelope("tlsConnected", "{}")) == .unknownFrameType)
        #expect(authEventError(envelope("bogus", "{}")) == .unknownFrameType)
    }

    @Test
    func bodyErrorsAreInvalidBody() throws {
        #expect(tunnelCommandError(tunnelStartFrame()) == nil)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": nil])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["extra": "1"])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "null"])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "\"\(b64(cookie))\""])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"\(b64(cookie))\",7]"])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["protocol": "\"openVPN\""])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["serverPin": "7"])) == .invalidBody)
        // A passphrase is anyConnect only.
        #expect(tunnelCommandError(tunnelStartFrame(["certificatePassphrase": "[\"AA\"]"])) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["certificatePassphrase": "[\"AA\"]", "protocol": "\"anyConnect\""])) == nil)
        // Structurally invalid metadata is a body error (engineCrashed at the helper).
        let badMTU = metadataJSON.replacingOccurrences(of: "\"mtu\":1400", with: "\"mtu\":100")
        #expect(tunnelEventError(envelope("up", "{\"metadata\":\(badMTU)}")) == .invalidBody)
        #expect(tunnelEventError(envelope("up", "{\"metadata\":\(metadataJSON)}")) == nil)
        // Overflow is a strictly sorted array of known kinds; the version 1
        // Boolean is refused rather than read as either value.
        for bad in ["false", "true", "[\"routePrefixes\",\"dnsServers\"]", "[\"dnsServers\",\"dnsServers\"]", "[\"other\"]", "[1]", "\"dnsServers\""] {
            let mutated = metadataJSON.replacingOccurrences(of: "\"overflow\":[]", with: "\"overflow\":\(bad)")
            #expect(tunnelEventError(envelope("metadata", "{\"metadata\":\(mutated)}")) == .invalidBody, "\(bad)")
        }
        // The sample without its offer, which a lost route may not stand beside.
        let noOffer = metadataJSON.replacingOccurrences(of: "\"byProtocol\"", with: "\"unclear\"")
        // Every kind round-trips by name, in token order.
        for (kind, token) in EngineNetworkOverflow.wireTokens {
            let sample = kind == .routePrefixes ? noOffer : metadataJSON
            let mutated = sample.replacingOccurrences(of: "\"overflow\":[]", with: "\"overflow\":[\"\(token)\"]")
            let frame = envelope("metadata", "{\"metadata\":\(mutated)}")
            var decoded: TunnelRunnerEvent?
            try over(frame) { decoded = try RunnerFrameCodec.decodeTunnelEvent($0) }
            guard case .metadata(let metadata)? = decoded else { Issue.record("expected metadata"); continue }
            #expect(metadata.overflow == kind)
            let encoded = try RunnerFrameCodec.encode(TunnelRunnerEvent.metadata(metadata))
            #expect(encoded.withUnsafeBytes { String(decoding: $0, as: UTF8.self) } == frame)
        }
        // Either kind of offer, for either family alone: fine by itself, refused
        // beside a lost route. IPv6 gets an address, without which its offer
        // would be refused anyway.
        let bothFamilies = noOffer
            .replacingOccurrences(of: "\"allTrafficIPv6\":\"none\"", with: "\"allTrafficIPv6\":\"unclear\"")
            .replacingOccurrences(of: "\"ipv6\":null", with: "\"ipv6\":{\"address\":\"2001:db8::2\",\"prefixLength\":64}")
        for family in ["allTrafficIPv4", "allTrafficIPv6"] {
            for offer in ["byProtocol", "explicit"] {
                let offered = bothFamilies.replacingOccurrences(of: "\"\(family)\":\"unclear\"", with: "\"\(family)\":\"\(offer)\"")
                #expect(offered != bothFamilies, "\(family)")
                #expect(tunnelEventError(envelope("metadata", "{\"metadata\":\(offered)}")) == nil, "\(family) \(offer)")
                let lost = offered.replacingOccurrences(of: "\"overflow\":[]", with: "\"overflow\":[\"routePrefixes\"]")
                #expect(tunnelEventError(envelope("metadata", "{\"metadata\":\(lost)}")) == .invalidBody, "\(family) \(offer)")
            }
        }
        let all = noOffer.replacingOccurrences(
            of: "\"overflow\":[]", with: "\"overflow\":[\"dnsServers\",\"routePrefixes\",\"searchDomains\",\"splitDNSDomains\"]")
        var decodedAll: TunnelRunnerEvent?
        try over(envelope("up", "{\"metadata\":\(all)}")) { decodedAll = try RunnerFrameCodec.decodeTunnelEvent($0) }
        guard case .up(let allKinds)? = decodedAll else { Issue.record("expected up"); return }
        #expect(allKinds.overflow == [.dnsServers, .routePrefixes, .searchDomains, .splitDNSDomains])
        #expect(tunnelEventError(envelope("exited", "{\"code\":\"bogus\"}")) == .invalidBody)
        #expect(tunnelEventError(envelope("diagnostic", "{\"line\":\"\"}")) == .invalidBody)
        #expect(authEventError(envelope("failed", "{\"code\":\"engineCrashed\"}")) == .invalidBody)
    }

    @Test
    func secretEncodingErrors() {
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"AB\"]"])) == .secretEncodingInvalid)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"A\\u0041\"]"])) == .secretEncodingInvalid)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[]"])) == .secretEncodingInvalid)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"AA\",\"AA\"]"])) == .secretEncodingInvalid)
        // 4,097 bytes: one full chunk plus 1,025 bytes.
        let full = String(repeating: "A", count: 4_096)
        let over = String(repeating: "A", count: 1_368)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"\(full)\",\"\(over)\"]"])) == .secretEncodingInvalid)
        let atCap = String(repeating: "A", count: 1_366)
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": "[\"\(full)\",\"\(atCap)\"]"])) == nil)
    }

    /// A16 item 22: each answer's text comes back with its own bytes, whatever
    /// the lengths before it in the shared builder.
    @Test
    func distinctAnswerTextsKeepTheirOwnBytes() throws {
        let texts: [(String, [UInt8])] = [
            ("f1", Array("first-answer".utf8)),
            ("f2", Array("2".utf8)),
            ("f3", [UInt8](repeating: UInt8(ascii: "z"), count: 1_024)),
            ("f4", Array("fourth".utf8)),
        ]
        var response = ChallengeResponse(promptID: try prompt(5))
        for (name, text) in texts {
            try response.setText(SecretBytes(copying: text), for: field(name))
        }
        try response.setSelection(7, for: field("f5"))
        let frame = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(response))
        let decoded = try decodeAuthRequest(frame)
        guard case .formResponse(let answers) = consume decoded else {
            Issue.record("expected formResponse")
            return
        }
        for (name, text) in texts {
            #expect(answers.withText(for: try field(name)) { Array($0) } == text, "\(name)")
        }
        #expect(answers.selection(for: try field("f5")) == 7)
    }

    /// A11 item 11 (T3): a secret key on a frame type that carries none.
    @Test
    func secretKeysOnTypesThatCarryNoneAreInvalidBody() {
        #expect(authEventError(envelope("diagnostic", "{\"cookie\":[\"AA\"],\"line\":\"x\"}")) == .invalidBody)
        #expect(authEventError(envelope("failed", "{\"code\":\"cancelled\",\"loginPassword\":null}")) == .invalidBody)
        #expect(authEventError(envelope("succeeded", """
        {"connectURL":"https://vpn.example.com/gw","cookie":["\(b64(cookie))"],"gatewayAddress":"203.0.113.1",\
        "loginPassword":["AA"],"matchedPin":"\(pinString)"}
        """)) == .invalidBody)
        #expect(authRequestError(envelope("cancel", "{\"certificatePassphrase\":null}")) == .invalidBody)
        #expect(authRequestError(envelope("formResponse", "{\"answers\":[],\"cookie\":[\"AA\"],\"promptID\":1}")) == .invalidBody)
        #expect(tunnelCommandError(envelope("stop", "{\"cookie\":[\"AA\"]}")) == .invalidBody)
        #expect(tunnelEventError(envelope("exited", "{\"code\":\"engineExited\",\"loginPassword\":[\"AA\"]}")) == .invalidBody)
        #expect(tunnelCommandError(tunnelStartFrame(["loginPassword": "[\"AA\"]"])) == .invalidBody)
    }

    /// A11 item 11 (T10): an escaped chunk after a valid one poisons every
    /// runner secret path.
    @Test
    func anEscapedLaterChunkPoisonsEverySecretPath() throws {
        let poisoned = "[\"AA\",\"\\u0041A\"]"
        #expect(tunnelCommandError(tunnelStartFrame(["cookie": poisoned])) == .secretEncodingInvalid)
        #expect(tunnelCommandError(tunnelStartFrame(["certificatePassphrase": poisoned, "protocol": "\"anyConnect\""])) == .secretEncodingInvalid)
        let start = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(try authStart(identity: false)))
        let startText = text(start).replacingOccurrences(of: "\"loginPassword\":[\"\(b64(password))\"]", with: "\"loginPassword\":\(poisoned)")
        #expect(startText != text(start))
        #expect(authRequestError(startText) == .secretEncodingInvalid)
        let answer = envelope("formResponse", "{\"answers\":[{\"field\":\"code\",\"selection\":null,\"text\":\(poisoned)}],\"promptID\":3}")
        #expect(authRequestError(answer) == .secretEncodingInvalid)
    }

    /// A11 items 10 and 11 (T8): a username or endpoint host is accepted only
    /// in its stored spelling, so each value has one encoding.
    @Test
    func onlyCanonicalSpellingsDecode() throws {
        let start = text(try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(try authStart(identity: false))))
        #expect(authRequestError(start) == nil)
        let nfd = start.replacingOccurrences(of: "\"username\":\"user@example.com\"", with: "\"username\":\"cafe\u{301}\"")
        #expect(nfd != start)
        #expect(authRequestError(nfd) == .invalidBody)
        let nfc = start.replacingOccurrences(of: "\"username\":\"user@example.com\"", with: "\"username\":\"caf\u{E9}\"")
        #expect(authRequestError(nfc) == nil)
        let trailingDot = start.replacingOccurrences(of: "\"host\":\"vpn.example.com\"", with: "\"host\":\"vpn.example.com.\"")
        #expect(trailingDot != start)
        #expect(authRequestError(trailingDot) == .invalidBody)
    }

    @Test
    func formResponseAnswerRules() {
        func frame(_ answers: String) -> String { envelope("formResponse", "{\"answers\":[\(answers)],\"promptID\":3}") }
        let text = "[\"\(b64(answerText))\"]"
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":null,\"text\":\(text)}")) == nil)
        #expect(authRequestError(frame("")) == nil)
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":1,\"text\":\(text)}")) == .invalidBody)
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":null,\"text\":null}")) == .invalidBody)
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":64,\"text\":null}")) == .invalidBody)
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":null}")) == .invalidBody)
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":1,\"text\":null},{\"field\":\"code\",\"selection\":2,\"text\":null}")) == .invalidBody)
        let seventeen = (0..<17).map { "{\"field\":\"f\($0)\",\"selection\":1,\"text\":null}" }.joined(separator: ",")
        #expect(authRequestError(frame(seventeen)) == .invalidBody)
        // A 1,025-byte answer is over its cap.
        #expect(authRequestError(frame("{\"field\":\"code\",\"selection\":null,\"text\":[\"\(String(repeating: "A", count: 1_367))\"]}")) == .secretEncodingInvalid)
        #expect(authRequestError(envelope("formResponse", "{\"answers\":[],\"promptID\":0}")) == .invalidBody)
        // `answers` as an object: its members are skipped as secrets, then refused.
        #expect(authRequestError(envelope("formResponse", "{\"answers\":{\"text\":\(text)},\"promptID\":3}")) == .invalidBody)
    }

    @Test
    func aFormAboveTheNodeCapIsLimitExceeded() {
        // 16 select fields of 8 options: 3 + 1 + 5 + 1 + 16 * 5 + 16 * 8 * 3 = 474 nodes fits.
        func options(_ count: Int) -> String {
            (0..<count).map { "{\"index\":\($0),\"label\":\"o\"}" }.joined(separator: ",")
        }
        func formFrame(fields: Int, optionsPerField: Int) -> String {
            let list = (0..<fields).map { "{\"kind\":\"select\",\"label\":\"l\",\"name\":\"f\($0)\",\"options\":[\(options(optionsPerField))]}" }
            return envelope("form", "{\"banner\":null,\"error\":null,\"fields\":[\(list.joined(separator: ","))],\"formID\":\"f\",\"message\":null,\"promptID\":1}")
        }
        #expect(authEventError(formFrame(fields: 16, optionsPerField: 8)) == nil)
        // 12 more option nodes than the cap allows in total.
        #expect(authEventError(formFrame(fields: 16, optionsPerField: 9)) == .limitExceeded)
    }
}

@Suite("Runner protocol: maximal frames per stream")
struct RunnerFrameMaximalTests {
    @Test
    func maximalMetadataFitsTheTunnelToHelperCap() throws {
        let v4 = try (0..<64).map { try #require(IPPrefix(rawValue: "255.255.\($0).255/32")) }
        let v6 = try (0..<64).map { try #require(IPPrefix(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:\(String($0 + 0xff00, radix: 16))/128")) }
        let label = String(repeating: "a", count: 63)
        let longDomain = "\(label).\(label).\(label).\(String(repeating: "b", count: 61))"
        #expect(longDomain.utf8.count == 253)
        let domains = try (0..<32).map { index in
            try #require(DNSDomain(rawValue: String(longDomain.dropLast(2)) + String(format: "%02d", index)))
        }
        let record = try EngineNetworkMetadata(
            ipv4: IPv4Assignment(address: #require(IPAddressLiteral(rawValue: "198.51.100.100")), netmask: #require(IPAddressLiteral(rawValue: "255.255.255.255"))),
            ipv6: IPv6Assignment(address: #require(IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe")), prefixLength: 128),
            mtu: 9_000,
            dnsServers: try ["2001:db8:ffff:ffff:ffff:ffff:ffff:fff1", "2001:db8:ffff:ffff:ffff:ffff:ffff:fff2", "2001:db8:ffff:ffff:ffff:ffff:ffff:fff3"].map {
                try #require(IPAddressLiteral(rawValue: $0))
            },
            defaultDomain: #require(DNSDomain(rawValue: longDomain)),
            splitDNSDomains: domains,
            ipv4SplitInclude: v4,
            ipv4SplitExclude: v4,
            ipv6SplitInclude: v6,
            ipv6SplitExclude: v6,
            gatewayAddress: #require(IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")),
            overflow: [.dnsServers, .routePrefixes, .searchDomains, .splitDNSDomains],
            // 32 bytes each: every name and every byte that the list may have.
            unusedSearchDomains: (0..<32).map { try #require(DNSDomain(rawValue: String(format: "s%02d", $0) + String(repeating: "c", count: 24) + ".test")) },
            moreUnusedSearchDomains: true
        )
        let frame = try RunnerFrameCodec.encode(TunnelRunnerEvent.metadata(record))
        #expect(frame.count <= RunnerStream.tunnelToHelper.maximumFrameBytes)
        #expect(try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) } == .metadata(record))
    }

    @Test
    func maximalTunnelStartFitsTheHelperToTunnelCap() throws {
        let command = try TunnelStartCommand(
            engineProtocol: .anyConnect,
            connectURL: #require(EngineConnectURL(rawValue: "https://vpn.example.com/" + String(repeating: "p", count: 2_048 - 24))),
            gatewayAddress: #require(IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")),
            serverPin: pin(),
            cookie: SecretBytes(copying: [UInt8](repeating: 0x63, count: 4_096)),
            certificatePassphrase: SecretBytes(copying: [UInt8](repeating: 0x70, count: 1_024))
        )
        let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.tunnelStart(command))
        #expect(frame.count <= RunnerStream.helperToTunnel.maximumFrameBytes)
        let decoded = try decodeTunnelCommand(frame)
        guard case .tunnelStart(let start) = consume decoded else {
            Issue.record("expected tunnelStart")
            return
        }
        #expect(start.withCookieBytes { $0.count } == 4_096)
    }

    @Test
    func maximalAuthStartAndFormResponseFitTheAppToAuthCap() throws {
        let hosts = try (0..<16).map { index in
            try VPNEndpoint(host: String(repeating: "h", count: 60) + ".\(String(repeating: "i", count: 60)).\(String(repeating: "j", count: 60)).example\(index).com", port: 65_535)
        }
        let start = try AuthStartRequest(
            engineProtocol: .anyConnect, gpEntry: nil,
            authGroup: #require(OpenConnectAuthGroup(rawValue: String(repeating: "g", count: 64))),
            username: #require(VPNUsername(rawValue: String(repeating: "u", count: 128))),
            endpoints: hosts,
            serverPins: [pin()],
            clientCertificatePath: #require(RunnerFilePath(rawValue: "/" + String(repeating: "p", count: 1_023))),
            loginPassword: SecretBytes(copying: [UInt8](repeating: 0x70, count: 4_096)),
            certificatePassphrase: SecretBytes(copying: [UInt8](repeating: 0x71, count: 1_024))
        )
        let startFrame = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(start))
        #expect(startFrame.count <= RunnerStream.appToAuth.maximumFrameBytes)

        var answers = ChallengeResponse(promptID: try prompt(1))
        for index in 0..<16 {
            try answers.setText(SecretBytes(copying: [UInt8](repeating: 0x41, count: 1_024)), for: field(String(repeating: "n", count: 62) + String(format: "%02d", index)))
        }
        let responseFrame = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(answers))
        #expect(responseFrame.count <= RunnerStream.appToAuth.maximumFrameBytes)
        let decoded = try decodeAuthRequest(responseFrame)
        guard case .formResponse(let decodedAnswers) = consume decoded else {
            Issue.record("expected formResponse")
            return
        }
        #expect(decodedAnswers.answeredFields.count == 16)
    }

    @Test
    func aLargeUnescapedFormFitsAndAnOversizedOneIsRefused() throws {
        func bigForm(label: String) throws -> GatewayAuthForm {
            let fields = try (0..<16).map { index in
                try GatewayAuthForm.Field(
                    name: field("field\(index)"),
                    label: String(repeating: label, count: 256 / label.utf8.count),
                    kind: .select(try (0..<8).map { try GatewayAuthForm.Option(index: UInt8($0), label: String(repeating: label, count: 128 / label.utf8.count)) })
                )
            }
            let text = String(repeating: label, count: 1_024 / label.utf8.count)
            return try GatewayAuthForm(
                promptID: prompt(1), formID: #require(GatewayFormID(rawValue: "form")),
                message: text, banner: text, errorText: text, fields: fields
            )
        }
        let plain = try RunnerFrameCodec.encode(AuthRunnerEvent.form(try bigForm(label: "a")))
        #expect(plain.count <= RunnerStream.authToApp.maximumFrameBytes)
        // Control characters escape to six bytes each, past the stream cap.
        #expect(throws: RunnerProtocolError.limitExceeded) {
            _ = try RunnerFrameCodec.encode(AuthRunnerEvent.form(try bigForm(label: "\u{01}")))
        }
    }
}

@Suite("Runner protocol: no String for any secret")
struct RunnerFrameSecretParseTests {
    private func strings(_ frame: borrowing SecretBytes, stream: RunnerStream, types: Set<String>) throws -> Int {
        try frame.withUnsafeBytes { try RunnerEnvelope.decode($0, stream: stream, types: types).materializedStrings }
    }

    /// A11 item 11 (T22): the members of an `answers` object are skipped as
    /// secrets; only its keys become Strings.
    @Test
    func answersObjectMembersNeverBecomeStrings() throws {
        let frame = Array(envelope("formResponse", "{\"answers\":{\"a\":\"sentinel\",\"b\":[\"x\"]},\"promptID\":3}").utf8)
        // 3 envelope keys, type, frameVersion, 2 body keys, promptID, and the keys "a" and "b".
        let count = try frame.withUnsafeBytes {
            try RunnerEnvelope.decode($0, stream: .appToAuth, types: ["formResponse"]).materializedStrings
        }
        #expect(count == 10)
    }

    @Test
    func secretChunksNeverBecomeStrings() throws {
        let tunnelTypes: Set<String> = ["tunnelStart", "stop"]
        // 3 envelope keys, type, frameVersion, 6 body keys and 4 plain values.
        let small = try RunnerFrameCodec.encode(TunnelRunnerCommand.tunnelStart(try tunnelStart(identity: true)))
        #expect(try strings(small, stream: .helperToTunnel, types: tunnelTypes) == 15)
        let twoChunks = try RunnerFrameCodec.encode(
            TunnelRunnerCommand.tunnelStart(try tunnelStart(identity: false, cookie: [UInt8](repeating: 0x63, count: 4_096)))
        )
        #expect(try strings(twoChunks, stream: .helperToTunnel, types: tunnelTypes) == 15)

        let authTypes: Set<String> = ["authStart", "formResponse", "cancel"]
        let oneChunk = try RunnerFrameCodec.encode(AuthRunnerRequest.authStart(try authStart(identity: true)))
        let twoChunkPassword = try RunnerFrameCodec.encode(
            AuthRunnerRequest.authStart(try authStart(identity: true, password: [UInt8](repeating: 0x70, count: 4_096)))
        )
        #expect(try strings(oneChunk, stream: .appToAuth, types: authTypes) == strings(twoChunkPassword, stream: .appToAuth, types: authTypes))

        // formResponse: 3 envelope keys, type, frameVersion, 2 body keys, promptID,
        // and per answer 3 keys, the field name and (for a selection) its number.
        let answers = try RunnerFrameCodec.encode(AuthRunnerRequest.formResponse(try response()))
        #expect(try strings(answers, stream: .appToAuth, types: authTypes) == 8 + 4 + 5)
    }
}

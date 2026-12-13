import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// PRD #19: `zeovpn profile show`'s wire form, parsing, output and exit
/// statuses.
@Suite("Control and CLI: profile show", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlShowProfileTests {
    static let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    static let settings = ControlProfileSettings(
        id: "p-1", name: "Profile A", engineProtocol: "anyConnect", authGroup: "Staff", username: "user",
        endpoints: [.init(host: "vpn.example.com", port: "443"), .init(host: "2001:db8::1", port: "8443")],
        serverPins: [pin]
    )

    static func isMalformed(_ text: String) -> Bool {
        do {
            _ = try ControlCodec.decodeRequest(Data(text.utf8))
            return false
        } catch {
            return (error as? ControlDecodeError) == .malformed
        }
    }

    // MARK: Codec

    @Test("the request is the envelope and one selector, is not a stream, and round trips with its answer")
    func roundTrips() throws {
        let request = ControlRequest(operation: .showProfile, profile: "Profile A")
        #expect(!request.isStream)
        let body = try ControlCodec.encode(request)
        #expect(String(decoding: body, as: UTF8.self) == "{\"operation\":\"showProfile\",\"profile\":\"Profile A\",\"version\":1}")
        #expect(try ControlCodec.decodeRequest(body) == request)
        let unconfigured = ControlProfileSettings(id: "p-2", name: "Profile B", engineProtocol: nil, endpoints: [], serverPins: [])
        for response: ControlResponse in [.profileSettings(Self.settings), .profileSettings(unconfigured)] {
            #expect(try ControlCodec.decodeResponse(ControlCodec.encode(response)) == response)
        }
    }

    @Test("the answer carries only profile add's fields and the ID", arguments: [true, false])
    func onlyNonSecretKeys(_ full: Bool) throws {
        let settings = full ? Self.settings : ControlProfileSettings(id: "p", name: "n", engineProtocol: nil, endpoints: [], serverPins: [])
        let body = try ControlCodec.encode(ControlResponse.profileSettings(settings))
        let object = try #require(try JSONSerialization.jsonObject(with: body) as? [String: Any])
        let fields = try #require(object["settings"] as? [String: Any])
        let allowed: Set<String> = ["id", "name", "engineProtocol", "gpEntry", "authGroup", "username", "endpoints", "serverPins"]
        #expect(Set(fields.keys).isSubset(of: allowed))
        #expect(Set(object.keys) == ["version", "kind", "settings"])
    }

    @Test("a request without exactly one string selector, or with any other key, is malformed", arguments: [
        "{\"version\":1,\"operation\":\"showProfile\"}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":\"\"}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":7}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":null}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":\"A\",\"follow\":true}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":\"A\",\"secrets\":true}",
        "{\"version\":1,\"operation\":\"showProfile\",\"profile\":\"A\",\"profile\":\"B\"}",
    ])
    func strictEnvelope(_ text: String) {
        #expect(Self.isMalformed(text))
    }

    @Test("a selector over the bound is malformed")
    func selectorBound() {
        let long = String(repeating: "a", count: ControlContract.maximumSelectorBytes + 1)
        #expect(Self.isMalformed("{\"version\":1,\"operation\":\"showProfile\",\"profile\":\"\(long)\"}"))
    }

    // MARK: CLI

    @Test("profile show parses", arguments: [
        (["profile", "show", "Profile A"], CLICommand.profileShow(profile: "Profile A", json: false)),
        (["profile", "show", "--json", "Profile A"], .profileShow(profile: "Profile A", json: true)),
        (["profile", "show", "--", "-dash"], .profileShow(profile: "-dash", json: false)),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("profile show misuse is refused", arguments: [
        ["profile", "show"], ["profile", "show", "A", "B"], ["profile", "show", "--secrets", "A"], ["profile", "show", ""],
        ["profile", "show", String(repeating: "a", count: 257)], ["profile"], ["profile", "remove", "A"],
    ])
    func misuse(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("expected a usage error for \(arguments)")
            return
        }
    }

    @Test("text output names each field as profile add's options do")
    func text() {
        let output = ShowOutput()
        #expect(CLIRunner.run(["profile", "show", "Profile A"], transport: ShowTransport(Self.settings), output: output) == .success)
        #expect(output.outText == """
        Profile A
          id: p-1
          protocol: anyconnect
          group: Staff
          username: user
          endpoint: vpn.example.com:443
          endpoint: [2001:db8::1]:8443
          pin: \(Self.pin)

        """)
        #expect(output.errText.isEmpty)
    }

    @Test("--json prints the settings object with sorted keys")
    func json() throws {
        let output = ShowOutput()
        #expect(CLIRunner.run(["profile", "show", "--json", "p-1"], transport: ShowTransport(Self.settings), output: output) == .success)
        let decoded = try JSONDecoder().decode(ControlProfileSettings.self, from: Data(output.outText.utf8))
        #expect(decoded == Self.settings)
        #expect(output.outText.hasPrefix("{\n  \"authGroup\" : \"Staff\",\n  \"endpoints\" : ["))
    }

    @Test("an unknown or ambiguous profile exits 65; other failures keep their status", arguments: [
        (ControlClientError.refused(ControlError(.unknownProfile)), CLIExit.unknownProfile),
        (.refused(ControlError(.ambiguousProfile, candidates: ["p-1", "p-2"])), .unknownProfile),
        (.appNotRunning, .appNotRunning),
        (.posix(5), .osError),
        (.timedOut, .tryAgain),
        (.refused(ControlError(.notReady)), .tryAgain),
        (.protocolFailure, .protocolFailure),
        (.untrustedEndpoint, .untrustedEndpoint),
    ])
    func failures(_ error: ControlClientError, _ expected: CLIExit) {
        let output = ShowOutput()
        #expect(CLIRunner.run(["profile", "show", "A"], transport: ShowTransport(error: error), output: output) == expected)
        #expect(output.outText.isEmpty)
        #expect(output.errText == "zeovpn: " + CLIRunner.describe(error).1 + "\n")
    }

    @Test("an app from before profile show existed is named as a different version")
    func olderApp() {
        let output = ShowOutput()
        let transport = ShowTransport(error: .versionMismatch)
        #expect(CLIRunner.run(["profile", "show", "A"], transport: transport, output: output) == .protocolFailure)
        #expect(output.errText.contains("cannot show profiles; it is a different version"))
    }

    @Test("over the socket: an app from before profile show existed is named as a different version")
    func olderAppOverTheSocket() throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.unknownOperation)) })
        let output = ShowOutput()
        #expect(CLIRunner.run(["profile", "show", "A"], transport: running.client, output: output) == .protocolFailure)
        #expect(output.outText.isEmpty)
        #expect(output.errText == "zeovpn: the running app cannot show profiles; it is a different version. Use the tool inside the running app.\n")
    }

    @Test("text output cleans terminal controls from every value")
    func cleansControls() {
        let hostile = ControlProfileSettings(
            id: "p\u{1B}[2J", name: "N\u{7}", engineProtocol: "anyConnect", username: "u\u{9B}",
            endpoints: [.init(host: "h\u{1B}", port: "1")], serverPins: ["p\u{2028}"]
        )
        let text = CLIRender.text(hostile)
        #expect(!text.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x07 || $0.value == 0x9B || $0.value == 0x2028 })
    }
}

private final class ShowOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

private final class ShowTransport: ControlTransport, @unchecked Sendable {
    let settings: ControlProfileSettings?
    let error: ControlClientError?
    var asked: [String] = []

    init(_ settings: ControlProfileSettings) {
        self.settings = settings
        error = nil
    }

    init(error: ControlClientError) {
        settings = nil
        self.error = error
    }

    func status() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func freshStatus() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func logs(profile: String?) throws(ControlClientError) -> ControlLogs { throw .protocolFailure }
    func followLogs(
        profile: String?, initial: (ControlLogs) -> Void, event: (ControlLogEvent) -> Void
    ) throws(ControlClientError) { throw .protocolFailure }
    func action(
        _ operation: ControlRequest.Operation, profile: String, progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult { throw .protocolFailure }
    func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated { throw .protocolFailure }
    func helper(
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? { throw .protocolFailure }
    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings {
        asked.append(selector)
        if let error { throw error }
        guard let settings else { throw .protocolFailure }
        return settings
    }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

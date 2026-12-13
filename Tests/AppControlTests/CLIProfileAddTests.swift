import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

private final class AddOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

/// Answers a create from a fixed value or error, and records what it sent.
private final class AddTransport: ControlTransport, @unchecked Sendable {
    var answer: ControlProfileCreated
    var error: ControlClientError?
    var sent: [ControlProfileSpec] = []

    init(answer: ControlProfileCreated = ControlProfileCreated(id: "p-9", name: "Profile C", nameShared: false), error: ControlClientError? = nil) {
        self.answer = answer
        self.error = error
    }

    func status() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func freshStatus() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func logs(profile: String?) throws(ControlClientError) -> ControlLogs { throw .protocolFailure }
    func followLogs(profile: String?, initial: (ControlLogs) -> Void, event: (ControlLogEvent) -> Void) throws(ControlClientError) {
        throw .protocolFailure
    }
    func action(
        _ operation: ControlRequest.Operation, profile: String, progress: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult { throw .protocolFailure }

    func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated {
        sent.append(spec)
        if let error { throw error }
        return answer
    }
    func helper(
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? { throw .protocolFailure }

    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

private func run(_ arguments: [String], _ transport: AddTransport) -> (CLIExit, AddOutput) {
    let output = AddOutput()
    return (CLIRunner.run(arguments, transport: transport, output: output), output)
}

private let pin = "pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
private let base = ["profile", "add", "--protocol", "globalprotect", "--gp-entry", "gateway", "--endpoint", "192.0.2.1:443", "--pin", pin]

@Suite("CLI: profile add", .timeLimit(.minutes(1)))
struct CLIProfileAddTests {
    @Test("flags parse into the spec as typed")
    func parses() throws {
        let command = try CLIParser.parse([
            "profile", "add", "--protocol", "anyconnect", "--group", "Staff", "--username", "test",
            "--endpoint", "vpn.example.com", "--endpoint", "[2001:db8::1]:8443", "--endpoint", "2001:db8::2",
            "--pin", pin, "--json", "--", "-Profile",
        ]).get()
        #expect(command == .profileAdd(spec: ControlProfileSpec(
            name: "-Profile", engineProtocol: "anyConnect", authGroup: "Staff", username: "test",
            endpoints: [
                .init(host: "vpn.example.com", port: "443"),
                .init(host: "2001:db8::1", port: "8443"),
                .init(host: "2001:db8::2", port: "443"),
            ],
            serverPins: [pin]
        ), json: true))
    }

    static let misuse: [[String]] = {
        let pins: [String] = Array(repeating: ["--pin", "p"], count: ControlContract.maximumSpecPins + 1).flatMap { $0 }
        let wide: String = String(repeating: "h", count: 1024) + ":" + String(repeating: "1", count: 1024)
        let endpoints: [String] = Array(repeating: ["--endpoint", wide], count: 32).flatMap { $0 }
        let longName: String = String(repeating: "n", count: ControlContract.maximumSpecFieldBytes + 1)
        return [
            ["profile"],
            ["profile", "remove", "A"],
            ["profile", "add", "A"],
            ["profile", "add", "--protocol", "openvpn", "A"],
            ["profile", "add", "--protocol"],
            ["profile", "add", "--protocol", "anyconnect", "A", "B"],
            ["profile", "add", "--protocol", "anyconnect", "--password", "x", "A"],
            ["profile", "add", "--protocol", "anyconnect", longName],
            ["profile", "add", "--protocol", "anyconnect"] + pins + ["A"],
            ["profile", "add", "--protocol", "anyconnect"] + endpoints + [String(repeating: "n", count: 1024)],
        ]
    }()

    @Test("misuse is a usage error with nothing sent", arguments: misuse)
    func usage(_ arguments: [String]) {
        let transport = AddTransport()
        let (exit, output) = run(arguments, transport)
        #expect(exit == .usage)
        #expect(transport.sent.isEmpty)
        #expect(output.outText.isEmpty)
    }

    @Test("a mistyped option carrying a value is never echoed and nothing is sent", arguments: [
        "--password=hunter2-sentinel", "-phunter2-sentinel", "--passphrase=hunter2-sentinel",
    ])
    func unknownOptionNotEchoed(_ option: String) {
        let transport = AddTransport()
        let (exit, output) = run(base + [option, "Profile C"], transport)
        #expect(exit == .usage)
        #expect(transport.sent.isEmpty)
        #expect(!output.errText.contains("hunter2-sentinel"))
        #expect(!output.outText.contains("hunter2-sentinel"))
    }

    @Test("an option with its value missing never swallows the next option", arguments: [
        ["--username", "--json"],
        ["--username", "--password=hunter2-sentinel"],
        ["--group", "-phunter2-sentinel"],
        ["--endpoint", "--pin"],
    ])
    func missingValue(_ options: [String]) {
        let transport = AddTransport()
        let (exit, output) = run(base + options + ["Profile C"], transport)
        #expect(exit == .usage)
        #expect(transport.sent.isEmpty)
        #expect(!output.errText.contains("hunter2-sentinel"))
        #expect(output.outText.isEmpty)
    }

    @Test("success prints the name and ID; --json prints the created object")
    func success() {
        let (exit, output) = run(base + ["Profile C"], AddTransport())
        #expect(exit == .success)
        #expect(output.outText == "Profile C: created\n  id: p-9\n")
        #expect(output.errText.isEmpty)
        let (jsonExit, json) = run(base + ["--json", "Profile C"], AddTransport())
        #expect(jsonExit == .success)
        #expect(json.outText == "{\n  \"id\" : \"p-9\",\n  \"name\" : \"Profile C\",\n  \"nameShared\" : false\n}\n")
    }

    @Test("a shared name warns on stderr with the ID")
    func sharedName() {
        let (exit, output) = run(base + ["Profile C"], AddTransport(answer: ControlProfileCreated(id: "p-9", name: "Profile C", nameShared: true)))
        #expect(exit == .success)
        #expect(output.errText == "zeovpn: another profile is also named Profile C; select this one by its ID, p-9.\n")
    }

    @Test("field errors exit 65 in the editor's wording; --json prints one refusal object")
    func fieldErrors() {
        let refusal = ControlError(.invalidProfile, fieldErrors: [
            ControlFieldError(field: "port", index: 0, message: "Enter a port from 1 to 65535."),
            ControlFieldError(field: "serverPin", index: 1, message: "This pin repeats an earlier one."),
        ])
        let (exit, output) = run(base + ["Profile C"], AddTransport(error: .refused(refusal)))
        #expect(exit == .unknownProfile)
        #expect(exit.rawValue == 65)
        #expect(output.errText == """
        zeovpn: the profile was not created:
          endpoint 1 port: Enter a port from 1 to 65535.
          pin 2: This pin repeats an earlier one.

        """)
        let (jsonExit, json) = run(base + ["--json", "Profile C"], AddTransport(error: .refused(refusal)))
        #expect(jsonExit == .unknownProfile)
        let decoded = try? JSONDecoder().decode(ControlError.self, from: Data(json.outText.utf8))
        #expect(decoded == refusal)
    }

    static let older: String = "zeovpn: the running app cannot create profiles; it is a different version. Use the tool inside the running app.\n"
    static let retry: String = CLIRunner.checkBeforeRetry + "\n"
    static let failureCases: [(ControlClientError, CLIExit, String)] = [
        (ControlClientError.refused(ControlError(.profileCreationRefused, message: "Profile storage is unavailable.")), CLIExit.actionRefused,
         "zeovpn: the app will not create a profile now: Profile storage is unavailable.\n"),
        (.refused(ControlError(.profileSaveFailed, message: "The profiles could not be saved.")), .saveFailed,
         "zeovpn: the app could not save the profile: The profiles could not be saved." + retry),
        (.timedOut, .tryAgain, "zeovpn: the app did not answer in time." + retry),
        (.posix(54), .osError, "zeovpn: a system call failed (errno 54)." + retry),
        (.protocolFailure, .protocolFailure, "zeovpn: the app's answer could not be read." + retry),
        (.refused(ControlError(.requestTooLarge)), .protocolFailure,
         older),
        (.versionMismatch, .protocolFailure,
         older),
        (.appNotRunning, .appNotRunning, "zeovpn: Zeo VPN Bar is not running. Start the app and try again.\n"),
        (.refused(ControlError(.notReady)), .tryAgain, "zeovpn: the app is still loading its profiles. Try again.\n"),
    ]

    @Test("refusals, save failures, timeouts and an older app map to their exits and messages", arguments: failureCases)
    func failures(_ error: ControlClientError, _ exit: CLIExit, _ message: String) {
        let (got, output) = run(base + ["Profile C"], AddTransport(error: error))
        #expect(got == exit)
        #expect(output.errText == message)
        #expect(output.outText.isEmpty)
        #expect(CLIExit.saveFailed.rawValue == 73)
    }
}

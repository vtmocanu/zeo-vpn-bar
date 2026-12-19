import AppControl
import Darwin
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// PRD #19 M2: the quit operation's wire form, `zeovpn quit` parsing, output
/// and exit statuses, and the process-exit watch it waits on.
@Suite("Control and CLI: quit", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlQuitTests {
    static func isMalformed(_ text: String) -> Bool {
        do {
            _ = try ControlCodec.decodeRequest(Data(text.utf8))
            return false
        } catch {
            return (error as? ControlDecodeError) == .malformed
        }
    }

    // MARK: Codec

    @Test("the quit request is the bare envelope, is not a stream, and round trips with its answer")
    func roundTrips() throws {
        let request = ControlRequest(operation: .quit)
        #expect(!request.isStream)
        let body = try ControlCodec.encode(request)
        #expect(String(decoding: body, as: UTF8.self) == "{\"operation\":\"quit\",\"version\":1}")
        #expect(try ControlCodec.decodeRequest(body) == request)
        let answer = try ControlCodec.encode(ControlResponse.quitAccepted)
        #expect(String(decoding: answer, as: UTF8.self) == "{\"kind\":\"quitAccepted\",\"version\":1}")
        #expect(try ControlCodec.decodeResponse(answer) == .quitAccepted)
    }

    @Test("a quit request with any extra or duplicate key is malformed", arguments: [
        "{\"version\":1,\"operation\":\"quit\",\"profile\":\"Profile A\"}",
        "{\"version\":1,\"operation\":\"quit\",\"follow\":true}",
        "{\"version\":1,\"operation\":\"quit\",\"force\":true}",
        "{\"version\":1,\"operation\":\"quit\",\"operation\":\"quit\"}",
        "{\"version\":1,\"operation\":\"quit\",\"timeout\":30}",
    ])
    func strictEnvelope(_ text: String) {
        #expect(Self.isMalformed(text))
    }

    // MARK: CLI

    @Test("quit parses its options", arguments: [
        (["quit"], CLICommand.quit(json: false, timeoutSeconds: 30)),
        (["quit", "--json"], .quit(json: true, timeoutSeconds: 30)),
        (["quit", "--timeout", "1"], .quit(json: false, timeoutSeconds: 1)),
        (["quit", "--timeout", "300", "--json"], .quit(json: true, timeoutSeconds: 300)),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("quit misuse is refused", arguments: [
        ["quit", "--timeout"], ["quit", "--timeout", "0"], ["quit", "--timeout", "301"],
        ["quit", "--timeout", "abc"], ["quit", "extra"], ["quit", "--force"],
    ])
    func misuse(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("expected a usage error for \(arguments)")
            return
        }
    }

    @Test("quit exits 0 once the app is gone, with one line or one JSON object")
    func quitOutput() throws {
        let transport = QuitTransport()
        let text = QuitOutput()
        #expect(CLIRunner.run(["quit"], transport: transport, output: text) == .success)
        #expect(text.outText == "Zeo VPN Bar: quit\n")
        #expect(text.errText.isEmpty)

        let json = QuitOutput()
        #expect(CLIRunner.run(["quit", "--json"], transport: transport, output: json) == .success)
        #expect(json.outText == "{\n  \"outcome\" : \"quit\"\n}\n")
        #expect(transport.calls == 2)
    }

    @Test("quit exits 75 when the app did not quit in time")
    func quitTimedOut() throws {
        let transport = QuitTransport(error: .timedOut)
        let text = QuitOutput()
        #expect(CLIRunner.run(["quit"], transport: transport, output: text) == .tryAgain)
        #expect(text.outText == "Zeo VPN Bar: still running when the time ran out\n  Zeo VPN Bar did not quit in time.\n")

        let json = QuitOutput()
        #expect(CLIRunner.run(["quit", "--json"], transport: transport, output: json) == .tryAgain)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(json.outText.utf8)) as? [String: Any])
        #expect(object["outcome"] as? String == "timedOut")
        #expect(object["message"] as? String == "Zeo VPN Bar did not quit in time.")
    }

    @Test("other failures keep their usual exit status and message", arguments: [
        (ControlClientError.appNotRunning, CLIExit.appNotRunning),
        (.untrustedEndpoint, .untrustedEndpoint),
        (.protocolFailure, .protocolFailure),
        (.posix(EIO), .osError),
        (.busy, .tryAgain),
    ])
    func failures(_ error: ControlClientError, _ expected: CLIExit) {
        let output = QuitOutput()
        #expect(CLIRunner.run(["quit", "--json"], transport: QuitTransport(error: error), output: output) == expected)
        #expect(output.outText.isEmpty)
        #expect(output.errText == "zeovpn: " + CLIRunner.describe(error).1 + "\n")
    }

    @Test("an app from before quit existed is named as a different version")
    func olderApp() {
        let output = QuitOutput()
        let transport = QuitTransport(error: .versionMismatch)
        #expect(CLIRunner.run(["quit"], transport: transport, output: output) == .protocolFailure)
        #expect(output.errText.contains("cannot quit from the command line; it is a different version"))
    }

    // MARK: Over the socket

    @Test("over the socket: an app from before quit existed is named as a different version")
    func olderAppOverTheSocket() throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.unknownOperation)) })
        let exit = StubExit(exits: false)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = QuitOutput()
        #expect(CLIRunner.run(["quit", "--timeout", "30"], transport: client, output: output) == .protocolFailure)
        #expect(output.outText.isEmpty)
        #expect(output.errText == "zeovpn: the running app cannot quit from the command line; it is a different version. Use the tool inside the running app.\n")
    }

    @Test("over the socket: a clean close with no answer, then the app exits, is a confirmed quit")
    func closeThenExit() throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: []) })
        let exit = StubExit(exits: true)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = QuitOutput()
        #expect(CLIRunner.run(["quit", "--timeout", "30"], transport: client, output: output) == .success)
        #expect(output.outText == "Zeo VPN Bar: quit\n")
        #expect(output.errText.isEmpty)
        #expect(exit.waits.get() == 1)
    }

    @Test("over the socket: a clean close with no answer and an app still running is 75, quit not confirmed", arguments: [false, true])
    func closeWithoutExit(_ json: Bool) throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: []) })
        let exit = StubExit(exits: false)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = QuitOutput()
        // The stub's wait runs out at once; a long timeout keeps a loaded
        // machine from timing out the answer read instead.
        let arguments = ["quit", "--timeout", "30"] + (json ? ["--json"] : [])
        #expect(CLIRunner.run(arguments, transport: client, output: output) == .tryAgain)
        #expect(output.errText.isEmpty)
        let message = "Zeo VPN Bar closed the connection without confirming the quit and was still running when the time ran out; it may still quit. Check zeovpn status."
        if json {
            let object = try #require(try JSONSerialization.jsonObject(with: Data(output.outText.utf8)) as? [String: String])
            #expect(object == ["outcome": "unconfirmed", "message": message])
        } else {
            #expect(output.outText == "Zeo VPN Bar: quit not confirmed\n  " + message + "\n")
        }
    }

    // MARK: Process exit

    @Test("the kqueue watch returns when a watched process exits")
    func watchSeesExit() throws {
        let child = try Self.spawnSleep("0.3")
        let watch = try KqueueProcessExitWatcher().watch(child.processIdentifier)
        try watch.wait(until: .after(seconds: 10))
        child.waitUntilExit()
    }

    @Test("the kqueue watch times out while the process runs")
    func watchTimesOut() throws {
        let child = try Self.spawnSleep("30")
        defer {
            child.terminate()
            child.waitUntilExit()
        }
        let watch = try KqueueProcessExitWatcher().watch(child.processIdentifier)
        #expect(throws: ControlClientError.timedOut) { try watch.wait(until: .after(seconds: 1)) }
    }

    @Test("a process already gone when the watch starts counts as exited")
    func watchAlreadyGone() throws {
        let child = try Self.spawnSleep("0")
        child.waitUntilExit()
        let watch = try KqueueProcessExitWatcher().watch(child.processIdentifier)
        try watch.wait(until: .after(seconds: 1))
    }

    static func spawnSleep(_ seconds: String) throws -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = [seconds]
        try process.run()
        return process
    }
}

/// Stands in for the app process's exit: either it has exited, or the wait
/// runs out.
private final class StubExit: ControlProcessExitWatching, ControlProcessExitWatch, @unchecked Sendable {
    let exits: Bool
    let waits = Locked(0)

    init(exits: Bool) { self.exits = exits }

    func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch { self }

    func wait(until deadline: ControlDeadline) throws(ControlClientError) {
        waits.mutate { $0 += 1 }
        if !exits { throw .timedOut }
    }
}

private final class QuitOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

private final class QuitTransport: ControlTransport, @unchecked Sendable {
    let error: ControlClientError?
    var calls = 0

    init(error: ControlClientError? = nil) { self.error = error }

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

    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) {
        calls += 1
        if let error { throw error }
    }
}

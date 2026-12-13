import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// Records what the tool writes to each stream, and the interleaving.
private final class ActionOutput: CLIOutput {
    var outText = ""
    var errText = ""
    var writes: [(stream: String, text: String)] = []
    func out(_ text: String) {
        outText += text
        writes.append(("out", text))
    }
    func err(_ text: String) {
        errText += text
        writes.append(("err", text))
    }
}

/// Reports fixed progress states, then returns a fixed result or throws a
/// fixed error. Records the action it was asked for.
private final class ActionTransport: ControlTransport, @unchecked Sendable {
    var progress: [ControlStateEvent] = []
    var answer: ControlActionResult
    var error: ControlClientError?
    var asked: [(ControlRequest.Operation, String)] = []

    init(progress: [ControlStateEvent] = [], answer: ControlActionResult = ActionTransport.reached, error: ControlClientError? = nil) {
        self.progress = progress
        self.answer = answer
        self.error = error
    }

    static let reached = ControlActionResult(
        outcome: .reached, state: ControlStateEvent(id: "p-1", name: "Profile 1", state: "connected", stateText: "Connected")
    )

    func status() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func freshStatus() throws(ControlClientError) -> ControlStatus { throw .protocolFailure }
    func logs(profile: String?) throws(ControlClientError) -> ControlLogs { throw .protocolFailure }
    func followLogs(
        profile: String?, initial: (ControlLogs) -> Void, event: (ControlLogEvent) -> Void
    ) throws(ControlClientError) { throw .protocolFailure }

    func action(
        _ operation: ControlRequest.Operation, profile: String, progress report: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        asked.append((operation, profile))
        progress.forEach(report)
        if let error { throw error }
        return answer
    }

    func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated { throw .protocolFailure }
    func helper(
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? { throw .protocolFailure }

    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

private func run(_ arguments: [String], _ transport: ActionTransport) -> (CLIExit, ActionOutput) {
    let output = ActionOutput()
    return (CLIRunner.run(arguments, transport: transport, output: output), output)
}

private func event(_ stateText: String, state: String = "connecting", inputRequest: String? = nil, name: String = "Profile 1") -> ControlStateEvent {
    ControlStateEvent(id: "p-1", name: name, state: state, stateText: stateText, inputRequest: inputRequest)
}

private func rawControls(_ text: String) -> [UInt32] {
    text.unicodeScalars.map(\.value).filter { value in
        (value <= 0x1F && value != 0x0A) || (0x7F...0x9F).contains(value) || value == 0x2028 || value == 0x2029
    }
}

private let hostile = "Evil\u{1B}]0;title\u{07}x\ry\nz\u{9B}2Jw\u{2028}v\u{7F}"
private let hostileCleaned = "Evil\u{FFFD}]0;title\u{FFFD}x\u{FFFD}y\u{FFFD}z\u{FFFD}2Jw\u{FFFD}v\u{FFFD}"

@Suite("CLI: connect and disconnect parsing, exits, progress and notices", .timeLimit(.minutes(1)))
struct CLIActionTests {
    // MARK: Parser

    @Test("connect and disconnect command lines parse to the expected command", arguments: [
        (["connect", "Profile A"], CLICommand.connect(profile: "Profile A", json: false)),
        (["disconnect", "Profile A"], .disconnect(profile: "Profile A", json: false)),
        (["connect", "--json", "Profile A"], .connect(profile: "Profile A", json: true)),
        (["disconnect", "Profile A", "--json"], .disconnect(profile: "Profile A", json: true)),
        (["connect", "--", "-dash-name"], .connect(profile: "-dash-name", json: false)),
        (["disconnect", "--json", "--", "--json"], .disconnect(profile: "--json", json: true)),
        (["connect", "p-1"], .connect(profile: "p-1", json: false)),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) throws {
        #expect(try CLIParser.parse(arguments).get() == expected)
    }

    @Test("malformed connect and disconnect command lines are usage errors", arguments: [
        ["connect"],
        ["disconnect"],
        ["connect", "--json"],
        ["connect", "--"],
        ["connect", "Profile A", "Profile B"],
        ["disconnect", "--", "a", "b"],
        ["connect", "a", "--", "b"],
        ["connect", "--follow", "Profile A"],
        ["disconnect", "-f", "Profile A"],
        ["connect", "--bogus", "Profile A"],
        ["connect", "-dash-name"],
        ["connect", ""],
        ["connect", String(repeating: "a", count: ControlContract.maximumSelectorBytes + 1)],
    ])
    func usageErrors(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("parsed \(arguments) without a usage error")
            return
        }
    }

    @Test("a usage error never reaches the app, exits 64 and writes to stderr only")
    func usageNeverAsks() {
        let transport = ActionTransport()
        let (exit, output) = run(["connect", "a", "b"], transport)
        #expect(exit == .usage)
        #expect(transport.asked.isEmpty)
        #expect(output.outText.isEmpty)
        #expect(output.errText.hasPrefix("zeovpn: connect takes exactly one profile\n"))
    }

    @Test("the verb picks the operation and the profile passes through unchanged")
    func operationPassesThrough() {
        let transport = ActionTransport()
        _ = run(["disconnect", "--", "-x y"], transport)
        _ = run(["connect", "Profile A"], transport)
        #expect(transport.asked.map(\.0) == [.disconnect, .connect])
        #expect(transport.asked.map(\.1) == ["-x y", "Profile A"])
    }

    // MARK: Exit statuses

    @Test("each action outcome maps to its own exit status", arguments: [
        (ControlActionOutcome.reached, CLIExit.success, Int32(0)),
        (.failed, .actionFailed, 2),
        (.cleanupPending, .cleanupPending, 3),
        (.endedDisconnected, .endedDisconnected, 4),
        (.refused, .actionRefused, 5),
        (.deleted, .profileDeleted, 6),
    ])
    func outcomeExit(_ outcome: ControlActionOutcome, _ expected: CLIExit, _ raw: Int32) {
        let answer = ControlActionResult(outcome: outcome, state: event("Final", state: "final"))
        for verb in ["connect", "disconnect"] {
            for json in [false, true] {
                let (exit, _) = run([verb] + (json ? ["--json"] : []) + ["Profile 1"], ActionTransport(answer: answer))
                #expect(exit == expected, "\(verb) json=\(json)")
                #expect(exit.rawValue == raw)
            }
        }
    }

    @Test("the outcome table covers every outcome with distinct statuses")
    func outcomeTableComplete() {
        let exits = ControlActionOutcome.allCases.map(CLIRunner.exit(for:))
        #expect(Set(exits).count == ControlActionOutcome.allCases.count)
        #expect(!exits.contains(.usage) && !exits.contains(.tryAgain))
    }

    // MARK: Text mode

    @Test("text mode writes each progress line, then the final line, to stdout")
    func textProgress() {
        let transport = ActionTransport(
            progress: [event("Disconnected", state: "disconnected"), event("Connecting"), event("Connected", state: "connected")],
            answer: ControlActionResult(outcome: .reached, state: event("Connected", state: "connected"))
        )
        let (exit, output) = run(["connect", "Profile 1"], transport)
        #expect(exit == .success)
        #expect(output.outText == "Profile 1: Disconnected\nProfile 1: Connecting\nProfile 1: Connected\nProfile 1: Connected\n")
        #expect(output.errText.isEmpty)
    }

    @Test("text mode shows a refusal as not started with its message, and a deletion as deleted")
    func textRefusedAndDeleted() {
        let refused = ActionTransport(answer: ControlActionResult(
            outcome: .refused, state: event("Connecting"), message: "Already connecting."
        ))
        let (refusedExit, refusedOutput) = run(["connect", "Profile 1"], refused)
        #expect(refusedExit == .actionRefused)
        #expect(refusedOutput.outText == "Profile 1: not started\n  Already connecting.\n")

        let deleted = ActionTransport(answer: ControlActionResult(outcome: .deleted, state: event("Disconnected")))
        let (deletedExit, deletedOutput) = run(["disconnect", "Profile 1"], deleted)
        #expect(deletedExit == .profileDeleted)
        #expect(deletedOutput.outText == "Profile 1: deleted\n")
    }

    @Test("an input request notices once on stderr; the same value again stays quiet, a new value notices again")
    func inputNoticeOncePerValue() {
        let transport = ActionTransport(progress: [
            event("Connecting"),
            event("Waiting for password", inputRequest: "credentials"),
            event("Waiting for password", inputRequest: "credentials"),
            event("Connecting"),
            event("Waiting for passcode", inputRequest: "challenge-Passcode"),
            event("Waiting for passcode", inputRequest: "challenge-Passcode"),
        ])
        let (exit, output) = run(["connect", "Profile 1"], transport)
        #expect(exit == .success)
        let notice = "zeovpn: Profile 1 needs input in the app: open Zeo VPN Bar and select Profile 1.\n"
        #expect(output.errText == notice + notice)
        // Each notice follows the progress line that asked for it.
        #expect(output.writes.map(\.stream) == ["out", "out", "err", "out", "out", "out", "err", "out", "out"])
        #expect(!output.outText.contains("needs input"))
    }

    @Test("the fixture setup's evidence line is the tool's notice for a fixture profile, word for word")
    func setupNoticeIsPinned() {
        // Scripts/setup-live-fixtures (LiveSetup.inputNotice) matches this
        // exact line to tell that its own connect's attempt asked for input.
        for name in ["Fixture Gateway A", "Fixture Gateway B"] {
            let line = CLIRender.inputNotice(event("Waiting", inputRequest: "credentials", name: name))
            #expect(line == "zeovpn: " + name + " needs input in the app: open Zeo VPN Bar and select " + name + ".\n")
        }
    }

    // MARK: JSON mode

    @Test("--json writes exactly one JSON document, the result, to stdout and no progress")
    func jsonOnlyResult() throws {
        let answer = ControlActionResult(
            outcome: .failed,
            state: ControlStateEvent(id: "p-1", name: "Profile 1", state: "failed", stateText: "Failed", failureCause: "authRejected"),
            message: "Sign-in rejected"
        )
        let transport = ActionTransport(progress: [event("Connecting"), event("Failed", state: "failed")], answer: answer)
        let (exit, output) = run(["connect", "--json", "Profile 1"], transport)
        #expect(exit == .actionFailed)
        #expect(output.writes.filter { $0.stream == "out" }.count == 1)
        #expect(try JSONDecoder().decode(ControlActionResult.self, from: Data(output.outText.utf8)) == answer)
        #expect(!output.outText.contains("Connecting"))
        #expect(output.outText.hasSuffix("}\n"))
        #expect(output.errText.isEmpty)
    }

    @Test("--json still notices an input request on stderr, keeping stdout a single document")
    func jsonInputNotice() throws {
        let transport = ActionTransport(progress: [event("Waiting", inputRequest: "keychain")])
        let (_, output) = run(["connect", "--json", "Profile 1"], transport)
        #expect(try JSONDecoder().decode(ControlActionResult.self, from: Data(output.outText.utf8)) == ActionTransport.reached)
        #expect(output.errText.contains("needs input in the app"))
    }

    // MARK: Failures

    @Test("an app that stopped first exits 75 with a stderr-only message", arguments: [false, true])
    func appStoppedFirst(_ json: Bool) {
        let (exit, output) = run(["connect"] + (json ? ["--json"] : []) + ["Profile 1"], ActionTransport(error: .appStoppedFirst))
        #expect(exit == .tryAgain)
        #expect(exit.rawValue == 75)
        #expect(output.outText.isEmpty)
        #expect(output.errText == "zeovpn: the app quit before the action finished; open the app to see its state.\n")
    }

    @Test("progress already shown stays on stdout when the app stops first; the message goes to stderr only")
    func appStoppedFirstAfterProgress() {
        let transport = ActionTransport(progress: [event("Connecting")], error: .appStoppedFirst)
        let (exit, output) = run(["connect", "Profile 1"], transport)
        #expect(exit == .tryAgain)
        #expect(output.outText == "Profile 1: Connecting\n")
        #expect(output.errText.hasPrefix("zeovpn: the app quit before the action finished"))
        #expect(!output.outText.contains("quit"))
    }

    @Test("an unknown profile refusal from the app exits 65")
    func unknownProfile() {
        let (exit, output) = run(["disconnect", "nope"], ActionTransport(error: .refused(ControlError(.unknownProfile))))
        #expect(exit == .unknownProfile)
        #expect(output.outText.isEmpty)
    }

    // MARK: Terminal boundary

    @Test("hostile names and texts in progress, notices and results are cleaned")
    func hostileTextCleaned() {
        let hostileState = ControlStateEvent(
            id: hostile, name: hostile, state: "connecting", stateText: hostile, inputRequest: hostile
        )
        let transport = ActionTransport(
            progress: [hostileState],
            answer: ControlActionResult(outcome: .failed, state: hostileState, message: hostile)
        )
        let (exit, output) = run(["connect", "Profile 1"], transport)
        #expect(exit == .actionFailed)
        #expect(rawControls(output.outText).isEmpty, "\(rawControls(output.outText))")
        #expect(rawControls(output.errText).isEmpty, "\(rawControls(output.errText))")
        // Progress and final line: name and state text each; then the message.
        #expect(output.outText == "\(hostileCleaned): \(hostileCleaned)\n\(hostileCleaned): \(hostileCleaned)\n  \(hostileCleaned)\n")
        // The notice names the profile twice.
        #expect(output.errText.components(separatedBy: hostileCleaned).count - 1 == 2)

        let refused = ActionTransport(answer: ControlActionResult(outcome: .refused, state: hostileState, message: hostile))
        let (_, refusedOutput) = run(["connect", "Profile 1"], refused)
        #expect(refusedOutput.outText == "\(hostileCleaned): not started\n  \(hostileCleaned)\n")
    }
}

@Suite("CLI: --json action output and raw controls", .timeLimit(.minutes(1)))
struct CLIActionJSONBoundaryTests {
    @Test("--json output carries no raw control scalars for hostile names")
    func jsonHostile() {
        let hostileState = ControlStateEvent(id: hostile, name: hostile, state: "connecting", stateText: hostile)
        let transport = ActionTransport(answer: ControlActionResult(outcome: .failed, state: hostileState, message: hostile))
        let (_, output) = run(["connect", "--json", "Profile 1"], transport)
        #expect(rawControls(output.outText).isEmpty, "\(rawControls(output.outText))")
    }
}

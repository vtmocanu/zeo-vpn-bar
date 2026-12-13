import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// PRD #17: the helper operations' wire form, and `zeovpn helper` parsing,
/// output and exit statuses.
@Suite("Control and CLI: helper operations", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlHelperTests {
    static let ready = ControlHelperState(state: "ready", text: "The privileged helper is ready (0 active leases).")
    static let notInstalled = ControlHelperState(state: "notInstalled", text: "The privileged helper is not installed.")
    static let incomplete = ControlHelperState(state: "removalIncomplete", text: "Records remain.", profiles: ["Profile A"])

    static func isMalformed(_ text: String) -> Bool {
        do {
            _ = try ControlCodec.decodeRequest(Data(text.utf8))
            return false
        } catch {
            return (error as? ControlDecodeError) == .malformed
        }
    }

    // MARK: Codec

    @Test("helper requests and frames round trip; the request is the bare envelope")
    func roundTrips() throws {
        for operation in [ControlRequest.Operation.helperInstall, .helperRemove, .helperResume] {
            let request = ControlRequest(operation: operation)
            #expect(request.isStream)
            let body = try ControlCodec.encode(request)
            #expect(String(decoding: body, as: UTF8.self) == "{\"operation\":\"\(operation.rawValue)\",\"version\":1}")
            #expect(try ControlCodec.decodeRequest(body) == request)
        }
        for response: ControlResponse in [
            .helperBegin(Self.ready),
            .helperEvent(Self.incomplete),
            .helperResult(ControlHelperResult(outcome: .removed, helper: Self.notInstalled)),
            .helperResult(ControlHelperResult(outcome: .resumed, helper: Self.ready)),
            .helperResult(ControlHelperResult(outcome: .timedOut, helper: nil, message: "m")),
            .statusBegin(ControlAppStatus(store: "ready", helperText: "t", helper: "ready"), profileCount: 0),
        ] {
            #expect(try ControlCodec.decodeResponse(ControlCodec.encode(response)) == response)
        }
    }

    @Test("a status from an app without the helper token still decodes")
    func statusWithoutToken() throws {
        let text = "{\"app\":{\"helperText\":\"t\",\"store\":\"ready\"},\"kind\":\"statusBegin\",\"profileCount\":0,\"version\":1}"
        guard case .statusBegin(let app, _) = try ControlCodec.decodeResponse(Data(text.utf8)) else {
            Issue.record("not a status begin")
            return
        }
        #expect(app.helper == nil)
    }

    @Test("a helper request with any extra or duplicate key is malformed", arguments: [
        "{\"version\":1,\"operation\":\"helperRemove\",\"profile\":\"Profile A\"}",
        "{\"version\":1,\"operation\":\"helperRemove\",\"follow\":true}",
        "{\"version\":1,\"operation\":\"helperInstall\",\"force\":true}",
        "{\"version\":1,\"operation\":\"helperRemove\",\"operation\":\"helperRemove\"}",
        "{\"version\":1,\"operation\":\"helperRemove\",\"anyway\":{}}",
        "{\"version\":1,\"operation\":\"helperResume\",\"profile\":\"Profile A\"}",
    ])
    func strictEnvelope(_ text: String) {
        #expect(Self.isMalformed(text))
    }

    // MARK: CLI

    @Test("helper remove parses with and without --json; misuse is a usage error", arguments: [
        (["helper", "remove"], CLICommand.helperRemove(json: false)),
        (["helper", "remove", "--json"], .helperRemove(json: true)),
        (["helper", "resume"], .helperResume(json: false)),
        (["helper", "resume", "--json"], .helperResume(json: true)),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("helper misuse is refused", arguments: [
        ["helper"], ["helper", "uninstall"], ["helper", "remove", "extra"], ["helper", "remove", "--anyway"],
        ["helper", "resume", "extra"], ["helper", "resume", "--force"],
    ])
    func misuse(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("expected a usage error for \(arguments)")
            return
        }
    }

    @Test("each outcome maps to its exit status", arguments: [
        (ControlHelperOutcome.removed, Optional("notInstalled"), CLIExit.success),
        (.ready, "ready", .success),
        (.refused, "ready", .actionRefused),
        (.refused, "notResponding", .actionRefused),
        (.failed, "paused", .actionFailed),
        (.resumed, "ready", .success),
        (.refused, "paused", .actionRefused),
        (.failed, "removalNeedsAttention", .actionFailed),
        (.incomplete, "removalIncomplete", .cleanupPending),
        (.approvalRequired, "approvalRequired", .endedDisconnected),
        (.timedOut, "approvalRequired", .endedDisconnected),
        (.timedOut, "unavailable", .tryAgain),
        (.timedOut, nil, .tryAgain),
    ])
    func exits(_ outcome: ControlHelperOutcome, _ state: String?, _ expected: CLIExit) {
        let helper = state.map { ControlHelperState(state: $0, text: "t") }
        #expect(CLIRunner.exit(for: ControlHelperResult(outcome: outcome, helper: helper)) == expected)
    }

    @Test("helper remove prints each state and the result, or one JSON object with --json")
    func output() {
        let transport = HelperTransport(progress: [Self.ready], answer: ControlHelperResult(outcome: .removed, helper: Self.notInstalled))
        let text = HelperOutput()
        #expect(CLIRunner.run(["helper", "remove"], transport: transport, output: text) == .success)
        #expect(text.outText == "Helper: " + Self.ready.text + "\nHelper: removed\n")
        #expect(transport.asked == [.helperRemove])

        let json = HelperOutput()
        #expect(CLIRunner.run(["helper", "remove", "--json"], transport: transport, output: json) == .success)
        let object = try? JSONSerialization.jsonObject(with: Data(json.outText.utf8)) as? [String: Any]
        #expect(object?["outcome"] as? String == "removed")
        #expect((object?["helper"] as? [String: Any])?["state"] as? String == "notInstalled")
    }

    @Test("helper resume asks for helperResume with no deadline, and prints the result or one JSON object")
    func resumeOutput() {
        let paused = ControlHelperState(state: "paused", text: "The privileged helper is paused.")
        let transport = HelperTransport(progress: [paused], answer: ControlHelperResult(outcome: .resumed, helper: Self.ready))
        let text = HelperOutput()
        #expect(CLIRunner.run(["helper", "resume"], transport: transport, output: text) == .success)
        #expect(text.outText == "Helper: " + paused.text + "\nHelper: resumed\n")
        #expect(transport.asked == [.helperResume])
        #expect(transport.deadlines == [false])

        let json = HelperOutput()
        #expect(CLIRunner.run(["helper", "resume", "--json"], transport: transport, output: json) == .success)
        let object = try? JSONSerialization.jsonObject(with: Data(json.outText.utf8)) as? [String: Any]
        #expect(object?["outcome"] as? String == "resumed")
        #expect((object?["helper"] as? [String: Any])?["state"] as? String == "ready")

        let refused = HelperTransport(progress: [Self.notInstalled], answer: ControlHelperResult(outcome: .refused, helper: Self.notInstalled, message: "m"))
        #expect(CLIRunner.run(["helper", "resume"], transport: refused, output: HelperOutput()) == .actionRefused)
        let failed = HelperTransport(progress: [paused], answer: ControlHelperResult(outcome: .failed, helper: paused, message: "m"))
        #expect(CLIRunner.run(["helper", "resume"], transport: failed, output: HelperOutput()) == .actionFailed)
    }

    @Test("an incomplete removal names the profiles, or says the records could not be read")
    func incompleteText() {
        let named = CLIRender.text(ControlHelperResult(outcome: .incomplete, helper: Self.incomplete, message: "m"))
        #expect(named.contains("lease records remain for: Profile A"))
        let unreadable = CLIRender.text(ControlHelperResult(
            outcome: .incomplete, helper: ControlHelperState(state: "removalIncomplete", text: "t"), message: "m"
        ))
        #expect(unreadable.contains("could not be read"))
    }

    @Test("the app quitting while remove waits exits 75")
    func appQuit() {
        let transport = HelperTransport(progress: [Self.ready], error: .appStoppedFirst)
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "remove"], transport: transport, output: output) == .tryAgain)
        #expect(output.errText.contains("the app quit before the action finished"))
    }

    // MARK: Install

    static let approval = ControlHelperState(state: "approvalRequired", text: "The privileged helper is waiting for approval in System Settings.")
    static let unavailable = ControlHelperState(state: "unavailable", text: "The privileged helper is unavailable.")
    static let notIncluded = ControlHelperState(state: "notInstalled", text: "t")

    static func object(_ text: String) -> [String: Any]? {
        try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
    }

    @Test("helper install parses its options", arguments: [
        (["helper", "install"], CLICommand.helperInstall(json: false, timeoutSeconds: 300, noWait: false)),
        (["helper", "install", "--json", "--no-wait"], .helperInstall(json: true, timeoutSeconds: 300, noWait: true)),
        (["helper", "install", "--timeout", "30"], .helperInstall(json: false, timeoutSeconds: 30, noWait: false)),
        (["helper", "install", "--timeout", "1", "--json"], .helperInstall(json: true, timeoutSeconds: 1, noWait: false)),
        (["helper", "install", "--timeout", "3600"], .helperInstall(json: false, timeoutSeconds: 3600, noWait: false)),
    ])
    func parsesInstall(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("helper install misuse is refused", arguments: [
        ["helper", "install", "--timeout"], ["helper", "install", "--timeout", "0"], ["helper", "install", "--timeout", "3601"],
        ["helper", "install", "--timeout", "abc"], ["helper", "install", "extra"], ["helper", "install", "--force"],
    ])
    func installMisuse(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("expected a usage error for \(arguments)")
            return
        }
    }

    @Test("install waits through approval to ready: exit 0, one approval notice, and a deadline is sent")
    func installWaits() {
        let transport = HelperTransport(
            progress: [Self.notIncluded, Self.approval, Self.approval, Self.ready],
            answer: ControlHelperResult(outcome: .ready, helper: Self.ready)
        )
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install"], transport: transport, output: output) == .success)
        #expect(output.errText == CLIRunner.approvalNotice)
        #expect(output.outText.hasSuffix("Helper: ready\n"))
        #expect(transport.asked == [.helperInstall])
        #expect(transport.deadlines == [true])
    }

    @Test("install --no-wait stops at approval: exit 4, outcome approvalRequired")
    func installNoWait() {
        let transport = HelperTransport(
            progress: [Self.notIncluded, Self.approval, Self.ready], answer: ControlHelperResult(outcome: .ready, helper: Self.ready)
        )
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--no-wait", "--json"], transport: transport, output: output) == .endedDisconnected)
        let object = Self.object(output.outText)
        #expect(object?["outcome"] as? String == "approvalRequired")
        #expect((object?["helper"] as? [String: Any])?["state"] as? String == "approvalRequired")
        #expect(output.errText == CLIRunner.approvalNotice)
    }

    @Test("install --no-wait does not stop on the begin frame's cached approval; a fresh one stops it")
    func installNoWaitIgnoresCachedApproval() {
        let approvedSince = HelperTransport(
            progress: [Self.approval, Self.ready], answer: ControlHelperResult(outcome: .ready, helper: Self.ready)
        )
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--no-wait"], transport: approvedSince, output: output) == .success)
        #expect(output.errText.isEmpty)
        // Two progress lines and the result's line.
        #expect(output.outText.components(separatedBy: "Helper: ").count == 4)

        let stillPending = HelperTransport(
            progress: [Self.approval, Self.approval, Self.ready], answer: ControlHelperResult(outcome: .ready, helper: Self.ready)
        )
        let pendingOutput = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--no-wait"], transport: stillPending, output: pendingOutput) == .endedDisconnected)
        // The repeated state is printed once, then the result's line.
        #expect(pendingOutput.outText.components(separatedBy: "Helper: ").count == 3)
    }

    @Test("install --no-wait on a helper that is not responding exits 5 with the app's message, and asks for no approval")
    func installNoWaitNotResponding() {
        let unreachable = ControlHelperState(state: "unreachableOrUntrusted", text: "The privileged helper is unreachable or not trusted.")
        let notResponding = ControlHelperState(state: "notResponding", text: "The privileged helper is registered but has not answered.")
        let transport = HelperTransport(
            progress: [unreachable, unreachable],
            answer: ControlHelperResult(outcome: .refused, helper: notResponding, message: "restart it")
        )
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--no-wait", "--json"], transport: transport, output: output) == .actionRefused)
        let object = Self.object(output.outText)
        #expect(object?["outcome"] as? String == "refused")
        #expect(object?["message"] as? String == "restart it")
        #expect((object?["helper"] as? [String: Any])?["state"] as? String == "notResponding")
        #expect(output.errText.isEmpty)
    }

    @Test("install --no-wait on an approved helper waits through startup states and exits 0 with no notice")
    func installNoWaitApproved() {
        let transport = HelperTransport(
            progress: [Self.notIncluded, Self.unavailable, Self.ready], answer: ControlHelperResult(outcome: .ready, helper: Self.ready)
        )
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--no-wait"], transport: transport, output: output) == .success)
        #expect(output.errText.isEmpty)
    }

    @Test("a timeout while a fresh approval is pending exits 4; a cached one alone, or any other state, exits 75", arguments: [
        ([approval, approval], 4, "approvalRequired"),
        ([approval], 75, nil),
        ([unavailable, approval], 4, "approvalRequired"),
        ([approval, unavailable], 75, "unavailable"),
        ([], 75, nil),
    ] as [([ControlHelperState], Int32, String?)])
    func installTimeouts(_ progress: [ControlHelperState], _ exit: Int32, _ state: String?) {
        let transport = HelperTransport(progress: progress, error: .timedOut)
        let output = HelperOutput()
        #expect(CLIRunner.run(["helper", "install", "--json"], transport: transport, output: output).rawValue == exit)
        let object = Self.object(output.outText)
        #expect(object?["outcome"] as? String == "timedOut")
        if let state {
            #expect((object?["helper"] as? [String: Any])?["state"] as? String == state)
        } else {
            #expect(object?["helper"] is NSNull)
        }
    }

    @Test("over a socket, a timeout before the begin frame exits 75 with helper null")
    func timeoutBeforeBegin() throws {
        let server = try RunningServer(handler: DelayedBeginHandler())
        defer { _ = server.stop() }
        let output = HelperOutput()
        let exit = CLIRunner.run(["helper", "install", "--timeout", "1", "--json"], transport: server.client, output: output)
        #expect(exit == .tryAgain)
        let object = Self.object(output.outText)
        #expect(object?["outcome"] as? String == "timedOut")
        #expect(object?["helper"] is NSNull)
    }

    @Test("a frame that starts just before the command's deadline cannot finish after it")
    func frameSplitAcrossTheDeadline() throws {
        let (reader, writer) = try makeSocketPair()
        defer { hangUp(reader); hangUp(writer) }
        // Half a header now; the rest would come only after the deadline.
        try writeRaw([0, 0], to: writer)
        let started = Date()
        var caught: ControlIOError?
        do throws(ControlIOError) {
            _ = try ControlFrameIO.read(from: reader, maximumBytes: 1024, idle: .after(seconds: 1), frameSeconds: 30)
        } catch {
            caught = error
        }
        #expect(caught == .timedOut)
        #expect(Date().timeIntervalSince(started) < 5)
    }

    @Test("helper text from the app is cleaned of terminal controls")
    func cleansText() {
        let hostile = ControlHelperState(state: "ready", text: "Evil\u{1B}]0;x\u{07}")
        #expect(!CLIRender.progress(hostile).unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x07 })
    }
}

private final class HelperOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

private final class HelperTransport: ControlTransport, @unchecked Sendable {
    let progress: [ControlHelperState]
    let answer: ControlHelperResult
    let error: ControlClientError?
    var asked: [ControlRequest.Operation] = []
    var deadlines: [Bool] = []

    init(
        progress: [ControlHelperState] = [],
        answer: ControlHelperResult = ControlHelperResult(outcome: .removed, helper: nil),
        error: ControlClientError? = nil
    ) {
        self.progress = progress
        self.answer = answer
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
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress report: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? {
        asked.append(operation)
        deadlines.append(deadline != nil)
        for state in progress where !report(state) { return nil }
        if let error { throw error }
        return answer
    }

    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

/// Answers a helper request only after three seconds.
private final class DelayedBeginHandler: ControlRequestHandling, @unchecked Sendable {
    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer {
        try? await Task.sleep(for: .seconds(3))
        let queue = ControlFollowQueue()
        queue.finish(with: .helperResult(ControlHelperResult(outcome: .ready, helper: nil)))
        return ControlAnswer(frames: [.helperBegin(ControlHelperState(state: "ready", text: "t"))], follow: queue)
    }
}

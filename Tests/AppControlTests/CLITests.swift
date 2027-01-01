import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// Records what the tool writes to each stream.
private final class RecordingOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

/// Answers every call from fixed values, or throws a fixed error.
private struct FakeTransport: ControlTransport {
    var statusAnswer = ControlStatus(app: Fixture.app, profiles: [])
    /// What `status --refresh` answers; nil records an issue, so a refresh
    /// that took the plain call (or the reverse) cannot pass unnoticed.
    var freshAnswer: ControlStatus?
    var logsAnswer = ControlLogs(profiles: [])
    var events: [ControlLogEvent] = []
    var progress: [ControlStateEvent] = []
    var actionAnswer = ControlActionResult(
        outcome: .reached,
        state: ControlStateEvent(id: "p-1", name: "Profile 1", state: "connected", stateText: "Connected")
    )
    var error: ControlClientError?

    func status() throws(ControlClientError) -> ControlStatus {
        if let error { throw error }
        return statusAnswer
    }

    func freshStatus() throws(ControlClientError) -> ControlStatus {
        if let error { throw error }
        guard let freshAnswer else {
            Issue.record("status --refresh was not expected here")
            throw .protocolFailure
        }
        return freshAnswer
    }

    func logs(profile: String?) throws(ControlClientError) -> ControlLogs {
        if let error { throw error }
        return logsAnswer
    }

    func followLogs(
        profile: String?, initial: (ControlLogs) -> Void, event: (ControlLogEvent) -> Void
    ) throws(ControlClientError) {
        if let error { throw error }
        initial(logsAnswer)
        events.forEach(event)
    }

    func action(
        _ operation: ControlRequest.Operation, profile: String, progress report: (ControlStateEvent) -> Void
    ) throws(ControlClientError) -> ControlActionResult {
        if let error { throw error }
        progress.forEach(report)
        return actionAnswer
    }

    func createProfile(_ spec: ControlProfileSpec) throws(ControlClientError) -> ControlProfileCreated { throw .protocolFailure }
    func helper(
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? { throw .protocolFailure }

    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

private func run(_ arguments: [String], _ transport: FakeTransport) -> (CLIExit, RecordingOutput) {
    let output = RecordingOutput()
    return (CLIRunner.run(arguments, transport: transport, output: output), output)
}

/// Every scalar a terminal could act on, other than the line feeds the
/// renderer itself writes.
private func rawControls(_ text: String) -> [UInt32] {
    text.unicodeScalars.map(\.value).filter { value in
        (value <= 0x1F && value != 0x0A) || (0x7F...0x9F).contains(value) || value == 0x2028 || value == 0x2029
    }
}

private let hostile = "Evil\u{1B}]0;title\u{07}x\ry\nz\u{9B}2Jw\u{2028}v\u{7F}"
private let hostileCleaned = "Evil\u{FFFD}]0;title\u{FFFD}x\u{FFFD}y\u{FFFD}z\u{FFFD}2Jw\u{FFFD}v\u{FFFD}"

@Suite("CLI: parsing, exit statuses, renderings and the terminal boundary", .timeLimit(.minutes(1)))
struct CLITests {
    // MARK: Parser

    @Test("well-formed command lines parse to the expected command", arguments: [
        (["status"], CLICommand.status(json: false, refresh: false)),
        (["status", "--json"], .status(json: true, refresh: false)),
        (["status", "--refresh"], .status(json: false, refresh: true)),
        (["status", "--refresh", "--json"], .status(json: true, refresh: true)),
        (["status", "--json", "--refresh"], .status(json: true, refresh: true)),
        (["logs"], .logs(profile: nil, follow: false, json: false)),
        (["logs", "-f"], .logs(profile: nil, follow: true, json: false)),
        (["logs", "--follow", "--json", "Profile A"], .logs(profile: "Profile A", follow: true, json: true)),
        (["logs", "Profile A", "--follow"], .logs(profile: "Profile A", follow: true, json: false)),
        (["logs", "--", "-dash-name"], .logs(profile: "-dash-name", follow: false, json: false)),
        (["logs", "-f", "--", "--json"], .logs(profile: "--json", follow: true, json: false)),
        (["help"], .help),
        (["--help"], .help),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) throws {
        #expect(try CLIParser.parse(arguments).get() == expected)
    }

    @Test("malformed command lines are usage errors", arguments: [
        [String](),
        ["logs", "--bogus"],
        ["logs", "Profile A", "Profile B"],
        ["logs", "--", "a", "b"],
        ["logs", ""],
        ["logs", String(repeating: "a", count: ControlContract.maximumSelectorBytes + 1)],
        ["status", "extra"],
        ["status", "--follow"],
        ["status", "--refresh", "--refresh"],
        ["status", "--refresh=yes"],
        ["reconnect"],
        ["help", "status"],
    ])
    func usageErrors(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("parsed \(arguments) without a usage error")
            return
        }
    }

    @Test("a usage error exits 64 and writes the usage to stderr only")
    func usageExit() {
        let (exit, output) = run(["reconnect"], FakeTransport())
        #expect(exit == .usage)
        #expect(exit.rawValue == 64)
        #expect(output.outText.isEmpty)
        #expect(output.errText.hasPrefix("zeovpn: unknown command: reconnect\n"))
        #expect(output.errText.contains(CLIRunner.usage))
    }

    @Test("a hostile unknown command is cleaned before it reaches stderr")
    func usageErrorCleaned() throws {
        let (_, output) = run([hostile], FakeTransport())
        #expect(output.errText.contains(hostileCleaned))
        #expect(rawControls(output.errText).isEmpty)
    }

    // MARK: Exit statuses

    static let clientErrors: [(ControlClientError, CLIExit)] = [
        (.appNotRunning, .appNotRunning),
        (.untrustedEndpoint, .untrustedEndpoint),
        (.busy, .tryAgain),
        (.timedOut, .tryAgain),
        (.protocolFailure, .protocolFailure),
        (.versionMismatch, .protocolFailure),
        (.posix(5), .osError),
    ]

    static let refusals: [(ControlErrorCode, CLIExit)] = [
        (.malformedRequest, .protocolFailure),
        (.requestTooLarge, .protocolFailure),
        (.unsupportedVersion, .protocolFailure),
        (.unknownOperation, .protocolFailure),
        (.busy, .tryAgain),
        (.unknownProfile, .unknownProfile),
        (.ambiguousProfile, .unknownProfile),
        (.notReady, .tryAgain),
        (.timedOut, .tryAgain),
        // Create refusals, outside profile add (which maps them itself).
        (.invalidProfile, .protocolFailure),
        (.profileCreationRefused, .protocolFailure),
        (.profileSaveFailed, .protocolFailure),
        (.profileRenameRefused, .protocolFailure),
    ]

    @Test("the refusal table covers every error code")
    func refusalTableComplete() {
        #expect(Set(Self.refusals.map(\.0)) == Set(ControlErrorCode.allCases))
    }

    @Test("each client error exits with its status and writes only to stderr", arguments: clientErrors)
    func clientErrorExit(_ error: ControlClientError, _ expected: CLIExit) {
        check(error, expected)
    }

    @Test("each refusal code exits with its status and writes only to stderr", arguments: refusals)
    func refusalExit(_ code: ControlErrorCode, _ expected: CLIExit) {
        check(.refused(ControlError(code)), expected)
    }

    private func check(_ error: ControlClientError, _ expected: CLIExit) {
        let (_, message) = CLIRunner.describe(error)
        #expect(CLIRunner.describe(error).0 == expected)
        for arguments in [["status"], ["status", "--json"], ["status", "--refresh"], ["logs"], ["logs", "-f", "Profile A"]] {
            let (exit, output) = run(arguments, FakeTransport(error: error))
            #expect(exit == expected, "\(arguments)")
            #expect(output.outText.isEmpty, "\(arguments)")
            #expect(output.errText == "zeovpn: " + message + "\n", "\(arguments)")
        }
    }

    @Test("ambiguous-name candidates are listed and cleaned")
    func ambiguousCandidates() {
        let (exit, output) = run(
            ["logs", "Profile A"], FakeTransport(error: .refused(ControlError(.ambiguousProfile, candidates: ["p-1", hostile])))
        )
        #expect(exit == .unknownProfile)
        #expect(output.errText.contains("p-1, " + hostileCleaned))
        #expect(rawControls(output.errText).isEmpty)
    }

    @Test("success writes to stdout only and exits 0")
    func successStreams() {
        for arguments in [["status"], ["status", "--json"], ["logs"], ["logs", "--json"], ["logs", "-f"], ["help"]] {
            let (exit, output) = run(arguments, FakeTransport(events: [Fixture.event("l")]))
            #expect(exit == .success, "\(arguments)")
            #expect(!output.outText.isEmpty, "\(arguments)")
            #expect(output.errText.isEmpty, "\(arguments)")
        }
    }

    // MARK: Renderings

    @Test("golden: text status with one connected and one failed profile")
    func goldenTextStatus() {
        let connected = ControlProfileStatus(
            id: "p-1", name: "Profile A", backend: "openConnect", state: "connected", stateText: "Connected",
            connection: ControlConnection(
                interface: "utun7", reconnecting: false,
                settings: [
                    ControlSettingRow(group: "host", id: "address", title: "Address", values: ["192.0.2.2/32"]),
                    ControlSettingRow(group: "received", id: "dns", title: "DNS servers", values: ["192.0.2.53", "192.0.2.54"]),
                    ControlSettingRow(group: "received", id: "empty", title: "Empty", values: []),
                ],
                settingsOverflow: false
            )
        )
        let failed = ControlProfileStatus(
            id: "p-2", name: "Profile B", backend: "openVPN", state: "failed", stateText: "Failed: gateway refused",
            failureCause: "authRejected",
            cleanup: ControlCleanup(scope: "leaseRelease", retryable: true, failures: ["Route removal failed"])
        )
        let (exit, output) = run(["status"], FakeTransport(statusAnswer: ControlStatus(app: Fixture.app, profiles: [connected, failed])))
        #expect(exit == .success)
        #expect(output.outText == """
        Helper ready

        Profile A: Connected
          id: p-1
          interface: utun7
          Address: 192.0.2.2/32
          DNS servers: 192.0.2.53, 192.0.2.54

        Profile B: Failed: gateway refused
          id: p-2
          cleanup: Route removal failed
          cleanup can be retried in the app

        """)
    }

    @Test("text status shows the DNS state and what was left out, cleaned; --json gives the tokens and omits an absent state")
    func dnsStatus() {
        func status(_ dns: ControlDNS?) -> ControlStatus {
            ControlStatus(app: Fixture.app, profiles: [ControlProfileStatus(
                id: "p-1", name: "Profile A", backend: "openConnect", state: "connected", stateText: "Connected",
                connection: ControlConnection(interface: "utun7", reconnecting: false, settings: [], settingsOverflow: false, dns: dns)
            )])
        }
        let held = status(ControlDNS(state: "publicationHeld", hold: "notApproved", text: "DNS held: not approved\u{1B}[2J",
                                     skipped: ["192.0.2.54: over the route limit"]))
        let text = CLIRender.text(held)
        #expect(text.contains("\n  DNS held: not approved") && !text.contains("\u{1B}"))
        #expect(text.contains("\n    not used: 192.0.2.54: over the route limit\n"))
        let json = CLIRender.json(held)
        #expect(json.contains("\"state\" : \"publicationHeld\"") && json.contains("\"hold\" : \"notApproved\""))
        #expect(!CLIRender.json(status(nil)).contains("\"dns\"") && !CLIRender.text(status(nil)).contains("DNS"))
        // Without a hold reason the key is absent, not null.
        #expect(!CLIRender.json(status(ControlDNS(state: "configured", text: "DNS configured"))).contains("\"hold\""))
    }

    @Test("a warning about silent DNS servers is a line of its own and a key of its own, and changes neither the state nor the exit status")
    func silentDNSServers() {
        func result(_ warning: String?, _ arguments: [String]) -> (CLIExit, String) {
            let (exit, output) = run(arguments, FakeTransport(statusAnswer: ControlStatus(app: Fixture.app, profiles: [ControlProfileStatus(
                id: "p-1", name: "Profile A", backend: "openConnect", state: "connected", stateText: "Connected",
                connection: ControlConnection(
                    interface: "utun7", reconnecting: false, settings: [], settingsOverflow: false,
                    dns: ControlDNS(state: "configured", text: "DNS configured", warning: warning))
            )])))
            return (exit, output.outText)
        }
        let (exit, text) = result("The servers do not answer\u{1B}[2J", ["status"])
        #expect(exit == .success)
        #expect(text.contains("\nProfile A: Connected\n") && !text.contains("\u{1B}"))
        #expect(text.contains("\n  DNS configured\n  The servers do not answer"))
        let (jsonExit, json) = result("The servers do not answer", ["status", "--json"])
        #expect(jsonExit == .success)
        #expect(json.contains("\"warning\" : \"The servers do not answer\"") && json.contains("\"state\" : \"configured\""))
        // Without a warning there is no line, and the key is absent, not null.
        #expect(result(nil, ["status"]).1.hasSuffix("\n  DNS configured\n"))
        #expect(!result(nil, ["status", "--json"]).1.contains("warning"))
    }

    @Test("text status reports storage trouble and an empty catalog")
    func textStatusStorage() {
        let status = ControlStatus(app: ControlAppStatus(store: "recovery", helperText: "Helper ready"), profiles: [])
        #expect(CLIRender.text(status) == "Helper ready\nProfile storage needs recovery; open the app.\nNo profiles.\n")
    }

    @Test("golden: --json status is pretty, sorted and omits absent fields")
    func goldenJSONStatus() {
        let failed = ControlProfileStatus(
            id: "p-2", name: "Profile B", backend: "openVPN", state: "failed", stateText: "Failed",
            failureCause: "authRejected"
        )
        let (exit, output) = run(["status", "--json"], FakeTransport(statusAnswer: ControlStatus(app: Fixture.app, profiles: [failed])))
        #expect(exit == .success)
        #expect(output.outText == """
        {
          "app" : {
            "helperText" : "Helper ready",
            "store" : "ready"
          },
          "profiles" : [
            {
              "backend" : "openVPN",
              "failureCause" : "authRejected",
              "id" : "p-2",
              "name" : "Profile B",
              "state" : "failed",
              "stateText" : "Failed"
            }
          ]
        }

        """)
    }

    @Test("status shows a waiting and a stopped reconnect; --json has reconnect only for one that waits or runs")
    func reconnectStatus() throws {
        func profile(_ id: String, _ reconnect: ControlReconnect? = nil, stopped: String? = nil) -> ControlProfileStatus {
            ControlProfileStatus(
                id: id, name: "Profile " + id, backend: "openConnect", state: "failed", stateText: "Failed",
                reconnect: reconnect, reconnectStopped: stopped
            )
        }
        let answer = ControlStatus(app: Fixture.app, profiles: [
            profile("A", ControlReconnect(number: 2, limit: 5, secondsToNext: 5, text: "Reconnecting, try 2 of 5, in 5 s")),
            profile("B", ControlReconnect(number: 3, limit: 5, secondsToNext: nil, text: "Reconnecting, try 3 of 5")),
            profile("C", stopped: "Gave up after 5 tries\u{1B}"),
            profile("D"),
        ])
        let (_, text) = run(["status"], FakeTransport(statusAnswer: answer))
        #expect(text.outText == """
        Helper ready

        Profile A: Failed
          id: A
          Reconnecting, try 2 of 5, in 5 s

        Profile B: Failed
          id: B
          Reconnecting, try 3 of 5

        Profile C: Failed
          id: C
          Gave up after 5 tries\u{FFFD}

        Profile D: Failed
          id: D

        """)

        let (_, json) = run(["status", "--json"], FakeTransport(statusAnswer: answer))
        let root = try #require(JSONSerialization.jsonObject(with: Data(json.outText.utf8)) as? [String: Any])
        let profiles = try #require(root["profiles"] as? [[String: Any]])
        let waiting = try #require(profiles[0]["reconnect"] as? [String: Any])
        #expect(waiting.keys.sorted() == ["limit", "secondsToNext", "text", "try"])
        #expect(waiting["try"] as? Int == 2)
        #expect(waiting["limit"] as? Int == 5)
        #expect(waiting["secondsToNext"] as? Int == 5)
        let running = try #require(profiles[1]["reconnect"] as? [String: Any])
        #expect(running.keys.sorted() == ["limit", "text", "try"])
        #expect(profiles[2]["reconnect"] == nil)
        #expect((profiles[2]["reconnectStopped"] as? String)?.hasPrefix("Gave up") == true)
        #expect(profiles[3].keys.allSatisfy { !$0.hasPrefix("reconnect") })
    }

    @Test("status --refresh asks for the fresh reading and prints it; plain status never does")
    func refreshRoutesToFreshStatus() throws {
        let cached = ControlStatus(app: ControlAppStatus(store: "ready", helperText: "Needs approval", helper: "approvalRequired"), profiles: [])
        let fresh = ControlStatus(
            app: ControlAppStatus(store: "ready", helperText: "Helper ready", helper: "ready", helperFresh: true), profiles: []
        )
        let transport = FakeTransport(statusAnswer: cached, freshAnswer: fresh)
        let (refreshExit, refreshed) = run(["status", "--refresh", "--json"], transport)
        #expect(refreshExit == .success)
        #expect(try JSONDecoder().decode(ControlStatus.self, from: Data(refreshed.outText.utf8)) == fresh)
        let (plainExit, plain) = run(["status", "--json"], FakeTransport(statusAnswer: cached))
        #expect(plainExit == .success)
        #expect(try JSONDecoder().decode(ControlStatus.self, from: Data(plain.outText.utf8)) == cached)
        #expect(!plain.outText.contains("helperFresh"))
    }

    @Test("follow --json writes one compact document per line")
    func followJSONLines() throws {
        let logs = ControlLogs(profiles: [ControlProfileLog(id: "p-1", name: "Profile 1", lines: ["a"])])
        let (exit, output) = run(["logs", "-f", "--json"], FakeTransport(logsAnswer: logs, events: [Fixture.event("b")]))
        #expect(exit == .success)
        let lines = output.outText.split(separator: "\n", omittingEmptySubsequences: false)
        #expect(lines.count == 3)
        #expect(lines.last == "")
        #expect(try JSONDecoder().decode(ControlLogs.self, from: Data(lines[0].utf8)) == logs)
        #expect(try JSONDecoder().decode(ControlLogEvent.self, from: Data(lines[1].utf8)) == Fixture.event("b"))
    }

    @Test("hostile names and lines reach the terminal with every control replaced by U+FFFD")
    func terminalSanitization() {
        let profile = ControlProfileStatus(
            id: hostile, name: hostile, backend: "openConnect", state: "connected", stateText: hostile,
            cleanup: ControlCleanup(scope: "leaseRelease", retryable: false, failures: [hostile]),
            connection: ControlConnection(
                interface: hostile, reconnecting: true,
                settings: [ControlSettingRow(group: "host", id: "x", title: hostile, values: [hostile])],
                settingsOverflow: true
            )
        )
        let status = CLIRender.text(ControlStatus(app: ControlAppStatus(store: hostile, helperText: hostile), profiles: [profile]))
        let logs = CLIRender.text(ControlLogs(profiles: [ControlProfileLog(id: "p", name: hostile, lines: [hostile])]), following: false)
        let event = CLIRender.text(ControlLogEvent(id: "p", name: hostile, lines: [hostile]))
        for rendered in [status, logs, event] {
            #expect(rendered.contains(hostileCleaned))
            #expect(rawControls(rendered).isEmpty, "\(rawControls(rendered))")
        }
        // Every hostile field appears cleaned: status shows nine of them.
        #expect(status.components(separatedBy: hostileCleaned).count - 1 == 9)
        #expect(event == "[\(hostileCleaned)] \(hostileCleaned)\n")
    }

    @Test("follow markers for dropped updates, a new attempt, skipped and missing lines each appear once")
    func followMarkers() {
        let event = ControlLogEvent(
            id: "p-1", name: "Profile 1", lines: ["l1"], skippedLines: 2, helperLinesMayBeMissing: true,
            droppedFrames: 3, attemptEnded: true, attemptStarted: true
        )
        let text = CLIRender.text(event)
        #expect(text == """
        [Profile 1] -- 3 updates were dropped because output fell behind --
        [Profile 1] -- attempt ended --
        [Profile 1] -- new attempt --
        [Profile 1] -- 2 lines arrived too fast and were not retained --
        [Profile 1] -- some helper lines may be missing --
        [Profile 1] l1

        """)
        for marker in ["were dropped", "attempt ended", "new attempt", "were not retained", "may be missing"] {
            #expect(text.components(separatedBy: marker).count == 2, "\(marker)")
        }
        #expect(CLIRender.text(Fixture.event("plain")) == "[Profile 1] plain\n")
    }

    @Test("logs text distinguishes an empty retained window from an empty follow start")
    func logsEmptyText() {
        let logs = ControlLogs(profiles: [ControlProfileLog(id: "p", name: "P", lines: [])])
        #expect(CLIRender.text(logs, following: false) == "== P ==\n(no diagnostic lines for the current attempt)\n")
        #expect(CLIRender.text(logs, following: true) == "== P ==\n(no lines yet)\n")
        #expect(CLIRender.text(ControlLogs(profiles: []), following: false) == "No profiles.\n")
    }
}

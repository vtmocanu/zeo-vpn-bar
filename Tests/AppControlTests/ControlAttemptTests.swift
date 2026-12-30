import AppControl
import Darwin
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// PRD #20 M2: connects that name their attempt, a disconnect of one named
/// attempt, and a quit that checks a named attempt first. Each is its own
/// operation, so the legacy requests keep their bytes and an app built
/// before them refuses them unread.
@Suite("Control: attempt tokens", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlAttemptTests {
    static let named = "0b7c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"
    static let other = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"

    static func event(_ state: String, attempt: String? = nil, input: String? = nil) -> ControlStateEvent {
        ControlStateEvent(
            id: "p-1", name: "Profile A", state: state, stateText: state.capitalized, inputRequest: input, attempt: attempt
        )
    }

    // MARK: Codec

    @Test("the three tracked requests survive encode then decode, and only they carry an attempt")
    func trackedRequestRoundTrip() throws {
        let requests = [
            ControlRequest(operation: .connectTracked, profile: "Profile A"),
            ControlRequest(operation: .disconnectAttempt, profile: "Profile A", attempt: Self.named),
            ControlRequest(operation: .quitGuarded, attempt: Self.named),
        ]
        for request in requests {
            #expect(try ControlCodec.decodeRequest(ControlCodec.encode(request)) == request)
        }
        #expect(requests[0].isStream && requests[1].isStream && !requests[2].isStream)
    }

    @Test("golden: the tracked requests encode to exactly these bytes")
    func goldenTrackedRequests() throws {
        func text(_ request: ControlRequest) throws -> String { String(decoding: try ControlCodec.encode(request), as: UTF8.self) }
        #expect(try text(ControlRequest(operation: .connectTracked, profile: "A"))
            == #"{"operation":"connectTracked","profile":"A","version":1}"#)
        #expect(try text(ControlRequest(operation: .disconnectAttempt, profile: "A", attempt: Self.named))
            == #"{"attempt":""# + Self.named + #"","operation":"disconnectAttempt","profile":"A","version":1}"#)
        #expect(try text(ControlRequest(operation: .quitGuarded, attempt: Self.named))
            == #"{"attempt":""# + Self.named + #"","operation":"quitGuarded","version":1}"#)
    }

    @Test("golden: the legacy requests keep their bytes", arguments: [
        (ControlRequest(operation: .connect, profile: "A"), #"{"operation":"connect","profile":"A","version":1}"#),
        (ControlRequest(operation: .disconnect, profile: "A"), #"{"operation":"disconnect","profile":"A","version":1}"#),
        (ControlRequest(operation: .quit), #"{"operation":"quit","version":1}"#),
        (ControlRequest(operation: .status, refresh: true), #"{"operation":"status","refresh":true,"version":1}"#),
    ])
    func goldenLegacyRequests(_ request: ControlRequest, _ expected: String) throws {
        #expect(String(decoding: try ControlCodec.encode(request), as: UTF8.self) == expected)
    }

    static let t = named
    @Test("tracked requests are strict: exact keys, a selector where one is taken, a canonical token", arguments: [
        #"{"version":1,"operation":"connectTracked"}"#,
        #"{"version":1,"operation":"connectTracked","profile":""}"#,
        #"{"version":1,"operation":"connectTracked","profile":"A","follow":false}"#,
        #"{"version":1,"operation":"connectTracked","profile":"A","attempt":"\#(t)"}"#,
        #"{"version":1,"operation":"connectTracked","profile":"A","extra":1}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A"}"#,
        #"{"version":1,"operation":"disconnectAttempt","attempt":"\#(t)"}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A","attempt":"\#(t.uppercased())"}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A","attempt":"\#(t.replacingOccurrences(of: "-", with: ""))"}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A","attempt":"{\#(t)}"}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A","attempt":7}"#,
        #"{"version":1,"operation":"disconnectAttempt","profile":"A","attempt":"\#(t)","refresh":true}"#,
        #"{"version":1,"operation":"quitGuarded"}"#,
        #"{"version":1,"operation":"quitGuarded","attempt":null}"#,
        #"{"version":1,"operation":"quitGuarded","attempt":"\#(t)","profile":"A"}"#,
        #"{"version":1,"operation":"quitGuarded","attempt":"not-a-token"}"#,
    ])
    func strictTrackedRequests(_ json: String) {
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(rawBody(json)) }
    }

    @Test("an attempt on any legacy operation is malformed", arguments: ["connect", "disconnect", "quit", "status", "logs"])
    func attemptOnLegacyOperation(_ operation: String) {
        let profile = operation == "connect" || operation == "disconnect" ? #","profile":"A""# : ""
        let json = #"{"version":1,"operation":""# + operation + #"""# + profile + #","attempt":""# + Self.named + #""}"#
        #expect(throws: ControlDecodeError.malformed) { try ControlCodec.decodeRequest(rawBody(json)) }
    }

    /// The operations an app built before PRD #20 knows. Its decoder refuses
    /// any other name as unknownOperation before dispatch, so the new
    /// operations can never reach an older app's handler as a legacy one.
    static let legacyOperations: Set = [
        "status", "logs", "connect", "disconnect", "createProfile", "helperInstall", "helperRemove", "helperResume", "quit",
        "showProfile",
    ]

    @Test("the frozen legacy operation list excludes every operation added since")
    func frozenLegacyList() {
        let added: Set = ["connectTracked", "disconnectAttempt", "quitGuarded", "renameProfile"]
        #expect(Set(ControlRequest.Operation.allCases.map(\.rawValue)) == Self.legacyOperations.union(added))
        #expect(Self.legacyOperations.isDisjoint(with: added))
    }

    @Test("over the socket: an operation outside the decoder's set is refused and never reaches the handler", arguments: [
        "connecttracked", "QuitGuarded", "disconnect_attempt", "reportAttempt",
    ])
    func unknownNeverDispatched(_ name: String) throws {
        let handler = FakeHandler { _ in ControlAnswer(frames: []) }
        let running = try RunningServer(handler: handler)
        let fd = try running.connectRaw()
        defer { close(fd) }
        let body = #"{"version":1,"operation":""# + name + #"","profile":"A","attempt":""# + Self.named + #""}"#
        try ControlFrameIO.write(rawBody(body), to: fd, deadline: .after(seconds: 2))
        #expect(try readResponse(from: fd) == .error(ControlError(.unknownOperation)))
        #expect(handler.requests.get().isEmpty)
    }

    @Test("the new response frames survive encode then decode", arguments: [
        ControlResponse.trackedBegin(event("disconnected"), attempt: named),
        .stateEvent(event("connecting", attempt: named)),
        .actionResult(ControlActionResult(outcome: .reached, state: event("connected", attempt: named), attempt: named)),
        .actionResult(ControlActionResult(outcome: .refused, state: event("disconnected"), message: "no", attempt: named)),
        .actionResult(ControlActionResult(outcome: .staleAttempt, state: event("disconnected"), message: "stale")),
        .quitRefused(ControlQuitRefusal(reason: .busy, message: "busy")),
        .quitRefused(ControlQuitRefusal(reason: .staleAttempt, message: "stale")),
    ])
    func newResponsesRoundTrip(_ response: ControlResponse) throws {
        #expect(try ControlCodec.decodeResponse(ControlCodec.encode(response)) == response)
    }

    @Test("a trackedBegin without a canonical token, or a quitRefused without its refusal, is malformed", arguments: [
        #"{"version":1,"kind":"trackedBegin","state":{"id":"p","name":"A","state":"s","stateText":"S","droppedFrames":0}}"#,
        #"{"version":1,"kind":"trackedBegin","attempt":"x","state":{"id":"p","name":"A","state":"s","stateText":"S","droppedFrames":0}}"#,
        #"{"version":1,"kind":"trackedBegin","attempt":"\#(t)"}"#,
        #"{"version":1,"kind":"quitRefused"}"#,
        #"{"version":1,"kind":"quitRefused","quitRefusal":{"reason":"later","message":"m"}}"#,
    ])
    func malformedNewResponses(_ json: String) {
        #expect(throws: (any Error).self) { try ControlCodec.decodeResponse(rawBody(json)) }
    }

    @Test("golden: a state and a status with no attempt and no lease count omit both keys")
    func goldenOmitsNewKeys() throws {
        let state = String(decoding: try ControlCodec.encode(.stateEvent(Self.event("connecting"))), as: UTF8.self)
        #expect(!state.contains("attempt"))
        let app = ControlAppStatus(store: "ready", helperText: "Ready")
        let status = String(decoding: try ControlCodec.encode(.statusBegin(app, profileCount: 0)), as: UTF8.self)
        #expect(!status.contains("helperLeases"))
        let leased = ControlAppStatus(store: "ready", helperText: "Ready", helper: "ready", helperFresh: true, helperLeases: 0)
        let fresh = try ControlCodec.encode(.statusBegin(leased, profileCount: 0))
        #expect(String(decoding: fresh, as: UTF8.self).contains(#""helperLeases":0"#))
        #expect(try ControlCodec.decodeResponse(fresh) == .statusBegin(leased, profileCount: 0))
    }

    @Test("only canonical lowercase UUIDs are attempt tokens")
    func tokenShape() {
        #expect(ControlContract.isAttemptToken(Self.named))
        #expect(!ControlContract.isAttemptToken(Self.named.uppercased()))
        #expect(!ControlContract.isAttemptToken(String(Self.named.dropLast())))
        #expect(!ControlContract.isAttemptToken(Self.named + "0"))
        #expect(!ControlContract.isAttemptToken(Self.named.replacingOccurrences(of: "-", with: "0")))
        #expect(!ControlContract.isAttemptToken("0b7c1d2e-3f40-4a5b-8c6d-7e8f90a1b2cg"))
        #expect(!ControlContract.isAttemptToken(""))
    }

    // MARK: CLI parsing

    @Test("parsing: the tracked forms", arguments: [
        (["connect", "--json-lines", "Profile A"], CLICommand.connectTracked(profile: "Profile A")),
        (["connect", "Profile A", "--json-lines"], .connectTracked(profile: "Profile A")),
        (["disconnect", "--attempt", named, "Profile A"], .disconnectAttempt(profile: "Profile A", attempt: named, json: false)),
        (["disconnect", "--json", "--attempt", named, "--", "-p"], .disconnectAttempt(profile: "-p", attempt: named, json: true)),
        (["quit", "--expect-attempt", named], .quitGuarded(attempt: named, json: false, timeoutSeconds: 30)),
        (["quit", "--json", "--timeout", "9", "--expect-attempt", named], .quitGuarded(attempt: named, json: true, timeoutSeconds: 9)),
        (["connect", "Profile A"], .connect(profile: "Profile A", json: false)),
        (["quit"], .quit(json: false, timeoutSeconds: 30)),
    ])
    func parsesTracked(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("parsing: wrong tracked forms are usage errors", arguments: [
        ["connect", "--json", "--json-lines", "A"],
        ["connect", "--attempt", named, "A"],
        ["disconnect", "--json-lines", "A"],
        ["disconnect", "--attempt", "A"],
        ["disconnect", "--attempt", named.uppercased(), "A"],
        ["disconnect", "A", "--attempt"],
        ["quit", "--expect-attempt"],
        ["quit", "--expect-attempt", "abc"],
        ["quit", "--attempt", named],
    ])
    func trackedUsageErrors(_ arguments: [String]) {
        guard case .failure = CLIParser.parse(arguments) else {
            Issue.record("parsed: \(arguments)")
            return
        }
    }

    @Test("exit 7 is the stale-attempt status")
    func exitSeven() {
        #expect(CLIExit.staleAttempt.rawValue == 7)
        #expect(CLIRunner.exit(for: .staleAttempt) == .staleAttempt)
    }

    // MARK: Over the socket

    @Test("connect --json-lines: the token first, then each state, then the result, one object per line")
    func trackedConnectLines() throws {
        let handler = FakeHandler { request in
            #expect(request.operation == .connectTracked)
            let queue = ControlFollowQueue()
            queue.push(frame: .stateEvent(Self.event("connecting", attempt: Self.named)))
            queue.push(frame: .stateEvent(Self.event("waitingForAuthentication", attempt: Self.named, input: "challenge-1")))
            queue.finish(with: .actionResult(ControlActionResult(
                outcome: .reached, state: Self.event("connected", attempt: Self.named), attempt: Self.named
            )))
            return ControlAnswer(frames: [.trackedBegin(Self.event("disconnected"), attempt: Self.named)], follow: queue)
        }
        let running = try RunningServer(handler: handler)
        let output = AttemptOutput()
        #expect(CLIRunner.run(["connect", "--json-lines", "Profile A"], transport: running.client, output: output) == .success)
        let lines = output.outText.split(separator: "\n").map(String.init)
        try #require(lines.count == 5)
        let objects = try lines.map { try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]) }
        #expect(objects.map { $0["event"] as? String } == ["accepted", "state", "state", "state", "result"])
        #expect(objects[0]["attempt"] as? String == Self.named)
        #expect(objects[1]["attempt"] == nil, "the begin state is descriptive and names no attempt")
        #expect(objects[2]["attempt"] as? String == Self.named)
        #expect(objects[4]["attempt"] as? String == Self.named)
        #expect(output.errText.contains("needs input in the app"))
    }

    @Test("connect --json-lines: a token that changes mid-answer is a protocol failure", arguments: [
        ControlResponse.stateEvent(event("connecting", attempt: other)),
        .actionResult(ControlActionResult(outcome: .reached, state: event("connected", attempt: named), attempt: other)),
        .actionResult(ControlActionResult(outcome: .reached, state: event("connected", attempt: other), attempt: named)),
        .actionResult(ControlActionResult(outcome: .reached, state: event("connected"))),
    ])
    func trackedTokenMismatch(_ frame: ControlResponse) throws {
        let running = try RunningServer(handler: FakeHandler { _ in
            let queue = ControlFollowQueue()
            if case .stateEvent = frame {
                queue.push(frame: frame)
                queue.finish(with: .actionResult(ControlActionResult(outcome: .reached, state: Self.event("connected"), attempt: Self.named)))
            } else {
                queue.finish(with: frame)
            }
            return ControlAnswer(frames: [.trackedBegin(Self.event("disconnected"), attempt: Self.named)], follow: queue)
        })
        let output = AttemptOutput()
        #expect(CLIRunner.run(["connect", "--json-lines", "A"], transport: running.client, output: output) == .protocolFailure)
    }

    @Test("a begin frame of the wrong kind is a protocol failure, for either connect")
    func wrongBeginKind() throws {
        let tracked = try RunningServer(handler: FakeHandler { _ in
            let queue = ControlFollowQueue()
            queue.finish(with: .actionResult(ControlActionResult(outcome: .reached, state: Self.event("connected"))))
            return ControlAnswer(frames: [.actionBegin(Self.event("disconnected"))], follow: queue)
        })
        #expect(CLIRunner.run(["connect", "--json-lines", "A"], transport: tracked.client, output: AttemptOutput()) == .protocolFailure)
        let plain = try RunningServer(handler: FakeHandler { _ in
            let queue = ControlFollowQueue()
            queue.finish(with: .actionResult(ControlActionResult(outcome: .reached, state: Self.event("connected"))))
            return ControlAnswer(frames: [.trackedBegin(Self.event("disconnected"), attempt: Self.named)], follow: queue)
        })
        #expect(CLIRunner.run(["connect", "A"], transport: plain.client, output: AttemptOutput()) == .protocolFailure)
    }

    @Test("over the socket: an app from before the tracked operations is named as a different version", arguments: [
        ["connect", "--json-lines", "A"], ["disconnect", "--attempt", named, "A"], ["quit", "--expect-attempt", named],
    ])
    func olderApp(_ arguments: [String]) throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.unknownOperation)) })
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: AttemptExit(exits: false))
        let output = AttemptOutput()
        #expect(CLIRunner.run(arguments, transport: client, output: output) == .protocolFailure)
        #expect(output.outText.isEmpty)
        #expect(output.errText.contains("it is a different version"))
    }

    @Test("disconnect --attempt sends the token; staleAttempt exits 7 and reached exits 0", arguments: [
        (ControlActionOutcome.staleAttempt, CLIExit.staleAttempt), (.reached, .success), (.refused, .actionRefused),
    ])
    func disconnectAttempt(_ outcome: ControlActionOutcome, _ expected: CLIExit) throws {
        let handler = FakeHandler { _ in
            let queue = ControlFollowQueue()
            queue.finish(with: .actionResult(ControlActionResult(outcome: outcome, state: Self.event("disconnected"))))
            return ControlAnswer(frames: [.actionBegin(Self.event("connected"))], follow: queue)
        }
        let running = try RunningServer(handler: handler)
        let output = AttemptOutput()
        #expect(CLIRunner.run(["disconnect", "--attempt", Self.named, "Profile A"], transport: running.client, output: output) == expected)
        #expect(handler.requests.get() == [ControlRequest(operation: .disconnectAttempt, profile: "Profile A", attempt: Self.named)])
        if outcome == .staleAttempt { #expect(output.outText.contains("that attempt is not current; nothing changed")) }
    }

    @Test("quit --expect-attempt: busy exits 5, staleAttempt exits 7, and the app is not waited for", arguments: [
        (ControlQuitRefusal.Reason.busy, CLIExit.actionRefused), (.staleAttempt, .staleAttempt),
    ])
    func guardedQuitRefused(_ reason: ControlQuitRefusal.Reason, _ expected: CLIExit) throws {
        let handler = FakeHandler { _ in ControlAnswer(frames: [.quitRefused(ControlQuitRefusal(reason: reason, message: "kept"))]) }
        let running = try RunningServer(handler: handler)
        let exit = AttemptExit(exits: true)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = AttemptOutput()
        #expect(CLIRunner.run(["quit", "--json", "--expect-attempt", Self.named], transport: client, output: output) == expected)
        #expect(handler.requests.get() == [ControlRequest(operation: .quitGuarded, attempt: Self.named)])
        #expect(exit.waits.get() == 0)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(output.outText.utf8)) as? [String: String])
        #expect(object == ["outcome": "refused", "message": "kept", "reason": reason.rawValue])
    }

    @Test("quit --expect-attempt: an accepted quit waits for the app's exit like quit")
    func guardedQuitAccepted() throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: [.quitAccepted]) })
        let exit = AttemptExit(exits: true)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = AttemptOutput()
        #expect(CLIRunner.run(["quit", "--expect-attempt", Self.named], transport: client, output: output) == .success)
        #expect(output.outText == "Zeo VPN Bar: quit\n")
        #expect(exit.waits.get() == 1)
    }

    @Test("quit --expect-attempt: a close without acceptance is unconfirmed (75), even when the app then exits", arguments: [false, true])
    func guardedQuitCloseWithoutAnswer(_ json: Bool) throws {
        let running = try RunningServer(handler: FakeHandler { _ in ControlAnswer(frames: []) })
        let exit = AttemptExit(exits: true)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = AttemptOutput()
        let arguments = ["quit", "--expect-attempt", Self.named] + (json ? ["--json"] : [])
        #expect(CLIRunner.run(arguments, transport: client, output: output) == .tryAgain)
        #expect(exit.waits.get() == 0, "the exit is not taken as the guarded quit's confirmation")
        if json {
            let object = try #require(try JSONSerialization.jsonObject(with: Data(output.outText.utf8)) as? [String: String])
            #expect(object["outcome"] == "unconfirmed")
            #expect(object["message"]?.contains("without accepting the guarded quit") == true)
        } else {
            #expect(output.outText.hasPrefix("Zeo VPN Bar: quit not confirmed\n"))
        }
    }

    @Test("quit --expect-attempt: a timedOut answer is unconfirmed (75), not busy, and the app is not waited for")
    func guardedQuitTimedOutAnswer() throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.timedOut)) })
        let exit = AttemptExit(exits: true)
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: exit)
        let output = AttemptOutput()
        #expect(CLIRunner.run(["quit", "--json", "--expect-attempt", Self.named], transport: client, output: output) == .tryAgain)
        #expect(exit.waits.get() == 0)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(output.outText.utf8)) as? [String: String])
        #expect(object["outcome"] == "unconfirmed")
        #expect(object["message"]?.contains("without accepting the guarded quit") == true)
        #expect(output.errText.isEmpty)
    }

    @Test("a quitRefused answer to a plain quit is a protocol failure")
    func plainQuitNeverRefused() throws {
        let running = try RunningServer(handler: FakeHandler { _ in
            ControlAnswer(frames: [.quitRefused(ControlQuitRefusal(reason: .busy, message: "m"))])
        })
        let client = ControlSocketClient(location: running.location, answerTimeoutSeconds: 30, exitWatcher: AttemptExit(exits: true))
        #expect(CLIRunner.run(["quit"], transport: client, output: AttemptOutput()) == .protocolFailure)
    }
}

private final class AttemptExit: ControlProcessExitWatching, ControlProcessExitWatch, @unchecked Sendable {
    let exits: Bool
    let waits = Locked(0)

    init(exits: Bool) { self.exits = exits }

    func watch(_ pid: pid_t) throws(ControlClientError) -> any ControlProcessExitWatch { self }

    func wait(until deadline: ControlDeadline) throws(ControlClientError) {
        waits.mutate { $0 += 1 }
        if !exits { throw .timedOut }
    }
}

private final class AttemptOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

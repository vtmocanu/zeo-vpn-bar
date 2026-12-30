import AppControl
import Foundation
import Testing
@testable import ZeoVPNCLICore

/// Issue #86: `zeovpn profile rename`'s wire form, parsing, output and exit
/// statuses.
@Suite("Control and CLI: profile rename", .offCooperativePool, .timeLimit(.minutes(1)))
struct ControlRenameProfileTests {
    static let renamed = ControlProfileRenamed(id: "p-1", name: "Profile B", nameShared: false)

    static func isMalformed(_ text: String) -> Bool {
        do {
            _ = try ControlCodec.decodeRequest(Data(text.utf8))
            return false
        } catch {
            return (error as? ControlDecodeError) == .malformed
        }
    }

    // MARK: Codec

    @Test("the request is the envelope, one selector and the new name, and round trips with its answer")
    func roundTrips() throws {
        let request = ControlRequest(operation: .renameProfile, profile: "Profile A", newName: " Profile B ")
        #expect(!request.isStream)
        let body = try ControlCodec.encode(request)
        #expect(String(decoding: body, as: UTF8.self)
            == #"{"newName":" Profile B ","operation":"renameProfile","profile":"Profile A","version":1}"#)
        #expect(try ControlCodec.decodeRequest(body) == request)
        let response = ControlResponse.profileRenamed(Self.renamed)
        #expect(try ControlCodec.decodeResponse(ControlCodec.encode(response)) == response)
    }

    @Test("a request with a missing, empty, wrong, extra or repeated key is malformed", arguments: [
        #"{"version":1,"operation":"renameProfile"}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A"}"#,
        #"{"version":1,"operation":"renameProfile","newName":"B"}"#,
        #"{"version":1,"operation":"renameProfile","profile":"","newName":"B"}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":""}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":null}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":7}"#,
        #"{"version":1,"operation":"renameProfile","profile":7,"newName":"B"}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":"B","password":"x"}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":"B","follow":false}"#,
        #"{"version":1,"operation":"renameProfile","profile":"A","newName":"B","newName":"C"}"#,
        #"{"version":1,"operation":"showProfile","profile":"A","newName":"B"}"#,
        #"{"version":1,"operation":"connect","profile":"A","newName":"B"}"#,
        #"{"version":1,"operation":"status","newName":"B"}"#,
    ])
    func strictEnvelope(_ text: String) {
        #expect(Self.isMalformed(text))
    }

    @Test("the selector and the new name are accepted up to their bounds, and not above")
    func bounds() throws {
        func request(_ selector: Int, _ name: Int) -> String {
            #"{"version":1,"operation":"renameProfile","profile":""# + String(repeating: "a", count: selector)
                + #"","newName":""# + String(repeating: "b", count: name) + #""}"#
        }
        let selector = ControlContract.maximumSelectorBytes, name = ControlContract.maximumSpecFieldBytes
        #expect(try ControlCodec.decodeRequest(Data(request(selector, name).utf8)).newName?.count == name)
        #expect(Self.isMalformed(request(selector + 1, name)))
        #expect(Self.isMalformed(request(selector, name + 1)))
    }

    // MARK: CLI

    @Test("profile rename parses", arguments: [
        (["profile", "rename", "A", "B"], CLICommand.profileRename(profile: "A", newName: "B", json: false)),
        (["profile", "rename", "--json", "A", "B"], .profileRename(profile: "A", newName: "B", json: true)),
        (["profile", "rename", "A", "--", "-dash"], .profileRename(profile: "A", newName: "-dash", json: false)),
        (["profile", "rename", "--json", "--", "-a", "--json"], .profileRename(profile: "-a", newName: "--json", json: true)),
    ])
    func parses(_ arguments: [String], _ expected: CLICommand) {
        #expect(CLIParser.parse(arguments) == .success(expected))
    }

    @Test("profile rename misuse is refused before anything is sent", arguments: [
        ["profile", "rename"], ["profile", "rename", "A"], ["profile", "rename", "A", "B", "C"],
        ["profile", "rename", "A", ""], ["profile", "rename", "", "B"], ["profile", "rename", "A", "-dash"],
        ["profile", "rename", String(repeating: "a", count: 257), "B"],
        ["profile", "rename", "A", String(repeating: "b", count: 1025)],
    ])
    func misuse(_ arguments: [String]) {
        let transport = RenameTransport(Self.renamed), output = RenameOutput()
        #expect(CLIRunner.run(arguments, transport: transport, output: output) == .usage)
        #expect(transport.asked.isEmpty)
    }

    @Test("text output names the profile by its new name and its ID")
    func text() {
        let transport = RenameTransport(Self.renamed), output = RenameOutput()
        #expect(CLIRunner.run(["profile", "rename", "Profile A", "Profile B"], transport: transport, output: output) == .success)
        #expect(transport.asked == [["Profile A", "Profile B"]])
        #expect(output.outText == "Profile B: renamed\n  id: p-1\n")
        #expect(output.errText.isEmpty)
    }

    @Test("a shared name succeeds with a warning on standard error, and --json prints the three keys")
    func sharedNameAsJSON() throws {
        let shared = ControlProfileRenamed(id: "p-1", name: "Profile B", nameShared: true), output = RenameOutput()
        #expect(CLIRunner.run(["profile", "rename", "--json", "p-1", "Profile B"], transport: RenameTransport(shared), output: output) == .success)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(output.outText.utf8)) as? [String: Any])
        #expect(Set(object.keys) == ["id", "name", "nameShared"])
        #expect(output.errText == "zeovpn: another profile is also named Profile B; select this one by its ID, p-1.\n")
    }

    @Test("each failure has its exit status", arguments: [
        (ControlClientError.refused(ControlError(.unknownProfile)), CLIExit.unknownProfile),
        (.refused(ControlError(.ambiguousProfile, candidates: ["p-1", "p-2"])), .unknownProfile),
        (.refused(ControlError(.invalidProfile, fieldErrors: [.init(field: "name", message: "no")])), .unknownProfile),
        (.refused(ControlError(.profileRenameRefused, message: "Close the editor.")), .actionRefused),
        (.refused(ControlError(.profileSaveFailed, message: "no")), .saveFailed),
        (.refused(ControlError(.notReady)), .tryAgain),
        (.refused(ControlError(.busy)), .tryAgain),
        (.refused(ControlError(.timedOut)), .tryAgain),
        (.busy, .tryAgain),
        (.timedOut, .tryAgain),
        (.versionMismatch, .protocolFailure),
        (.protocolFailure, .protocolFailure),
        (.appNotRunning, .appNotRunning),
        (.untrustedEndpoint, .untrustedEndpoint),
        (.posix(5), .osError),
    ])
    func failures(_ error: ControlClientError, _ expected: CLIExit) {
        let output = RenameOutput()
        #expect(CLIRunner.run(["profile", "rename", "A", "B"], transport: RenameTransport(error: error), output: output) == expected)
        #expect(output.outText.isEmpty)
        #expect(output.errText.hasPrefix("zeovpn: "))
    }

    @Test("only a failure after which the name may have changed says to look it up by ID", arguments: [
        (ControlClientError.timedOut, true), (.refused(ControlError(.timedOut)), true), (.protocolFailure, true), (.posix(5), true),
        (.refused(ControlError(.profileSaveFailed)), true),
        (.refused(ControlError(.profileRenameRefused)), false), (.refused(ControlError(.busy)), false),
        (.refused(ControlError(.unknownProfile)), false), (.versionMismatch, false), (.appNotRunning, false),
    ])
    func possiblyDone(_ error: ControlClientError, _ possiblyDone: Bool) {
        #expect(CLIRunner.describeRename(error).1.contains("look the profile up by its ID") == possiblyDone)
    }

    @Test("a refused name says that nothing was renamed, and --json prints the field errors")
    func refusedName() throws {
        let error = ControlClientError.refused(ControlError(.invalidProfile, fieldErrors: [.init(field: "name", message: "Enter a name.")]))
        let text = RenameOutput(), json = RenameOutput()
        #expect(CLIRunner.run(["profile", "rename", "A", "B"], transport: RenameTransport(error: error), output: text) == .unknownProfile)
        #expect(text.errText == "zeovpn: the profile was not renamed:\n  name: Enter a name.\n")
        #expect(CLIRunner.run(["profile", "rename", "--json", "A", "B"], transport: RenameTransport(error: error), output: json) == .unknownProfile)
        #expect(json.outText.contains("\"fieldErrors\""))
        #expect(json.errText.isEmpty)
    }

    @Test("over the socket: an app from before the rename is named as a different version")
    func olderApp() throws {
        let running = try RunningServer(handler: FakeHandler { _ in .refusal(ControlError(.unknownOperation)) })
        let output = RenameOutput()
        #expect(CLIRunner.run(["profile", "rename", "A", "B"], transport: running.client, output: output) == .protocolFailure)
        #expect(output.errText == "zeovpn: the running app cannot rename profiles; it is a different version. Use the tool inside the running app.\n")
    }

    @Test("text output cleans terminal controls")
    func cleansControls() {
        let text = CLIRender.text(ControlProfileRenamed(id: "p\u{1B}[2J", name: "N\u{7}", nameShared: true))
            + CLIRender.sharedNameNotice(name: "N\u{7}", id: "p\u{1B}")
        #expect(!text.unicodeScalars.contains { $0.value == 0x1B || $0.value == 0x07 })
    }
}

private final class RenameOutput: CLIOutput {
    var outText = ""
    var errText = ""
    func out(_ text: String) { outText += text }
    func err(_ text: String) { errText += text }
}

private final class RenameTransport: ControlTransport, @unchecked Sendable {
    let renamed: ControlProfileRenamed?
    let error: ControlClientError
    var asked: [[String]] = []

    init(_ renamed: ControlProfileRenamed) {
        self.renamed = renamed
        error = .protocolFailure
    }

    init(error: ControlClientError) {
        renamed = nil
        self.error = error
    }

    func renameProfile(_ selector: String, to newName: String) throws(ControlClientError) -> ControlProfileRenamed {
        asked.append([selector, newName])
        guard let renamed else { throw error }
        return renamed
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
    func showProfile(_ selector: String) throws(ControlClientError) -> ControlProfileSettings { throw .protocolFailure }
    func helper(
        _ operation: ControlRequest.Operation, deadline: ControlDeadline?, progress: (ControlHelperState) -> Bool
    ) throws(ControlClientError) -> ControlHelperResult? { throw .protocolFailure }
    func quit(deadline: ControlDeadline) throws(ControlClientError) { throw .protocolFailure }
}

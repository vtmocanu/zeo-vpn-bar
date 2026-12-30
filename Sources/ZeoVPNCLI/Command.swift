import AppControl
import Foundation

/// A parsed command line.
public enum CLICommand: Equatable, Sendable {
    case help
    case status(json: Bool, refresh: Bool)
    case logs(profile: String?, follow: Bool, json: Bool)
    case connect(profile: String, json: Bool)
    case disconnect(profile: String, json: Bool)
    case profileAdd(spec: ControlProfileSpec, json: Bool)
    case profileShow(profile: String, json: Bool)
    case profileRename(profile: String, newName: String, json: Bool)
    case helperRemove(json: Bool)
    case helperResume(json: Bool)
    case helperInstall(json: Bool, timeoutSeconds: Int, noWait: Bool)
    case quit(json: Bool, timeoutSeconds: Int)
    /// `connect --json-lines PROFILE` (PRD #20): one JSON object per line,
    /// naming the attempt.
    case connectTracked(profile: String)
    /// `disconnect --attempt TOKEN PROFILE` (PRD #20).
    case disconnectAttempt(profile: String, attempt: String, json: Bool)
    /// `quit --expect-attempt TOKEN` (PRD #20).
    case quitGuarded(attempt: String, json: Bool, timeoutSeconds: Int)
}

/// The tool's exit statuses, from sysexits(3) where one fits, so scripts can
/// tell the failures apart.
public enum CLIExit: Int32, CaseIterable, Sendable {
    case success = 0
    /// connect or disconnect: the attempt ended failed. helper: the
    /// operation failed.
    case actionFailed = 2
    /// connect or disconnect: cleanup is still owed (see the app). helper
    /// remove: lease records remain and the helper stays paused.
    case cleanupPending = 3
    /// connect: the attempt ended disconnected without connecting. helper
    /// install: approval is needed in System Settings.
    case endedDisconnected = 4
    /// connect or disconnect: the app would not start the action. profile
    /// add, rename: the app will not do it now. helper: the app will not do
    /// it now.
    case actionRefused = 5
    /// connect or disconnect: the profile was deleted while waiting.
    case profileDeleted = 6
    /// disconnect --attempt, quit --expect-attempt: the named attempt is not
    /// the one the app has (it ended, was replaced, or is not the only
    /// activity). Nothing was changed.
    case staleAttempt = 7
    /// The command line was wrong (EX_USAGE).
    case usage = 64
    /// No profile has that name or ID, the name is ambiguous, or a profile
    /// value was refused (EX_DATAERR).
    case unknownProfile = 65
    /// The app is not running (EX_UNAVAILABLE).
    case appNotRunning = 69
    /// A system call failed (EX_OSERR).
    case osError = 71
    /// profile add: the app could not save the profile, which may or may
    /// not exist. profile rename: the name may or may not have changed
    /// (EX_CANTCREAT).
    case saveFailed = 73
    /// The app is busy, still loading, or slow to answer; retry. quit: the
    /// app did not quit in time (EX_TEMPFAIL).
    case tryAgain = 75
    /// The app answered with something this tool cannot use, or speaks
    /// another protocol version (EX_PROTOCOL).
    case protocolFailure = 76
    /// The endpoint is not private to this user (EX_NOPERM).
    case untrustedEndpoint = 77
}

/// Where the tool writes. The executable supplies the standard streams;
/// tests supply a recorder.
public protocol CLIOutput {
    func out(_ text: String)
    func err(_ text: String)
}

public enum CLIParser {
    public static func parse(_ arguments: [String]) -> Result<CLICommand, CLIUsageError> {
        guard let verb = arguments.first else { return .failure(CLIUsageError("missing command")) }
        var rest = Array(arguments.dropFirst())
        switch verb {
        case "help", "-h", "--help":
            guard rest.isEmpty else { return .failure(CLIUsageError("help takes no arguments")) }
            return .success(.help)
        case "status":
            let json = take("--json", from: &rest)
            let refresh = take("--refresh", from: &rest)
            guard rest.isEmpty else { return .failure(CLIUsageError("unexpected argument: " + CLIText.clean(rest[0]))) }
            return .success(.status(json: json, refresh: refresh))
        case "logs":
            // Options end at the first `--`; what follows is a profile even
            // if it starts with a dash.
            let separator = rest.firstIndex(of: "--")
            let operands = separator.map { Array(rest[($0 + 1)...]) } ?? []
            if let separator { rest = Array(rest[..<separator]) }
            let json = take("--json", from: &rest)
            let follow = take("--follow", from: &rest) || take("-f", from: &rest)
            if let option = rest.first(where: { $0.hasPrefix("-") }) {
                return .failure(CLIUsageError("unknown option: " + CLIText.clean(option)))
            }
            rest += operands
            guard rest.count <= 1 else { return .failure(CLIUsageError("logs takes at most one profile")) }
            if let profile = rest.first {
                guard !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes else {
                    return .failure(CLIUsageError("profile name or ID is empty or too long"))
                }
            }
            return .success(.logs(profile: rest.first, follow: follow, json: json))
        case "connect", "disconnect":
            let separator = rest.firstIndex(of: "--")
            let operands = separator.map { Array(rest[($0 + 1)...]) } ?? []
            if let separator { rest = Array(rest[..<separator]) }
            let json = take("--json", from: &rest)
            let jsonLines = verb == "connect" && take("--json-lines", from: &rest)
            var attempt: String?
            if verb == "disconnect" {
                switch takeAttempt("--attempt", from: &rest) {
                case .success(let token): attempt = token
                case .failure(let error): return .failure(error)
                }
            }
            guard !(json && jsonLines) else { return .failure(CLIUsageError("--json and --json-lines cannot be combined")) }
            if let option = rest.first(where: { $0.hasPrefix("-") }) {
                return .failure(CLIUsageError("unknown option: " + CLIText.clean(option)))
            }
            rest += operands
            guard rest.count == 1, let profile = rest.first else {
                return .failure(CLIUsageError(verb + " takes exactly one profile"))
            }
            guard !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes else {
                return .failure(CLIUsageError("profile name or ID is empty or too long"))
            }
            if jsonLines { return .success(.connectTracked(profile: profile)) }
            if let attempt { return .success(.disconnectAttempt(profile: profile, attempt: attempt, json: json)) }
            return .success(verb == "connect" ? .connect(profile: profile, json: json) : .disconnect(profile: profile, json: json))
        case "helper":
            guard let sub = rest.first, sub == "remove" || sub == "install" || sub == "resume" else {
                return .failure(CLIUsageError(rest.isEmpty ? "helper needs a subcommand: install, remove or resume" : "unknown helper subcommand: " + CLIText.clean(rest[0])))
            }
            rest.removeFirst()
            let json = take("--json", from: &rest)
            if sub == "remove" || sub == "resume" {
                guard rest.isEmpty else { return .failure(CLIUsageError("unexpected argument: " + CLIText.clean(rest[0]))) }
                return .success(sub == "remove" ? .helperRemove(json: json) : .helperResume(json: json))
            }
            let noWait = take("--no-wait", from: &rest)
            var timeout = CLIRunner.defaultHelperTimeoutSeconds
            if let index = rest.firstIndex(of: "--timeout") {
                guard index + 1 < rest.count, let seconds = Int(rest[index + 1]),
                      CLIRunner.helperTimeoutRange.contains(seconds)
                else {
                    return .failure(CLIUsageError("--timeout needs a number of seconds from \(CLIRunner.helperTimeoutRange.lowerBound) to \(CLIRunner.helperTimeoutRange.upperBound)"))
                }
                timeout = seconds
                rest.removeSubrange(index...(index + 1))
            }
            guard rest.isEmpty else { return .failure(CLIUsageError("unexpected argument: " + CLIText.clean(rest[0]))) }
            return .success(.helperInstall(json: json, timeoutSeconds: timeout, noWait: noWait))
        case "quit":
            let json = take("--json", from: &rest)
            let expected: String?
            switch takeAttempt("--expect-attempt", from: &rest) {
            case .success(let token): expected = token
            case .failure(let error): return .failure(error)
            }
            var timeout = CLIRunner.defaultQuitTimeoutSeconds
            if let index = rest.firstIndex(of: "--timeout") {
                guard index + 1 < rest.count, let seconds = Int(rest[index + 1]),
                      CLIRunner.quitTimeoutRange.contains(seconds)
                else {
                    return .failure(CLIUsageError("--timeout needs a number of seconds from \(CLIRunner.quitTimeoutRange.lowerBound) to \(CLIRunner.quitTimeoutRange.upperBound)"))
                }
                timeout = seconds
                rest.removeSubrange(index...(index + 1))
            }
            guard rest.isEmpty else { return .failure(CLIUsageError("unexpected argument: " + CLIText.clean(rest[0]))) }
            if let expected { return .success(.quitGuarded(attempt: expected, json: json, timeoutSeconds: timeout)) }
            return .success(.quit(json: json, timeoutSeconds: timeout))
        case "profile":
            switch rest.first {
            case "add": return parseProfileAdd(Array(rest.dropFirst()))
            case "show": return parseProfileShow(Array(rest.dropFirst()))
            case "rename": return parseProfileRename(Array(rest.dropFirst()))
            default:
                return .failure(CLIUsageError(rest.isEmpty ? "profile needs a subcommand: add, show or rename" : "unknown profile subcommand: " + CLIText.clean(rest[0])))
            }
        default:
            return .failure(CLIUsageError("unknown command: " + CLIText.clean(verb)))
        }
    }

    /// `profile show [--json] PROFILE`, with `--` before a profile that starts
    /// with a dash, as for connect.
    static func parseProfileShow(_ arguments: [String]) -> Result<CLICommand, CLIUsageError> {
        var rest = arguments
        let separator = rest.firstIndex(of: "--")
        let operands = separator.map { Array(rest[($0 + 1)...]) } ?? []
        if let separator { rest = Array(rest[..<separator]) }
        let json = take("--json", from: &rest)
        if let option = rest.first(where: { $0.hasPrefix("-") }) {
            return .failure(CLIUsageError("unknown option: " + CLIText.clean(option)))
        }
        rest += operands
        guard rest.count == 1, let profile = rest.first else {
            return .failure(CLIUsageError("profile show takes exactly one profile"))
        }
        guard !profile.isEmpty, profile.utf8.count <= ControlContract.maximumSelectorBytes else {
            return .failure(CLIUsageError("profile name or ID is empty or too long"))
        }
        return .success(.profileShow(profile: profile, json: json))
    }

    /// `profile rename [--json] PROFILE NEW-NAME`. The app checks the name as
    /// the editor does.
    static func parseProfileRename(_ arguments: [String]) -> Result<CLICommand, CLIUsageError> {
        var rest = arguments
        let separator = rest.firstIndex(of: "--")
        let operands = separator.map { Array(rest[($0 + 1)...]) } ?? []
        if let separator { rest = Array(rest[..<separator]) }
        let json = take("--json", from: &rest)
        if let option = rest.first(where: { $0.hasPrefix("-") }) {
            return .failure(CLIUsageError("unknown option: " + CLIText.clean(option)))
        }
        rest += operands
        guard rest.count == 2 else {
            return .failure(CLIUsageError("profile rename takes one profile and its new name"))
        }
        guard !rest[0].isEmpty, rest[0].utf8.count <= ControlContract.maximumSelectorBytes else {
            return .failure(CLIUsageError("profile name or ID is empty or too long"))
        }
        guard !rest[1].isEmpty, rest[1].utf8.count <= ControlContract.maximumSpecFieldBytes else {
            return .failure(CLIUsageError("the new name is empty or too long"))
        }
        return .success(.profileRename(profile: rest[0], newName: rest[1], json: json))
    }

    /// `profile add [options] NAME`. Values are passed as typed; the app
    /// validates them as the editor does. Nothing here takes a secret.
    static func parseProfileAdd(_ arguments: [String]) -> Result<CLICommand, CLIUsageError> {
        var json = false
        var engineProtocol: String?
        var gpEntry: String?
        var authGroup: String?
        var username: String?
        var endpoints: [ControlProfileSpec.Endpoint] = []
        var pins: [String] = []
        var operands: [String] = []
        var index = 0
        func value(_ option: String) -> Result<String, CLIUsageError> {
            index += 1
            // A missing value must not swallow the next option: `--username --json`
            // would save "--json", and `--username --password=...` would save a secret.
            guard index < arguments.count, !arguments[index].hasPrefix("-") else {
                return .failure(CLIUsageError(option + " needs a value"))
            }
            return .success(arguments[index])
        }
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "--" {
                operands += arguments[(index + 1)...]
                break
            }
            switch argument {
            case "--json": json = true
            case "--protocol", "--gp-entry", "--group", "--username", "--endpoint", "--pin":
                let given: String
                switch value(argument) {
                case .success(let text): given = text
                case .failure(let error): return .failure(error)
                }
                switch argument {
                case "--protocol":
                    switch given {
                    case "anyconnect": engineProtocol = "anyConnect"
                    case "globalprotect": engineProtocol = "globalProtect"
                    default: return .failure(CLIUsageError("--protocol must be anyconnect or globalprotect"))
                    }
                case "--gp-entry": gpEntry = given
                case "--group": authGroup = given
                case "--username": username = given
                case "--endpoint": endpoints.append(endpoint(given))
                default: pins.append(given)
                }
            default:
                // Never echo it: a mistyped option may carry a secret (`--password=...`).
                if argument.hasPrefix("-") { return .failure(CLIUsageError("unknown option; profile add takes --protocol, --gp-entry, --group, --username, --endpoint, --pin and --json")) }
                operands.append(argument)
            }
            index += 1
        }
        guard operands.count == 1, let name = operands.first else {
            return .failure(CLIUsageError("profile add takes exactly one profile name"))
        }
        guard let engineProtocol else { return .failure(CLIUsageError("profile add needs --protocol anyconnect or globalprotect")) }
        let spec = ControlProfileSpec(
            name: name, engineProtocol: engineProtocol, gpEntry: gpEntry, authGroup: authGroup,
            username: username, endpoints: endpoints, serverPins: pins
        )
        guard spec.isWithinTransportCeilings else {
            return .failure(CLIUsageError(
                "a value is longer than \(ControlContract.maximumSpecFieldBytes) bytes, or there are more than "
                    + "\(ControlContract.maximumSpecEndpoints) endpoints or \(ControlContract.maximumSpecPins) pins"
            ))
        }
        guard let body = try? ControlCodec.encode(ControlRequest(operation: .createProfile, profileSpec: spec)),
              body.count <= ControlContract.maximumRequestBytes
        else {
            return .failure(CLIUsageError("the profile is too large to send (over \(ControlContract.maximumRequestBytes) bytes)"))
        }
        return .success(.profileAdd(spec: spec, json: json))
    }

    /// `HOST`, `HOST:PORT`, `[IPV6]` or `[IPV6]:PORT`; a bare IPv6 address
    /// is a host. The port defaults to 443, as in the editor.
    static func endpoint(_ text: String) -> ControlProfileSpec.Endpoint {
        if text.hasPrefix("["), let close = text.firstIndex(of: "]") {
            let host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(after: close)...]
            if rest.isEmpty { return .init(host: host, port: "443") }
            if rest.hasPrefix(":") { return .init(host: host, port: String(rest.dropFirst())) }
            return .init(host: text, port: "443")
        }
        let parts = text.split(separator: ":", omittingEmptySubsequences: false)
        if parts.count == 2 { return .init(host: String(parts[0]), port: String(parts[1])) }
        return .init(host: text, port: "443")
    }

    /// `flag TOKEN`, where TOKEN is an attempt token as `connect --json-lines`
    /// prints it; nil when the flag is absent.
    private static func takeAttempt(_ flag: String, from arguments: inout [String]) -> Result<String?, CLIUsageError> {
        guard let index = arguments.firstIndex(of: flag) else { return .success(nil) }
        guard index + 1 < arguments.count, ControlContract.isAttemptToken(arguments[index + 1]) else {
            return .failure(CLIUsageError(flag + " needs an attempt token as connect --json-lines prints it"))
        }
        let token = arguments[index + 1]
        arguments.removeSubrange(index...(index + 1))
        return .success(token)
    }

    private static func take(_ flag: String, from arguments: inout [String]) -> Bool {
        guard let index = arguments.firstIndex(of: flag) else { return false }
        arguments.remove(at: index)
        return true
    }
}

public struct CLIUsageError: Error, Equatable, Sendable {
    public let message: String
    init(_ message: String) { self.message = message }
}

/// Runs one command against the app.
public enum CLIRunner {
    public static let usage = """
    usage: zeovpn status [--json] [--refresh]
           zeovpn logs [--follow] [--json] [PROFILE]
           zeovpn connect [--json | --json-lines] PROFILE
           zeovpn disconnect [--json] [--attempt TOKEN] PROFILE
           zeovpn profile add [--json] --protocol anyconnect|globalprotect
                  [--gp-entry portal|gateway] [--group GROUP] [--username USER]
                  --endpoint HOST[:PORT]... --pin pin-sha256:...  NAME
           zeovpn profile show [--json] PROFILE
           zeovpn profile rename [--json] PROFILE NEW-NAME
           zeovpn helper install [--json] [--timeout SECONDS] [--no-wait]
           zeovpn helper remove [--json]
           zeovpn helper resume [--json]
           zeovpn quit [--json] [--timeout SECONDS] [--expect-attempt TOKEN]

    PROFILE is a profile ID or its exact display name. The app must be running.
    status --refresh makes the app read the helper afresh before answering,
    instead of reporting its last reading; it only reads.
    connect and disconnect wait for the final state; any password or sign-in
    answer is entered in the app, never here. Ctrl-C stops waiting only.
    connect --json-lines prints one JSON object per line: the token of the
    attempt the connect asked for, then each state, then the result.
    disconnect --attempt TOKEN disconnects only that attempt; if it is no
    longer the profile's current attempt, nothing changes (exit 7).
    profile add creates a profile as the editor's Save does; passwords and
    certificates are added in the app, never here.
    profile show prints a profile's settings that are not secret; it never
    says whether a password is saved.
    profile rename changes only the name, also while the profile is connected.
    It stops an automatic reconnect that is waiting for its next try, and is
    refused while the profile is open in the editor (exit 5).
    helper install does what the app's Install Helper does and waits until the
    helper is ready; approval, if macOS asks for it, is given in System
    Settings. --no-wait stops at that point instead (exit 4). A helper that
    was already registered and does not answer is not waited for: install
    ends refused (exit 5) and says how to restart it. A helper installed again
    after a removal comes back paused: install ends refused (exit 5), and
    helper resume makes it ready.
    helper remove does what the app's Remove Helper does and is refused while
    any profile has an attempt.
    helper resume does what the app's Resume Helper does: a paused helper
    becomes ready (exit 0, also when it was not paused).
    quit quits the app as its menu's Quit does and waits until the app has
    exited (by default up to 30 seconds). With --expect-attempt TOKEN it
    quits only while that attempt is the only one and waits for a sign-in
    answer, and nothing else is active or owes cleanup: otherwise the app
    keeps running (exit 7, or exit 5 when another quit or a helper removal
    is under way).
    """

    public static func run(_ arguments: [String], transport: any ControlTransport, output: any CLIOutput) -> CLIExit {
        let command: CLICommand
        switch CLIParser.parse(arguments) {
        case .success(let parsed): command = parsed
        case .failure(let error):
            output.err("zeovpn: " + error.message + "\n" + usage + "\n")
            return .usage
        }
        do {
            switch command {
            case .help:
                output.out(usage + "\n")
            case .status(let json, let refresh):
                let status = try refresh ? transport.freshStatus() : transport.status()
                output.out(json ? CLIRender.json(status) : CLIRender.text(status))
            case .logs(let profile, let follow, let json):
                if follow {
                    try transport.followLogs(
                        profile: profile,
                        initial: { output.out(json ? CLIRender.jsonLine($0) : CLIRender.text($0, following: true)) },
                        event: { output.out(json ? CLIRender.jsonLine($0) : CLIRender.text($0)) }
                    )
                } else {
                    let logs = try transport.logs(profile: profile)
                    output.out(json ? CLIRender.json(logs) : CLIRender.text(logs, following: false))
                }
            case .connect(let profile, let json), .disconnect(let profile, let json):
                let operation: ControlRequest.Operation
                if case .connect = command { operation = .connect } else { operation = .disconnect }
                var noticed = Set<String>()
                let result = try transport.action(operation, profile: profile) { state in
                    if !json { output.out(CLIRender.progress(state)) }
                    if let request = state.inputRequest, noticed.insert(request).inserted {
                        output.err(CLIRender.inputNotice(state))
                    }
                }
                if json { output.out(CLIRender.json(result)) } else { output.out(CLIRender.text(result)) }
                return exit(for: result.outcome)
            case .profileAdd(let spec, let json):
                return addProfile(spec, json: json, transport: transport, output: output)
            case .profileShow(let profile, let json):
                return showProfile(profile, json: json, transport: transport, output: output)
            case .profileRename(let profile, let newName, let json):
                return renameProfile(profile, to: newName, json: json, transport: transport, output: output)
            case .helperRemove(let json), .helperResume(let json):
                let operation: ControlRequest.Operation
                if case .helperRemove = command { operation = .helperRemove } else { operation = .helperResume }
                let answer = try transport.helper(operation, deadline: nil) { state in
                    if !json { output.out(CLIRender.progress(state)) }
                    return true
                }
                guard let result = answer else {
                    // Remove and resume never stop early; a nil answer is a
                    // broken exchange.
                    let (exit, message) = describe(.protocolFailure)
                    output.err("zeovpn: " + message + "\n")
                    return exit
                }
                output.out(json ? CLIRender.json(result) : CLIRender.text(result))
                return exit(for: result)
            case .helperInstall(let json, let timeout, let noWait):
                return installHelper(json: json, timeoutSeconds: timeout, noWait: noWait, transport: transport, output: output)
            case .quit(let json, let timeout):
                return quit(json: json, timeoutSeconds: timeout, transport: transport, output: output)
            case .connectTracked(let profile):
                return connectTracked(profile, transport: transport, output: output)
            case .disconnectAttempt(let profile, let attempt, let json):
                return disconnectAttempt(profile, attempt: attempt, json: json, transport: transport, output: output)
            case .quitGuarded(let attempt, let json, let timeout):
                return quit(json: json, timeoutSeconds: timeout, expecting: attempt, transport: transport, output: output)
            }
            return .success
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    static func addProfile(_ spec: ControlProfileSpec, json: Bool, transport: any ControlTransport, output: any CLIOutput) -> CLIExit {
        do {
            let created = try transport.createProfile(spec)
            output.out(json ? CLIRender.json(created) : CLIRender.text(created))
            if created.nameShared { output.err(CLIRender.sharedNameNotice(name: created.name, id: created.id)) }
            return .success
        } catch {
            if case .refused(let refusal) = error, refusal.code == .invalidProfile {
                if json { output.out(CLIRender.json(refusal)) } else { output.err(CLIRender.text(fieldErrors: refusal.fieldErrors ?? [])) }
                return .unknownProfile
            }
            let (exit, message) = describeCreate(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    static func showProfile(_ selector: String, json: Bool, transport: any ControlTransport, output: any CLIOutput) -> CLIExit {
        do throws(ControlClientError) {
            let settings = try transport.showProfile(selector)
            output.out(json ? CLIRender.json(settings) : CLIRender.text(settings))
            return .success
        } catch .versionMismatch {
            output.err("zeovpn: the running app cannot show profiles; it is a different version. Use the tool inside the running app.\n")
            return .protocolFailure
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    static func renameProfile(
        _ selector: String, to newName: String, json: Bool, transport: any ControlTransport, output: any CLIOutput
    ) -> CLIExit {
        do throws(ControlClientError) {
            let renamed = try transport.renameProfile(selector, to: newName)
            output.out(json ? CLIRender.json(renamed) : CLIRender.text(renamed))
            if renamed.nameShared { output.err(CLIRender.sharedNameNotice(name: renamed.name, id: renamed.id)) }
            return .success
        } catch {
            if case .refused(let refusal) = error, refusal.code == .invalidProfile {
                if json {
                    output.out(CLIRender.json(refusal))
                } else {
                    output.err(CLIRender.text(fieldErrors: refusal.fieldErrors ?? [], heading: "the profile was not renamed"))
                }
                return .unknownProfile
            }
            let (exit, message) = describeRename(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    /// A rename that may have reached the store says how to find out. The ID,
    /// because the profile may have either name.
    static let checkRenameBeforeRetry = " The name may or may not have changed: look the profile up by its ID in zeovpn status before trying again."

    static func describeRename(_ error: ControlClientError) -> (CLIExit, String) {
        switch error {
        case .refused(let refusal):
            switch refusal.code {
            case .profileRenameRefused:
                return (.actionRefused, "the app will not rename the profile now: " + CLIText.clean(refusal.message ?? "no reason given."))
            case .profileSaveFailed:
                return (.saveFailed, "the app could not save the new name: " + CLIText.clean(refusal.message ?? "no reason given.") + checkRenameBeforeRetry)
            case .timedOut:
                return (.tryAgain, "the app did not finish in time." + checkRenameBeforeRetry)
            default:
                return describe(error)
            }
        case .versionMismatch:
            return (.protocolFailure, "the running app cannot rename profiles; it is a different version. Use the tool inside the running app.")
        case .timedOut:
            return (.tryAgain, "the app did not answer in time." + checkRenameBeforeRetry)
        case .protocolFailure:
            return (.protocolFailure, "the app's answer could not be read." + checkRenameBeforeRetry)
        case .posix(let code):
            return (.osError, "a system call failed (errno \(code))." + checkRenameBeforeRetry)
        default:
            return describe(error)
        }
    }

    public static let defaultHelperTimeoutSeconds = 300
    public static let helperTimeoutRange = 1...3600

    /// Where macOS asks for the helper's approval.
    static let approvalNotice = "zeovpn: approve Zeo VPN Bar in System Settings > General > Login Items & Extensions; the helper is installed once approved.\n"

    static func installHelper(
        json: Bool, timeoutSeconds: Int, noWait: Bool, transport: any ControlTransport, output: any CLIOutput
    ) -> CLIExit {
        var shown: ControlHelperState?
        /// The last state the app read for this command; the first state it
        /// sends is its earlier reading, which may be stale, so it never
        /// decides an exit status.
        var fresh: ControlHelperState?
        var begun = false
        var noticed = false
        let result: ControlHelperResult
        do throws(ControlClientError) {
            let answer = try transport.helper(.helperInstall, deadline: .after(seconds: timeoutSeconds)) { state in
                if !json, state != shown { output.out(CLIRender.progress(state)) }
                shown = state
                guard begun else {
                    begun = true
                    return true
                }
                fresh = state
                guard state.state == "approvalRequired" else { return true }
                if !noticed {
                    noticed = true
                    output.err(approvalNotice)
                }
                return !noWait
            }
            result = answer ?? ControlHelperResult(
                outcome: .approvalRequired, helper: fresh, message: "Approval is needed in System Settings."
            )
        } catch .timedOut {
            result = ControlHelperResult(outcome: .timedOut, helper: fresh, message: "The helper was not ready in time.")
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
        output.out(json ? CLIRender.json(result) : CLIRender.text(result))
        return exit(for: result)
    }

    public static let defaultQuitTimeoutSeconds = 30
    public static let quitTimeoutRange = 1...300

    /// Exit 0 once the app's process is gone (also when the app closed the
    /// connection without answering but then exited), 75 when it did not
    /// quit in time or closed without answering and was still running at the
    /// deadline; any other failure as for the other commands.
    /// With `expecting`, exit 5 or 7 when the app refused the quit and keeps
    /// running.
    static func quit(
        json: Bool, timeoutSeconds: Int, expecting: String? = nil, transport: any ControlTransport, output: any CLIOutput
    ) -> CLIExit {
        let result: CLIQuitResult
        do throws(ControlClientError) {
            if let expecting {
                try transport.guardedQuit(attempt: expecting, deadline: .after(seconds: timeoutSeconds))
            } else {
                try transport.quit(deadline: .after(seconds: timeoutSeconds))
            }
            result = CLIQuitResult(outcome: .quit, message: nil)
        } catch .quitRefused(let refusal) {
            let refused = CLIQuitResult(outcome: .refused, message: refusal.message, reason: refusal.reason.rawValue)
            output.out(json ? CLIRender.json(refused) : CLIRender.text(refused))
            return refusal.reason == .busy ? .actionRefused : .staleAttempt
        } catch .timedOut {
            result = CLIQuitResult(outcome: .timedOut, message: "Zeo VPN Bar did not quit in time.")
        } catch .quitUnconfirmed where expecting != nil {
            result = CLIQuitResult(
                outcome: .unconfirmed,
                message: "Zeo VPN Bar ended the request without accepting the guarded quit, so the attempt check is not confirmed; the app may quit, keep running, or have quit for another reason. Check zeovpn status."
            )
        } catch .quitUnconfirmed {
            result = CLIQuitResult(
                outcome: .unconfirmed,
                message: "Zeo VPN Bar closed the connection without confirming the quit and was still running when the time ran out; it may still quit. Check zeovpn status."
            )
        } catch .versionMismatch {
            if expecting != nil {
                output.err("zeovpn: the running app cannot check an attempt before quitting; it is a different version. Use the tool inside the running app.\n")
            } else {
                output.err("zeovpn: the running app cannot quit from the command line; it is a different version. Use the tool inside the running app.\n")
            }
            return .protocolFailure
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
        output.out(json ? CLIRender.json(result) : CLIRender.text(result))
        return result.outcome == .quit ? .success : .tryAgain
    }

    /// `connect --json-lines`: one object per line, flushed as it comes, so a
    /// script has the token before the first state.
    static func connectTracked(_ profile: String, transport: any ControlTransport, output: any CLIOutput) -> CLIExit {
        var noticed = Set<String>()
        do throws(ControlClientError) {
            let result = try transport.trackedConnect(
                profile: profile,
                accepted: { output.out(CLIRender.jsonLine(CLITrackedLine(event: .accepted, attempt: $0))) },
                progress: { state in
                    output.out(CLIRender.jsonLine(CLITrackedLine(event: .state, attempt: state.attempt, state: state)))
                    if let request = state.inputRequest, noticed.insert(request).inserted {
                        output.err(CLIRender.inputNotice(state))
                    }
                }
            )
            output.out(CLIRender.jsonLine(CLITrackedLine(event: .result, attempt: result.attempt, result: result)))
            return exit(for: result.outcome)
        } catch .versionMismatch {
            output.err("zeovpn: the running app cannot name its attempts; it is a different version. Use the tool inside the running app.\n")
            return .protocolFailure
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    static func disconnectAttempt(
        _ profile: String, attempt: String, json: Bool, transport: any ControlTransport, output: any CLIOutput
    ) -> CLIExit {
        do throws(ControlClientError) {
            let result = try transport.disconnectAttempt(profile: profile, attempt: attempt) { state in
                if !json { output.out(CLIRender.progress(state)) }
            }
            output.out(json ? CLIRender.json(result) : CLIRender.text(result))
            return exit(for: result.outcome)
        } catch .versionMismatch {
            output.err("zeovpn: the running app cannot disconnect a named attempt; it is a different version. Use the tool inside the running app.\n")
            return .protocolFailure
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
        }
    }

    /// A create that may have reached the store says how to find out.
    static let checkBeforeRetry = " The profile may or may not exist: check zeovpn status before trying again."

    static func describeCreate(_ error: ControlClientError) -> (CLIExit, String) {
        switch error {
        case .refused(let refusal):
            switch refusal.code {
            case .profileCreationRefused:
                return (.actionRefused, "the app will not create a profile now: " + CLIText.clean(refusal.message ?? "no reason given."))
            case .profileSaveFailed:
                return (.saveFailed, "the app could not save the profile: " + CLIText.clean(refusal.message ?? "no reason given.") + checkBeforeRetry)
            case .requestTooLarge:
                return (.protocolFailure, "the running app cannot create profiles; it is a different version. Use the tool inside the running app.")
            default:
                return describe(error)
            }
        case .versionMismatch:
            return (.protocolFailure, "the running app cannot create profiles; it is a different version. Use the tool inside the running app.")
        case .timedOut:
            return (.tryAgain, "the app did not answer in time." + checkBeforeRetry)
        case .protocolFailure:
            return (.protocolFailure, "the app's answer could not be read." + checkBeforeRetry)
        case .posix(let code):
            return (.osError, "a system call failed (errno \(code))." + checkBeforeRetry)
        default:
            return describe(error)
        }
    }

    static func exit(for outcome: ControlActionOutcome) -> CLIExit {
        switch outcome {
        case .reached: return .success
        case .failed: return .actionFailed
        case .cleanupPending: return .cleanupPending
        case .endedDisconnected: return .endedDisconnected
        case .refused: return .actionRefused
        case .deleted: return .profileDeleted
        case .staleAttempt: return .staleAttempt
        }
    }

    static func exit(for result: ControlHelperResult) -> CLIExit {
        switch result.outcome {
        case .ready, .removed, .resumed: return .success
        case .refused: return .actionRefused
        case .failed: return .actionFailed
        case .incomplete: return .cleanupPending
        case .approvalRequired: return .endedDisconnected
        case .timedOut: return result.helper?.state == "approvalRequired" ? .endedDisconnected : .tryAgain
        }
    }

    static func describe(_ error: ControlClientError) -> (CLIExit, String) {
        switch error {
        case .appStoppedFirst:
            return (.tryAgain, "the app quit before the action finished; open the app to see its state.")
        case .quitUnconfirmed:
            return (.tryAgain, "the app did not confirm the quit and is still running; it may still quit. Check zeovpn status.")
        case .quitRefused(let refusal):
            return (refusal.reason == .busy ? .actionRefused : .staleAttempt, "the app refused to quit: " + CLIText.clean(refusal.message))
        case .appNotRunning:
            return (.appNotRunning, "Zeo VPN Bar is not running. Start the app and try again.")
        case .untrustedEndpoint:
            return (.untrustedEndpoint, "the app's control endpoint is not private to this user; it was not used.")
        case .busy:
            return (.tryAgain, "the app is serving other requests. Try again.")
        case .timedOut:
            return (.tryAgain, "the app did not answer in time. Try again.")
        case .protocolFailure:
            return (.protocolFailure, "the app's answer could not be read.")
        case .versionMismatch:
            return (.protocolFailure, "this tool and the running app are different versions. Use the tool inside the running app.")
        case .posix(let code):
            return (.osError, "a system call failed (errno \(code)).")
        case .refused(let refusal):
            switch refusal.code {
            case .unknownProfile:
                return (.unknownProfile, "no profile has that name or ID.")
            case .ambiguousProfile:
                let ids = refusal.candidates.map(CLIText.clean).joined(separator: ", ")
                return (.unknownProfile, "more than one profile has that name; use one of these IDs: " + ids)
            case .notReady:
                return (.tryAgain, "the app is still loading its profiles. Try again.")
            case .busy, .timedOut:
                return (.tryAgain, "the app is busy. Try again.")
            case .malformedRequest, .requestTooLarge, .unsupportedVersion, .unknownOperation,
                 .invalidProfile, .profileCreationRefused, .profileSaveFailed, .profileRenameRefused:
                return (.protocolFailure, "the app refused the request (\(refusal.code.rawValue)).")
            }
        }
    }
}

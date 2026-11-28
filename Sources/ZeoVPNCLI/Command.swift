import AppControl
import Foundation

/// A parsed command line.
public enum CLICommand: Equatable, Sendable {
    case help
    case status(json: Bool)
    case logs(profile: String?, follow: Bool, json: Bool)
    case connect(profile: String, json: Bool)
    case disconnect(profile: String, json: Bool)
}

/// The tool's exit statuses, from sysexits(3) where one fits, so scripts can
/// tell the failures apart.
public enum CLIExit: Int32, CaseIterable, Sendable {
    case success = 0
    /// connect or disconnect: the attempt ended failed.
    case actionFailed = 2
    /// connect or disconnect: cleanup is still owed (see the app).
    case cleanupPending = 3
    /// connect: the attempt ended disconnected without connecting.
    case endedDisconnected = 4
    /// connect or disconnect: the app would not start the action.
    case actionRefused = 5
    /// connect or disconnect: the profile was deleted while waiting.
    case profileDeleted = 6
    /// The command line was wrong (EX_USAGE).
    case usage = 64
    /// No profile has that name or ID, or the name is ambiguous (EX_DATAERR).
    case unknownProfile = 65
    /// The app is not running (EX_UNAVAILABLE).
    case appNotRunning = 69
    /// A system call failed (EX_OSERR).
    case osError = 71
    /// The app is busy, still loading, or slow to answer; retry (EX_TEMPFAIL).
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
            guard rest.isEmpty else { return .failure(CLIUsageError("unexpected argument: " + CLIText.clean(rest[0]))) }
            return .success(.status(json: json))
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
            return .success(verb == "connect" ? .connect(profile: profile, json: json) : .disconnect(profile: profile, json: json))
        default:
            return .failure(CLIUsageError("unknown command: " + CLIText.clean(verb)))
        }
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
    usage: zeovpn status [--json]
           zeovpn logs [--follow] [--json] [PROFILE]
           zeovpn connect [--json] PROFILE
           zeovpn disconnect [--json] PROFILE

    PROFILE is a profile ID or its exact display name. The app must be running.
    connect and disconnect wait for the final state; any password or sign-in
    answer is entered in the app, never here. Ctrl-C stops waiting only.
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
            case .status(let json):
                let status = try transport.status()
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
            }
            return .success
        } catch {
            let (exit, message) = describe(error)
            output.err("zeovpn: " + message + "\n")
            return exit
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
        }
    }

    static func describe(_ error: ControlClientError) -> (CLIExit, String) {
        switch error {
        case .appStoppedFirst:
            return (.tryAgain, "the app quit before the action finished; open the app to see its state.")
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
            case .malformedRequest, .requestTooLarge, .unsupportedVersion, .unknownOperation:
                return (.protocolFailure, "the app refused the request (\(refusal.code.rawValue)).")
            }
        }
    }
}

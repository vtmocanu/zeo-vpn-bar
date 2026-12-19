import Foundation

/// The build products a session may stage, by their fixed file names. The
/// manifest gives each one's source path, size and digest; nothing else can be
/// staged.
public enum SessionFile: String, CaseIterable, Sendable, Codable {
    case broker = "ZeoVPNSessionBroker"
    case lane = "ZeoVPNPrivilegedLane"
    case fixture = "ZeoVPNPrivilegedGatewayFixture"
    /// `RunnerCodeIdentity.runnerIdentifier`; a test keeps them equal.
    case runner = "io.github.vtmocanu.zeo-vpn-bar.openconnect-runner"
}

/// How a lane run ended, as the session reports it.
public enum LaneVerdict: Equatable, Sendable {
    case pass
    case fail(String)
    case partial(String)
    /// Restoration is unknown or failed: no app step may run, and the
    /// recovery bundle is kept.
    case safetyStop(String)

    public var keepsRecoveryBundle: Bool {
        if case .safetyStop = self { return true }
        return false
    }
}

/// One line a lane writes on its standard output: `{"caseID":…,"reason":…,
/// "status":…}`. Lines that are not exactly that are ignored for grading.
public struct LaneReport: Equatable, Sendable {
    public let caseID: String
    public let status: String
    public let reason: String

    public init(caseID: String, status: String, reason: String) {
        self.caseID = caseID
        self.status = status
        self.reason = reason
    }

    public static let maximumLineBytes = 4_096

    public static func parse(_ line: [UInt8]) -> LaneReport? {
        guard line.count <= maximumLineBytes,
              case .object(let fields)? = try? StrictJSONBridge.parse(line),
              Set(fields.keys) == ["caseID", "status", "reason"],
              case .string(let caseID)? = fields["caseID"],
              case .string(let status)? = fields["status"],
              case .string(let reason)? = fields["reason"] else { return nil }
        return LaneReport(caseID: caseID, status: status, reason: reason)
    }
}

/// An unattended lane invocation the broker may run as root: its exact
/// arguments, the files it needs and how its exit maps to a verdict. The list
/// is compiled in; the manifest can only say which of these the build
/// includes.
public struct LaneInvocation: Equatable, Sendable {
    /// The manifest's and the itinerary's name for it.
    public let id: String
    public let executable: SessionFile
    public let arguments: [String]
    /// Every file the run needs in its per-run copy.
    public let files: [SessionFile]
    public let classify: @Sendable (_ exit: Int32, _ reports: [LaneReport]) -> LaneVerdict

    public static func == (lhs: LaneInvocation, rhs: LaneInvocation) -> Bool { lhs.id == rhs.id }

    /// The step token that runs it.
    public var stepToken: String { "lane-" + id }
}

public enum LaneAllowlist {
    /// In table order. M1 allows `--root-cases` only; PRD #4 adds its own
    /// entries, each with its exit table, when it merges.
    public static let invocations: [LaneInvocation] = [rootCases]

    public static func invocation(named id: String) -> LaneInvocation? {
        invocations.first { $0.id == id }
    }

    public static let rootCases = LaneInvocation(
        id: "root-cases",
        executable: .lane,
        arguments: ["--root-cases"],
        files: [.lane, .fixture, .runner],
        classify: classifyRootCases
    )

    /// The PRD's table for `--root-cases`. A cleanup failure line makes any
    /// exit a safety stop; the informational `macos-14` line is ignored.
    @Sendable public static func classifyRootCases(_ exit: Int32, _ reports: [LaneReport]) -> LaneVerdict {
        let cleanupFailed = reports.contains {
            ($0.caseID == "root-cleanup" || $0.caseID == "installed-products") && $0.status == "fail"
        }
        if cleanupFailed { return .safetyStop("lane cleanup failed (exit \(exit))") }
        switch exit {
        case 0: return .pass
        case 69: return .safetyStop("lane reported unrestored or blocked state (exit 69)")
        case 70: return .fail("a root case failed (exit 70)")
        case 130: return .partial("lane interrupted (exit 130)")
        case 77: return .fail("lane refused (exit 77)")
        default: return .fail("unexpected lane exit \(exit)")
        }
    }
}

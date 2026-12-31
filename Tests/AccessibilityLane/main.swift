import Darwin
import Foundation

#if DEBUG
@testable import ZeoVPNBarUI

enum AccessibilityRole: String {
    case selfTest = "--self-test"
    case host = "--ui-host"
    /// Only the main window, light and dark; the argument names the active one.
    case mainWindow = "--main-window"
    /// Shows a window for a few seconds and checks the editor's sheet by itself.
    /// With the argument "data" it only prepares the data and shows no window.
    case setupSheet = "--setup-sheet"
    /// Checks by itself that a quit ends the app while the editor is open with a
    /// sheet of its own. Its window is transparent and off the screen.
    /// With the argument "system" it quits as macOS asks at logout.
    case quitSheet = "--quit-sheet"
    case client = "--ax-client"
    case livePermissions = "--live-permissions"
    /// "--app PATH": prints the installed app's process, popover and window.
    case liveState = "--live-state"
    case liveCheck = "--live-check"
    case liveRehearsal = "--live-rehearsal"
    /// Opens a running stand-in app once more; with "--app PATH" the installed one,
    /// and only while none of its VPNs is on.
    case liveReopen = "--live-reopen"
    /// Closes the popover in every known way while a password is typed in it, on
    /// a stand-in. With "person" only the cases that need one: Command-Tab, by which
    /// another app comes to the front, and Mission Control. With "away" Command-Tab
    /// without anybody there; with "question" the ways of the first run, and a list to
    /// choose from, on a question of the server.
    case signInCheck = "--sign-in-check"
    case signInHost = "--sign-in-host"
    case signInOther = "--sign-in-other"
    /// Quitting from a check form, the mark of a failed check, hiding a VPN and
    /// the line about shared addresses, on stand-ins with the demo's examples.
    /// The argument is a private folder for pictures.
    case examplesCheck = "--examples-check"
    case examplesHost = "--examples-host"
    /// "PART [FOLDER]": one part of the checks of the popover, the window, the
    /// reconnect and the icon, on a stand-in. FOLDER is a private one for pictures.
    case windowCheck = "--window-check"
    case windowHost = "--window-host"
    /// The questions about a server's key, new and changed, on a stand-in whose
    /// server is invented. The argument is a private folder for pictures.
    case keyApprovalCheck = "--key-approval-check"
    case keyApprovalHost = "--key-approval-host"
    case rehearsalHost = "--rehearsal-host"
    case rehearsalTool = "--rehearsal-tool"
}

func axReport(_ caseID: String, _ status: String, _ reason: String) {
    let value = ["caseID": caseID, "status": status, "reason": reason]
    if let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) {
        print(String(decoding: data, as: UTF8.self))
    }
}

guard geteuid() != 0 else {
    print("{\"caseID\":\"entry\",\"reason\":\"desktop-required\",\"status\":\"fail\"}")
    exit(77)
}
guard CommandLine.arguments.count >= 2,
      let role = AccessibilityRole(rawValue: CommandLine.arguments[1]) else {
    print("{\"caseID\":\"entry\",\"reason\":\"invalid-role\",\"status\":\"fail\"}")
    exit(64)
}
do {
    switch role {
    case .selfTest:
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try AXTextPolicy.selfTest()
        try axObservationControls()
        try liveCheckControls()
        axReport("self-test", "pass", "fixture-types-and-attribute-policy-controls")
    case .host:
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try runAXHost(AXHost.init)
    case .mainWindow:
        guard CommandLine.arguments.count == 3, let active = MainWindowAppearance(rawValue: CommandLine.arguments[2]) else { exit(64) }
        try runAXHost { MainWindowHost(directory: $0, active: active) }
    case .setupSheet:
        let dataOnly = CommandLine.arguments.dropFirst(2) == ["data"]
        guard CommandLine.arguments.count == 2 || dataOnly else { exit(64) }
        try runAXHost { SetupSheetHost(directory: $0, dataOnly: dataOnly) }
    case .quitSheet:
        let system = CommandLine.arguments.dropFirst(2) == ["system"]
        guard CommandLine.arguments.count == 2 || system else { exit(64) }
        try runAXHost(policy: .accessory) { QuitSheetHost(directory: $0, system: system) }
    case .client:
        guard (3...4).contains(CommandLine.arguments.count), let pid = Int32(CommandLine.arguments[2]), pid > 1 else { exit(64) }
        let appPID: Int32?
        if CommandLine.arguments.count == 4 {
            guard let value = Int32(CommandLine.arguments[3]), value > 1 else { exit(64) }
            appPID = value
        } else { appPID = nil }
        try runAXClient(hostPID: pid, developmentPID: appPID)
    case .livePermissions:
        guard CommandLine.arguments.count == 2 else { exit(64) }
        exit(LiveCheck.permissions().rawValue)
    case .liveState:
        guard CommandLine.arguments.count == 4, CommandLine.arguments[2] == "--app", CommandLine.arguments[3].hasPrefix("/") else { exit(64) }
        exit(LiveCheck.state(of: URL(fileURLWithPath: CommandLine.arguments[3])).rawValue)
    case .liveCheck:
        guard let arguments = LiveArguments(Array(CommandLine.arguments.dropFirst(2))) else { exit(LiveExit.usage.rawValue) }
        // One line per check as it ends, also into a pipe.
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.run(arguments).rawValue)
    case .liveRehearsal:
        guard CommandLine.arguments.count == 2 || CommandLine.arguments.count == 3 && CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.rehearse(evidence: CommandLine.arguments.count == 3 ? URL(fileURLWithPath: CommandLine.arguments[2]) : nil).rawValue)
    case .liveReopen:
        let installed = CommandLine.arguments.count == 4 && CommandLine.arguments[2] == "--app" && CommandLine.arguments[3].hasPrefix("/")
        guard CommandLine.arguments.count == 2 || installed else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit((installed ? LiveCheck.reopenInstalled(URL(fileURLWithPath: CommandLine.arguments[3])) : LiveCheck.reopen()).rawValue)
    case .signInCheck:
        let words = Array(CommandLine.arguments.dropFirst(2))
        guard words.count < 2, let way = words.first.map(SignInCheck.Way.init(rawValue:)) ?? .alone else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.signIn(way).rawValue)
    case .signInHost:
        let asksItself = CommandLine.arguments.dropFirst(3) == ["question"]
        guard CommandLine.arguments.count == 3 || asksItself, CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        try runSignInHost(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])), asksItself: asksItself)
    case .signInOther:
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try runSignInOther()
    case .examplesCheck:
        guard CommandLine.arguments.count == 2 || CommandLine.arguments.count == 3 && CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.examples(evidence: CommandLine.arguments.count == 3 ? URL(fileURLWithPath: CommandLine.arguments[2]) : nil).rawValue)
    case .examplesHost:
        guard CommandLine.arguments.count == 4, CommandLine.arguments[2].hasPrefix("/"), ["empty", "examples"].contains(CommandLine.arguments[3]) else { exit(64) }
        try runExamplesHost(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])), isEmpty: CommandLine.arguments[3] == "empty")
    case .windowCheck:
        let words = Array(CommandLine.arguments.dropFirst(2))
        guard (1...2).contains(words.count), let part = WindowCheck.Part(rawValue: words[0]), words.count == 1 || words[1].hasPrefix("/") else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.windows(part, evidence: words.count == 2 ? URL(fileURLWithPath: words[1]) : nil).rawValue)
    case .windowHost:
        guard CommandLine.arguments.count == 4, CommandLine.arguments[2].hasPrefix("/"), let scene = WindowScene(rawValue: CommandLine.arguments[3]) else { exit(64) }
        try runWindowHost(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])), scene)
    case .keyApprovalCheck:
        guard CommandLine.arguments.count == 2 || CommandLine.arguments.count == 3 && CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        setvbuf(stdout, nil, _IOLBF, 0)
        exit(LiveCheck.keyApproval(evidence: CommandLine.arguments.count == 3 ? URL(fileURLWithPath: CommandLine.arguments[2]) : nil).rawValue)
    case .keyApprovalHost:
        guard CommandLine.arguments.count == 3, CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        try runKeyApprovalHost(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])))
    case .rehearsalHost:
        guard CommandLine.arguments.count == 3, CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        try runRehearsalHost(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])))
    case .rehearsalTool:
        guard CommandLine.arguments.count > 3, CommandLine.arguments[2].hasPrefix("/") else { exit(64) }
        exit(runRehearsalTool(RehearsalFolder(url: URL(fileURLWithPath: CommandLine.arguments[2])), Array(CommandLine.arguments.dropFirst(3))))
    }
} catch AXObservationFailure.untrusted { exit(77) }
catch { axReport("accessibility", "fail", axFailureReason(error)); exit(70) }
exit(0)
#else
print("{\"caseID\":\"entry\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif

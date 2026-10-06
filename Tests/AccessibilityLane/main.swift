import Darwin
import Foundation

#if DEBUG
@testable import ZeoVPNBarUI

enum AccessibilityRole: String {
    case selfTest = "--self-test"
    case host = "--ui-host"
    case client = "--ax-client"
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
        axReport("self-test", "pass", "fixture-types-and-attribute-policy-controls")
    case .host:
        guard CommandLine.arguments.count == 2 else { exit(64) }
        try runAXHost()
    case .client:
        guard (3...4).contains(CommandLine.arguments.count), let pid = Int32(CommandLine.arguments[2]), pid > 1 else { exit(64) }
        let appPID: Int32?
        if CommandLine.arguments.count == 4 {
            guard let value = Int32(CommandLine.arguments[3]), value > 1 else { exit(64) }
            appPID = value
        } else { appPID = nil }
        try runAXClient(hostPID: pid, developmentPID: appPID)
    }
} catch AXObservationFailure.untrusted { exit(77) }
catch { axReport("accessibility", "fail", axFailureReason(error)); exit(70) }
exit(0)
#else
print("{\"caseID\":\"entry\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif

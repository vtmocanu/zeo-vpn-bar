import Darwin
import Foundation

#if DEBUG
@testable import ZeoVPNBarUI

enum AccessibilityRole: String {
    case selfTest = "--self-test"
    case host = "--ui-host"
    case client = "--ax-client"
}

guard geteuid() != 0 else {
    print("{\"caseID\":\"entry\",\"reason\":\"desktop-required\",\"status\":\"fail\"}")
    exit(77)
}
guard CommandLine.arguments.count == 2,
      let role = AccessibilityRole(rawValue: CommandLine.arguments[1]) else {
    print("{\"caseID\":\"entry\",\"reason\":\"invalid-role\",\"status\":\"fail\"}")
    exit(64)
}
if role == .selfTest {
    let display = GatewayDisplayText("fixture\ntext", maximumCharacters: 32)
    guard display.value == "fixture\u{FFFD}text" else { exit(70) }
    print("{\"caseID\":\"self-test\",\"reason\":\"ui-module-linkage\",\"status\":\"pass\"}")
    exit(0)
}
print("{\"caseID\":\"accessibility\",\"reason\":\"case-implementation-pending\",\"status\":\"blocked\"}")
exit(69)
#else
print("{\"caseID\":\"entry\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif

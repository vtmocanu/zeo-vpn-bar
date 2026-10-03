import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerCore
import VPNCore

if URL(fileURLWithPath: CommandLine.arguments[0]).lastPathComponent != "ScriptedAuthRunner" {
    OpenConnectRunnerMain.run()
}

// A test-only executable mode. Production's runner contains no scripted path.
// Even this fixture launches with fixed auth argv and no environment values.
do {
    guard CommandLine.arguments.count == 2, CommandLine.arguments[1] == "auth" else { exit(64) }
    // CoreFoundation creates its encoding variable after an empty-env launch.
    // Refuse every other name; no inherited app environment may reach here.
    guard Set(ProcessInfo.processInfo.environment.keys).isSubset(of: ["__CF_USER_TEXT_ENCODING"]) else { exit(71) }
    for fd in Int32(0)...2 {
        var status = stat()
        guard fstat(fd, &status) == 0, (status.st_mode & S_IFMT) == S_IFCHR else { exit(72) }
    }
    var budget = RunnerStreamBudget()
    let bytes = try RunnerFrameIO.readFrame(from: 3, stream: .appToAuth, budget: &budget)
    var decoded: AuthRunnerRequest?
    try bytes.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthRequest($0) }
    let marker = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent()
        .appendingPathComponent("received-auth-start")
    try Data("received".utf8).write(to: marker)
    guard let request = decoded.take() else { exit(70) }
    switch consume request {
    case .authStart(let start):
        if start.authGroup?.rawValue == "never-answer" {
            // Stay alive after receiving cancel; the app must kill and reap.
            while true { sleep(1) }
        }
        let result = try AuthSuccess(
            connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!, matchedPin: start.serverPins[0],
            cookie: SecretBytes(copying: Array("fixture-cookie".utf8))
        )
        let frame = try RunnerFrameCodec.encode(AuthRunnerEvent.succeeded(result))
        try RunnerFrameIO.writeFrame(frame, to: 3, stream: .authToApp)
    case .cancel: break
    case .formResponse: exit(70)
    }
} catch { exit(70) }

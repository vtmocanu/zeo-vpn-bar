import Darwin
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerCore
import VPNCore

if URL(fileURLWithPath: CommandLine.arguments[0]).lastPathComponent != "ScriptedAuthRunner" {
    OpenConnectRunnerMain.run()
}

func send(_ event: consuming AuthRunnerEvent) throws {
    let frame = try RunnerFrameCodec.encode(event)
    try RunnerFrameIO.writeFrame(frame, to: 3, stream: .authToApp)
}

func form(_ prompt: UInt32) throws -> GatewayAuthForm {
    try GatewayAuthForm(promptID: ChallengePromptID(rawValue: prompt)!, formID: GatewayFormID(rawValue: "_challenge")!,
        message: nil, banner: nil, errorText: nil,
        fields: [GatewayAuthForm.Field(name: GatewayAuthFieldName(rawValue: "answer")!, label: "Code", kind: .password)])
}

// Test-only scripted mode. Production's executable has no scripted path.
do {
    guard CommandLine.arguments.count == 2, CommandLine.arguments[1] == "auth" else { exit(64) }
    // CoreFoundation creates its encoding variable after an empty-env launch.
    // Refuse every other name; no inherited app environment may reach here.
    guard Set(ProcessInfo.processInfo.environment.keys).isSubset(of: ["__CF_USER_TEXT_ENCODING"]) else { exit(71) }
    for fd in Int32(0)...2 {
        var status = stat()
        var null = stat()
        guard fstat(fd, &status) == 0, stat("/dev/null", &null) == 0,
              (status.st_mode & S_IFMT) == S_IFCHR, status.st_rdev == null.st_rdev else { exit(72) }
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
        if start.username?.rawValue == "fixture-a" {
            guard start.withLoginPasswordBytes({ $0.elementsEqual("sentinel-profile-a".utf8) }) else { exit(74) }
        }
        if start.username?.rawValue == "fixture-b" {
            guard start.withLoginPasswordBytes({ $0.elementsEqual("sentinel-profile-b".utf8) }) else { exit(74) }
        }
        let scenario = start.authGroup?.rawValue ?? "success"
        if scenario.hasPrefix("check-fd-"), let descriptor = Int32(scenario.dropFirst(9)) {
            guard descriptor > 3, fcntl(descriptor, F_GETFD) == -1, errno == EBADF else { exit(73) }
        }
        if scenario == "exit-empty" { exit(0) }
        if scenario.hasPrefix("failure-"), let code = AuthFailureCode(rawValue: String(scenario.dropFirst(8))) {
            try send(.failed(code)); exit(0)
        }
        if scenario == "malformed" {
            let frame = SecretBytes(copying: Array("{}".utf8))
            try RunnerFrameIO.writeFrame(frame, to: 3, stream: .authToApp); exit(0)
        }
        if scenario == "oversized-prefix" || scenario == "partial-frame" {
            var prefix = UInt32(scenario == "oversized-prefix" ? 32_769 : 32).bigEndian
            _ = withUnsafeBytes(of: &prefix) { Darwin.write(3, $0.baseAddress, $0.count) }
            if scenario == "oversized-prefix" { exit(0) }
            var byte = UInt8(ascii: "{")
            _ = withUnsafeBytes(of: &byte) { Darwin.write(3, $0.baseAddress, 1) }
            let partial = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent().appendingPathComponent("partial-frame-sent")
            try Data("sent".utf8).write(to: partial)
            while true { sleep(1) }
        }
        if scenario == "flood" || scenario == "frame-cap" {
            for _ in 0..<(scenario == "flood" ? 65 : 1_025) {
                try send(.diagnostic(EngineDiagnosticLine(rawValue: "fixture diagnostic")!))
            }
            exit(0)
        }
        if scenario == "duplicate-prompt" || scenario == "form-cap" {
            for id in UInt32(1)...(scenario == "form-cap" ? 17 : 2) {
                try send(.form(form(scenario == "form-cap" ? id : 1)))
            }
            exit(0)
        }
        if scenario == "challenge" || scenario == "challenge-silent" {
            try send(.form(form(1)))
            if scenario == "challenge-silent" { while true { sleep(1) } }
            let bytes = try RunnerFrameIO.readFrame(from: 3, stream: .appToAuth, budget: &budget)
            var response: AuthRunnerRequest?
            try bytes.withUnsafeBytes { response = try RunnerFrameCodec.decodeAuthRequest($0) }
            guard let response = response.take() else { exit(70) }
            switch consume response {
            case .formResponse(let answers):
                guard answers.promptID.rawValue == 1,
                      answers.withText(for: GatewayAuthFieldName(rawValue: "answer")!, { $0.elementsEqual("fixture-code".utf8) }) == true else { exit(70) }
            case .cancel: try send(.failed(.cancelled)); exit(0)
            case .authStart: exit(70)
            case .serverKeyLook: exit(70)
            }
        }
        if scenario == "never-answer" { while true { sleep(1) } }
        if scenario == "unanswered-success" { try send(.form(form(1))) }
        if scenario == "diagnostic-burst" {
            for id in 1...20 { try send(.diagnostic(EngineDiagnosticLine(rawValue: "fixture diagnostic \(id)")!)) }
        }
        let result = try AuthSuccess(
            connectURL: EngineConnectURL(rawValue: scenario == "wrong-host" ? "https://other.example.com/" : "https://vpn.example.com/")!,
            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!,
            matchedPin: scenario == "wrong-pin" ? ServerPin(rawValue: "pin-sha256:" + String(repeating: "B", count: 42) + "A=")! : start.serverPins[0],
            cookie: SecretBytes(copying: Array((scenario == "bad-cookie" ? "invalid\ncookie" : "fixture-cookie").utf8))
        )
        try send(.succeeded(result))
        if scenario == "terminal-hang" { while true { sleep(1) } }
    case .cancel: break
    case .serverKeyLook: exit(70)
    case .formResponse: exit(70)
    }
} catch { exit(70) }

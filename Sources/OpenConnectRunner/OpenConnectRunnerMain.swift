import Foundation
import EngineRunnerProtocol
import VPNCore
import COpenConnect

/// Fixed mode arguments select the runner. Unsupported modes fail closed.
public enum OpenConnectRunnerMain {
    public static func run() -> Never {
        guard CommandLine.arguments.count == 2,
              CommandLine.arguments[1] == EngineRunnerProtocolContract.authModeArgument
        else { exit(64) }
        exit(runAuth(on: EngineRunnerProtocolContract.socketDescriptor))
    }

    /// Runs on the process main thread, or a dedicated thread in tests.
    /// A bad frame exits without a terminal event, taking the app's crash path.
    static func runAuth(
        on descriptor: Int32, routeProbe: (VPNEndpoint) -> Bool = { RouteProbe.isUnusable($0) },
        socketSetup: @escaping (Int32) -> Void = { _ in },
        trace: @escaping @Sendable (String) -> Void = { _ in }
    ) -> Int32 {
        guard copenconnect_initialize() == 0 else { return 70 }
        do {
            var budget = RunnerStreamBudget()
            let frame = try RunnerFrameIO.readFrame(from: descriptor, stream: .appToAuth, budget: &budget)
            var decoded: AuthRunnerRequest?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeAuthRequest($0) }
            guard let request = decoded.take() else { return 70 }
            let event: AuthRunnerEvent
            switch consume request {
            case .authStart(let start):
                event = try AnyConnectAuthentication.authenticate(start, descriptor: descriptor, budget: budget, routeProbe: routeProbe, socketSetup: socketSetup, trace: trace)
            case .cancel: event = .failed(.cancelled)
            case .formResponse: return 70
            }
            let body = try RunnerFrameCodec.encode(event)
            trace("terminal.write.start")
            try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .authToApp)
            trace("terminal.written")
            return 0
        } catch {
            trace("runner.error")
            return 70
        }
    }
}

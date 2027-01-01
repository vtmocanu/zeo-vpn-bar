import Foundation
import EngineRunnerProtocol
import VPNCore
import COpenConnect

/// Fixed mode arguments select the runner. Unsupported modes fail closed.
public enum OpenConnectRunnerMain {
    public static func run() -> Never {
        exit(run(arguments: CommandLine.arguments))
    }

    static func run(
        arguments: [String], socketDescriptor: Int32 = EngineRunnerProtocolContract.socketDescriptor,
        tunnelDescriptor: Int32 = EngineRunnerProtocolContract.tunnelDescriptor,
        identityDescriptor: Int32 = EngineRunnerProtocolContract.identityDescriptor
    ) -> Int32 {
        guard arguments.count == 2 else { return 64 }
        switch arguments[1] {
        case EngineRunnerProtocolContract.authModeArgument:
            return runAuth(on: socketDescriptor)
        case EngineRunnerProtocolContract.tunnelModeArgument:
            return runTunnel(on: socketDescriptor, tunnelDescriptor: tunnelDescriptor, identityDescriptor: identityDescriptor)
        default: return 64
        }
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
            case .serverKeyLook(let endpoint):
                event = ServerKeyLook.run(endpoint, routeProbe: routeProbe, socketSetup: socketSetup)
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

    static func runTunnel(
        on descriptor: Int32, tunnelDescriptor: Int32, identityDescriptor: Int32,
        routeProbe: (VPNEndpoint) -> Bool = { RouteProbe.isUnusable($0) },
        reconnectTimeout: Int32 = 60,
        reconnectInterval: Int32 = TunnelSession.reconnectIntervalSeconds,
        globalProtectTLSOnly: Bool = TunnelSession.globalProtectTLSOnly,
        stallLimit: DispatchTimeInterval = TunnelSession.stallLimit,
        goodbyeLimit: DispatchTimeInterval = AuthControl.goodbyeLimit,
        trace: @escaping @Sendable (String) -> Void = { _ in }
    ) -> Int32 {
        trace("tunnel.entry")
        guard copenconnect_initialize() == 0 else { return 70 }
        do {
            var budget = RunnerStreamBudget()
            let frame = try RunnerFrameIO.readFrame(from: descriptor, stream: .helperToTunnel, budget: &budget)
            trace("tunnel.startFrame.read")
            var decoded: TunnelRunnerCommand?
            try frame.withUnsafeBytes { decoded = try RunnerFrameCodec.decodeTunnelCommand($0) }
            guard let command = decoded.take() else { return 70 }
            trace("tunnel.startFrame.decoded")
            let code: TunnelExitCode
            switch consume command {
            case .tunnelStart(let start):
                code = try TunnelSession.run(start, descriptor: descriptor, tunnelDescriptor: tunnelDescriptor, identityDescriptor: identityDescriptor, budget: budget, routeProbe: routeProbe, reconnectTimeout: reconnectTimeout, reconnectInterval: reconnectInterval, globalProtectTLSOnly: globalProtectTLSOnly, stallLimit: stallLimit, goodbyeLimit: goodbyeLimit, trace: trace)
            case .stop: code = .engineExited
            // Nothing to connect again before the start, and no OpenVPN here.
            case .reconnect: return 70
            case .openVPNStart: return 70
            }
            let body = try RunnerFrameCodec.encode(TunnelRunnerEvent.exited(code))
            trace("tunnel.terminal.write")
            try RunnerFrameIO.writeFrame(body, to: descriptor, stream: .tunnelToHelper)
            trace("tunnel.terminal.written")
            return 0
        } catch { return 70 }
    }
}

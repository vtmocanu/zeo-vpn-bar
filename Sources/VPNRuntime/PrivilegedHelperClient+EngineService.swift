import Foundation
import HelperClient
import PrivilegedIPC

/// The runtime borrows the same client for lease and engine operations.
/// Consumed starts are never retried after an uncertain reply.
extension PrivilegedHelperClient: HelperEngineService {
    public func engineStart(_ request: consuming EngineStartRequest) async -> EngineCallOutcome<EngineStartResult> {
        do { return .success(try await startEngine(request)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    public func engineStartOpenVPN(
        _ request: consuming EngineStartOpenVPNRequest, channel: FileHandle
    ) async -> EngineCallOutcome<EngineStartOpenVPNResult> {
        do { return .success(try await startOpenVPNEngine(request, channel: channel)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    public func engineStatus(_ request: consuming EngineStatusRequest) async -> EngineCallOutcome<EngineStatusResult> {
        do { return .success(try await engineStatus(request)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    public func engineStop(_ request: consuming EngineStopRequest) async -> EngineCallOutcome<EngineStopResult> {
        do { return .success(try await stopEngine(request)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    public func engineReconnect(_ request: consuming EngineReconnectRequest) async -> EngineCallOutcome<EngineReconnectResult> {
        do { return .success(try await reconnectEngine(request)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    public func dnsApprove(_ request: consuming DNSApproveRequest) async -> EngineCallOutcome<DNSApproveResult> {
        do { return .success(try await approveDNS(request)) }
        catch { return .failed(Self.engineFailure(error)) }
    }

    static func engineFailure(_ error: any Error) -> HelperFailure {
        guard let error = error as? PrivilegedHelperClientError else { return .unavailable }
        return switch error {
        case .helperUnavailableOrUntrusted: .unavailable
        case .malformedResponse: .malformedResponse
        case .requestIDMismatch: .requestIDMismatch
        case .protocolError(let payload): .protocolError(payload.code)
        }
    }
}

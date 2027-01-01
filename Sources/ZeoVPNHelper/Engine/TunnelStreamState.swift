import EngineRunnerProtocol
import Foundation
import VPNCore

/// The helper's side of the tunnel stream's state machine (frozen in the
/// runner protocol): `tlsConnected` once, then `up` once, then any number of
/// `reconnecting` + `metadata` cycles, at most 16 within any ten minutes;
/// `requestedReconnect` at any time after `up` (the engine compares it with
/// what was asked for);
/// `metadata` while up, without a `reconnecting`: another offer of all traffic
/// (OpenVPN only, which the supervisor checks, as it checks that nothing else
/// differs);
/// `diagnostic` at any time, dropped above the diagnostic rate; `exited`
/// ends the stream. Anything else is a violation.
struct TunnelStreamState {
    enum Action: Equatable {
        case tlsConnected
        case up(EngineNetworkMetadata)
        case reconnecting
        case requestedReconnect(deadline: UInt64)
        /// The record after a reconnect, to compare with the applied one.
        case reconnected(EngineNetworkMetadata)
        /// Another offer of all traffic, while up. Above its budget both offers
        /// are unclear, so that one that was withdrawn does not stay.
        case offered(EngineNetworkMetadata)
        case diagnostic(EngineDiagnosticLine)
        case exited(TunnelExitCode)
        /// A diagnostic above the rate, dropped.
        case ignore
        case violation
    }

    private enum Phase {
        case awaitingTLS
        case awaitingUp
        case up
        case awaitingMetadata
    }

    private var phase = Phase.awaitingTLS
    private var reconnects: [ContinuousClock.Instant] = []
    private var diagnosticBudget: RunnerStreamBudget
    private var offerBudget: RunnerStreamBudget
    private let now: @Sendable () -> ContinuousClock.Instant

    init(now: @escaping @Sendable () -> ContinuousClock.Instant) {
        self.now = now
        diagnosticBudget = RunnerStreamBudget(
            framesPerSecond: EngineRunnerProtocolContract.diagnosticFramesPerSecond,
            burst: EngineRunnerProtocolContract.diagnosticBurst,
            now: now
        )
        offerBudget = RunnerStreamBudget(
            framesPerSecond: EngineRunnerProtocolContract.offerUpdatesPerSecond,
            burst: EngineRunnerProtocolContract.offerUpdateBurst,
            now: now
        )
    }

    mutating func accept(_ event: TunnelRunnerEvent) -> Action {
        switch (event, phase) {
        case (.diagnostic(let line), _):
            do {
                try diagnosticBudget.charge()
                return .diagnostic(line)
            } catch {
                return .ignore
            }
        case (.exited(let code), _):
            return .exited(code)
        case (.tlsConnected, .awaitingTLS):
            phase = .awaitingUp
            return .tlsConnected
        case (.up(let metadata), .awaitingUp):
            phase = .up
            return .up(metadata)
        case (.reconnecting, .up):
            let current = now()
            let window = Duration.seconds(EngineRunnerProtocolContract.reconnectWindowSeconds)
            reconnects.removeAll { $0.duration(to: current) >= window }
            reconnects.append(current)
            guard reconnects.count <= EngineRunnerProtocolContract.maximumReconnectCyclesPerWindow else {
                return .violation
            }
            phase = .awaitingMetadata
            return .reconnecting
        case (.requestedReconnect(let deadline), .up), (.requestedReconnect(let deadline), .awaitingMetadata):
            return .requestedReconnect(deadline: deadline)
        case (.metadata(let metadata), .awaitingMetadata):
            phase = .up
            return .reconnected(metadata)
        case (.metadata(let metadata), .up):
            do {
                try offerBudget.charge()
                return .offered(metadata)
            } catch {
                return .offered(metadata.offering(ipv4: .unclear, ipv6: .unclear))
            }
        default:
            return .violation
        }
    }
}
